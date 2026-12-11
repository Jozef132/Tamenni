"""Evaluates the exported .tflite classifier and signal fusion on the held-out Egyptian test set."""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Dict, List

import numpy as np
from ai_edge_litert.interpreter import Interpreter

from text_features import (
    _extract_host,
    compute_domain_lookalike_score,
    extract_entities,
    extract_protected_brand_tokens,
    load_verified_config,
    normalize_text,
    vectorize_message,
)

ROOT_DIR = Path(__file__).resolve().parent
DATA_DIR = ROOT_DIR / "data"
ARTIFACTS_DIR = ROOT_DIR / "artifacts"


def load_jsonl(path: Path) -> List[Dict]:
    rows: List[Dict] = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def compute_metrics(y_true: List[int], y_pred: List[int]) -> Dict[str, float]:
    tp = sum(1 for t, p in zip(y_true, y_pred) if t == 1 and p == 1)
    fp = sum(1 for t, p in zip(y_true, y_pred) if t == 0 and p == 1)
    fn = sum(1 for t, p in zip(y_true, y_pred) if t == 1 and p == 0)
    tn = sum(1 for t, p in zip(y_true, y_pred) if t == 0 and p == 0)

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    acc = (tp + tn) / max(1, len(y_true))
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "accuracy": acc,
    }


def simulate_signal_fusion(
    row: Dict,
    tflite_out: np.ndarray,
    config: Dict,
) -> Dict:
    """Simulates the on-device independent signals + fusion (offline mode, no LLM)."""
    scam_p, action_p, cred_p, fin_p, unc_p = [float(x) for x in tflite_out]
    entities = extract_entities(row["sender"], row["body"])
    providers = config.get("providers", [])
    verified_senders = {
        s_id.lower().replace(" ", "").replace("-", "").replace("_", "")
        for p in providers
        for s_id in p.get("official_sender_ids", [])
    }
    official_domains = [d.lower().removeprefix("www.") for p in providers for d in p.get("official_domains", [])]
    brand_tokens = extract_protected_brand_tokens(config)
    shorteners = {d.lower() for d in config.get("known_url_shorteners", [])}
    suspicious_tlds = tuple(t.lower() for t in config.get("suspicious_tlds", []))

    norm_sender_key = row["sender"].strip().lower().replace(" ", "").replace("-", "").replace("_", "")
    in_verified = norm_sender_key in verified_senders
    in_contacts = bool(row.get("in_contacts", False))

    # 3a Sender signal
    if entities.sender_type == "mobile":
        if in_contacts:
            sender_score = 10.0
        elif fin_p >= 0.55 or len(entities.amounts) > 0:
            sender_score = 78.0
        else:
            sender_score = 36.0
    elif in_verified:
        sender_score = 12.0  # Never 0 because Sender IDs can be spoofed!
    elif entities.sender_type == "short_code":
        sender_score = 18.0
    elif (
        entities.masked_otp_or_card
        and not entities.urls
        and not entities.amounts
        and action_p < 0.55
    ):
        sender_score = 28.0 if entities.sender_type == "international" else 20.0
    elif entities.sender_type == "international":
        sender_score = 70.0 if (fin_p >= 0.45 or len(entities.amounts) > 0 or len(entities.urls) > 0) else 32.0
    else:
        sender_score = 48.0 if (fin_p >= 0.50 or len(entities.amounts) > 0) else 26.0

    # 3b Intent signal (on-device learned heads)
    intent_score = min(100.0, (0.55 * action_p + 0.45 * cred_p) * 100.0)

    # 3c URL structural risk (server check offline proxy)
    url_score = 0.0
    if entities.urls:
        for u in entities.urls:
            host = _extract_host(u) or (u.split("://")[-1]).split("/")[0].split(":")[0].lower().removeprefix("www.")
            if any(host == d or host.endswith("." + d) for d in official_domains):
                url_score = max(url_score, 16.0 if u.lower().startswith("http://") else 8.0)
                continue
            url_score = max(url_score, 35.0)
            if host in shorteners:
                url_score = max(url_score, 85.0)
            if any(host.endswith(t) for t in suspicious_tlds):
                url_score = max(url_score, 90.0)
            look = compute_domain_lookalike_score(host, official_domains, brand_tokens)
            if look >= 0.72:
                url_score = max(url_score, 92.0)

    # 3d Consistency (tx ID dummy check + mobile callback mismatch)
    cons_score = 15.0
    if any(tid in ("123456", "000000", "11223344", "00001122") for tid in entities.tx_ids):
        cons_score = 80.0
    if in_verified and (len(entities.mobile_phones) > 0 and url_score >= 70.0):
        cons_score = max(cons_score, 85.0)

    # 3e Context (unverified financial claim when no pending user tx)
    context_score = 50.0 if (fin_p >= 0.55 and len(entities.amounts) > 0 and not in_contacts) else 15.0

    # Weighted fusion matching Android VerdictFusionEngine.kt
    # Notice: if URL score is very high (>=80) or ML scam_p is high, Sender ID alone cannot clear it!
    ml_score = scam_p * 100.0
    fused = (
        0.48 * ml_score
        + 0.17 * sender_score
        + 0.15 * intent_score
        + 0.12 * url_score
        + 0.05 * cons_score
        + 0.03 * context_score
    )
    if url_score >= 85.0:
        fused = max(fused, 72.0)
    if entities.sender_type == "mobile" and not in_contacts and scam_p >= 0.45:
        fused = max(fused, 62.0)
    # Safeguard: never flag pure verified-sender or clean URL-free/amount-free OTP with low intent pressure
    if in_verified and entities.masked_otp_or_card and url_score < 20.0 and action_p < 0.35 and cred_p < 0.35:
        fused = min(fused, 25.0)
    elif (
        entities.sender_type != "mobile"
        and entities.masked_otp_or_card
        and not entities.urls
        and not entities.amounts
        and url_score < 20.0
        and action_p < 0.45
        and cred_p < 0.35
        and scam_p < 0.55
    ):
        fused = min(fused, 24.0)

    return {
        "fused_score": fused,
        "scam_p": scam_p,
        "action_p": action_p,
        "cred_p": cred_p,
        "fin_p": fin_p,
        "unc_p": unc_p,
        "url_score": url_score,
        "sender_score": sender_score,
        "needs_cloud_llm": (0.20 <= scam_p <= 0.80) or (unc_p >= 0.35) or (in_verified and url_score >= 30.0),
    }


def main() -> None:
    config = load_verified_config()
    train_rows = load_jsonl(DATA_DIR / "train_messages_egypt.jsonl")
    test_rows = load_jsonl(DATA_DIR / "test_messages_egypt.jsonl")

    # Verify zero overlap
    train_norm = {normalize_text(r["body"]) for r in train_rows}
    overlap = sum(1 for r in test_rows if normalize_text(r["body"]) in train_norm)
    assert overlap == 0, f"Found {overlap} overlapping messages between train and test!"

    tflite_path = ARTIFACTS_DIR / "sms_scam_classifier.tflite"
    interp = Interpreter(model_path=str(tflite_path))
    interp.allocate_tensors()
    in_idx = interp.get_input_details()[0]["index"]
    out_idx = interp.get_output_details()[0]["index"]

    # Evaluate on clear Safe (0) vs Scam (1) messages, and separately analyze borderline/suspicious rows
    binary_true: List[int] = []
    tflite_pred: List[int] = []
    fusion_pred: List[int] = []
    binary_rows: List[Dict] = []
    ambiguous_escalated = 0
    fused_scores_all: List[tuple] = []

    for r in test_rows:
        vec = vectorize_message(
            r["sender"], r["body"], config, in_contacts=bool(r.get("in_contacts", False))
        )[None, :]
        interp.set_tensor(in_idx, vec)
        interp.invoke()
        out = interp.get_tensor(out_idx)[0]
        sim = simulate_signal_fusion(r, out, config)
        fused_scores_all.append((r, sim))

        if sim["needs_cloud_llm"]:
            ambiguous_escalated += 1

        if r["label"] in ("safe", "scam"):
            y_t = 1 if r["label"] == "scam" else 0
            binary_true.append(y_t)
            # Prioritize low false negatives on money scams (threshold 0.45)
            tflite_pred.append(1 if sim["scam_p"] >= 0.45 else 0)
            fusion_pred.append(1 if sim["fused_score"] >= 45.0 else 0)
            binary_rows.append((r, y_t, sim))

    m_tflite = compute_metrics(binary_true, tflite_pred)
    m_fusion = compute_metrics(binary_true, fusion_pred)

    # Money scam FN analysis
    money_scam_rows = [(r, sim) for (r, yt, sim) in binary_rows if r.get("is_money_scam")]
    money_fn_tflite = [r["id"] for r, sim in money_scam_rows if sim["scam_p"] < 0.45]
    money_fn_fusion = [r["id"] for r, sim in money_scam_rows if sim["fused_score"] < 45.0]
    money_recall_fusion = 1.0 - (len(money_fn_fusion) / max(1, len(money_scam_rows)))

    # Hard negative legit errors
    fp_details = [
        {"id": r["id"], "category": r["category"], "sender": r["sender"], "fused": round(sim["fused_score"], 1), "scam_p": round(sim["scam_p"], 3), "body": r["body"]}
        for (r, yt, sim) in binary_rows
        if yt == 0 and sim["fused_score"] >= 45.0
    ]
    fn_details = [
        {"id": r["id"], "category": r["category"], "sender": r["sender"], "fused": round(sim["fused_score"], 1), "scam_p": round(sim["scam_p"], 3), "body": r["body"]}
        for (r, yt, sim) in binary_rows
        if yt == 1 and sim["fused_score"] < 45.0
    ]

    # Dialect accuracy
    dialect_stats: Dict[str, Dict[str, int]] = defaultdict(lambda: {"total": 0, "correct": 0})
    for (r, yt, sim) in binary_rows:
        d = r["dialect"]
        dialect_stats[d]["total"] += 1
        pred = 1 if sim["fused_score"] >= 45.0 else 0
        if pred == yt:
            dialect_stats[d]["correct"] += 1

    # 3-way routing view across ALL 245 messages (safe <35, suspicious/unsure 35..64, scam >=65)
    three_way = Counter()
    for r, sim in fused_scores_all:
        s = sim["fused_score"]
        pred_bucket = "safe" if s < 35.0 else ("suspicious_or_unsure" if s < 60.0 else "scam")
        three_way[(r["label"], pred_bucket)] += 1

    report = {
        "total_test_messages": len(test_rows),
        "binary_safe_vs_scam_count": len(binary_rows),
        "train_test_overlap": overlap,
        "tflite_only_metrics": m_tflite,
        "on_device_fusion_metrics": m_fusion,
        "money_scam_total": len(money_scam_rows),
        "money_scam_recall_fusion": money_recall_fusion,
        "money_scam_fn_ids_tflite": money_fn_tflite,
        "money_scam_fn_ids_fusion": money_fn_fusion,
        "cloud_llm_escalation_rate": ambiguous_escalated / len(test_rows),
        "dialect_accuracy_fusion": {
            k: round(v["correct"] / max(1, v["total"]), 4) for k, v in dialect_stats.items()
        },
        "three_way_matrix": {f"{k[0]} -> {k[1]}": v for k, v in sorted(three_way.items())},
        "false_positives": fp_details,
        "false_negatives": fn_details,
    }

    report_path = ARTIFACTS_DIR / "evaluation_report.json"
    with open(report_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)

    print("=== SMS Guard Held-Out Evaluation (Egypt, N =", len(test_rows), ") ===")
    print(f"Train/Test Overlap: {overlap}")
    print(f"TFLite Only  -> Prec={m_tflite['precision']:.3f} Recall={m_tflite['recall']:.3f} F1={m_tflite['f1']:.3f} Acc={m_tflite['accuracy']:.3f} CM=[TP={m_tflite['tp']}, FP={m_tflite['fp']}, FN={m_tflite['fn']}, TN={m_tflite['tn']}]")
    print(f"SignalFusion -> Prec={m_fusion['precision']:.3f} Recall={m_fusion['recall']:.3f} F1={m_fusion['f1']:.3f} Acc={m_fusion['accuracy']:.3f} CM=[TP={m_fusion['tp']}, FP={m_fusion['fp']}, FN={m_fusion['fn']}, TN={m_fusion['tn']}]")
    print(f"Money-Scam Recall (Fusion): {money_recall_fusion:.3f} ({len(money_scam_rows) - len(money_fn_fusion)}/{len(money_scam_rows)})")
    print(f"Cloud LLM Escalation Rate (ambiguous band): {ambiguous_escalated}/{len(test_rows)} ({100*ambiguous_escalated/len(test_rows):.1f}%)")
    print("Dialect accuracy:", report["dialect_accuracy_fusion"])
    if fp_details:
        print("False Positives:", [x["id"] for x in fp_details])
    if fn_details:
        print("False Negatives:", [x["id"] for x in fn_details])


if __name__ == "__main__":
    main()
