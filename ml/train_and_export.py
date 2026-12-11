"""Trains the multi-task Egyptian SMS scam & intent neural network and exports .tflite.

Model architecture (zero hardcoded keyword/template rules):
    Input [1, 2064] (2048 L2-normalized hashed char n-grams + 16 structural features)
      -> Dense(2064 -> 64) + ReLU
      -> Dense(64 -> 32)   + ReLU
      -> Dense(32 -> 5)    + Sigmoid
Outputs:
    [0] scam_probability
    [1] intent_action_pressure
    [2] intent_credential_request
    [3] intent_financial_claim
    [4] suspicious_uncertainty
"""

from __future__ import annotations

import csv
import json
import math
import re
import sqlite3
from pathlib import Path
from typing import Dict, List, Tuple

import numpy as np
from ai_edge_litert.interpreter import Interpreter

from export_tflite import export_mlp_to_tflite
from text_features import (
    N_HASH_BUCKETS,
    N_STRUCT_FEATURES,
    TOTAL_FEATURES,
    load_verified_config,
    normalize_text,
    vectorize_message,
)

ROOT_DIR = Path(__file__).resolve().parent
DATA_DIR = ROOT_DIR / "data"
ARTIFACTS_DIR = ROOT_DIR / "artifacts"
REPUTATION_DB = ROOT_DIR.parent / "backend" / "data" / "reputation.db"
LEARNED_PATTERNS_CSV = ROOT_DIR.parent / "backend" / "data" / "learned_patterns.csv"


def load_jsonl(path: Path) -> List[Dict]:
    rows: List[Dict] = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def sigmoid(x: np.ndarray) -> np.ndarray:
    x_clip = np.clip(x, -30.0, 30.0)
    return 1.0 / (1.0 + np.exp(-x_clip))


def train_mlp(
    x_train: np.ndarray,
    y_train: np.ndarray,
    sample_weights: np.ndarray,
    x_val: np.ndarray,
    y_val: np.ndarray,
    epochs: int = 75,
    batch_size: int = 32,
    lr: float = 0.0038,
    l2: float = 4e-4,
    seed: int = 42,
) -> Tuple[List[Tuple[np.ndarray, np.ndarray, str]], Dict[str, float]]:
    rng = np.random.default_rng(seed)
    in_dim = x_train.shape[1]
    h1, h2, out_dim = 64, 32, y_train.shape[1]

    # He / Xavier initialization
    w1 = (rng.standard_normal((in_dim, h1)) * math.sqrt(2.0 / in_dim)).astype(np.float32)
    b1 = np.zeros(h1, dtype=np.float32)
    w2 = (rng.standard_normal((h1, h2)) * math.sqrt(2.0 / h1)).astype(np.float32)
    b2 = np.zeros(h2, dtype=np.float32)
    w3 = (rng.standard_normal((h2, out_dim)) * math.sqrt(1.0 / h2)).astype(np.float32)
    b3 = np.zeros(out_dim, dtype=np.float32)

    params = [w1, b1, w2, b2, w3, b3]
    m_adam = [np.zeros_like(p) for p in params]
    v_adam = [np.zeros_like(p) for p in params]

    best_val_loss = float("inf")
    best_params = [p.copy() for p in params]
    step = 0
    n = x_train.shape[0]
    head_weights = np.array([2.0, 0.8, 0.8, 0.6, 0.5], dtype=np.float32)

    for epoch in range(1, epochs + 1):
        perm = rng.permutation(n)
        # Cosine LR decay
        cur_lr = lr * (0.2 + 0.8 * 0.5 * (1.0 + math.cos(math.pi * epoch / epochs)))

        for start in range(0, n, batch_size):
            idx = perm[start : start + batch_size]
            xb = x_train[idx]
            yb = y_train[idx]
            wb = sample_weights[idx][:, None]

            # Forward
            z1 = xb @ params[0] + params[1]
            a1 = np.maximum(0.0, z1)
            # Light inverted dropout on hidden activations during training
            drop1 = (rng.random(a1.shape) >= 0.15).astype(np.float32) / 0.85
            a1_d = a1 * drop1

            z2 = a1_d @ params[2] + params[3]
            a2 = np.maximum(0.0, z2)
            drop2 = (rng.random(a2.shape) >= 0.10).astype(np.float32) / 0.90
            a2_d = a2 * drop2

            logits = a2_d @ params[4] + params[5]
            probs = sigmoid(logits)

            # Weighted BCE gradient w.r.t. logits
            bs = xb.shape[0]
            dz3 = ((probs - yb) * wb * head_weights[None, :]) / bs
            dw3 = a2_d.T @ dz3 + l2 * params[4]
            db3 = np.sum(dz3, axis=0)

            da2 = (dz3 @ params[4].T) * drop2
            dz2 = da2 * (z2 > 0).astype(np.float32)
            dw2 = a1_d.T @ dz2 + l2 * params[2]
            db2 = np.sum(dz2, axis=0)

            da1 = (dz2 @ params[2].T) * drop1
            dz1 = da1 * (z1 > 0).astype(np.float32)
            dw1 = xb.T @ dz1 + l2 * params[0]
            db1 = np.sum(dz1, axis=0)

            grads = [dw1, db1, dw2, db2, dw3, db3]
            step += 1
            b1_adam, b2_adam, eps = 0.9, 0.999, 1e-8
            for i in range(len(params)):
                m_adam[i] = b1_adam * m_adam[i] + (1.0 - b1_adam) * grads[i]
                v_adam[i] = b2_adam * v_adam[i] + (1.0 - b2_adam) * (grads[i] ** 2)
                m_hat = m_adam[i] / (1.0 - b1_adam ** step)
                v_hat = v_adam[i] / (1.0 - b2_adam ** step)
                params[i] -= cur_lr * m_hat / (np.sqrt(v_hat) + eps)

        # Evaluate validation loss
        vh1 = np.maximum(0.0, x_val @ params[0] + params[1])
        vh2 = np.maximum(0.0, vh1 @ params[2] + params[3])
        vp = np.clip(sigmoid(vh2 @ params[4] + params[5]), 1e-6, 1.0 - 1e-6)
        val_bce = -np.mean(
            (y_val * np.log(vp) + (1.0 - y_val) * np.log(1.0 - vp)) * head_weights[None, :]
        )
        if val_bce < best_val_loss:
            best_val_loss = float(val_bce)
            best_params = [p.copy() for p in params]

    layers = [
        (best_params[0], best_params[1], "relu"),
        (best_params[2], best_params[3], "relu"),
        (best_params[4], best_params[5], "sigmoid"),
    ]
    return layers, {"best_val_loss": best_val_loss}


def _hydrate_canonical_pattern(text: str) -> str:
    """Restores realistic SMS entities so vectorize_message extracts proper URL/phone/digit structure."""
    s = re.sub(r"<URL:([^>\s]+)>", lambda m: f"https://{m.group(1)}", text, flags=re.IGNORECASE)
    s = re.sub(r"<URL>", "https://example.com", s, flags=re.IGNORECASE)
    s = re.sub(r"<PHONE>", "01012345678", s, flags=re.IGNORECASE)
    s = re.sub(r"<DATE>", "15-12-2026", s, flags=re.IGNORECASE)
    s = re.sub(r"<NUM>", "1500", s, flags=re.IGNORECASE)
    s = s.replace("[otp]", "482910").replace("[OTP]", "482910")
    s = s.replace("[card]", "4111111111111111").replace("[CARD]", "4111111111111111")
    s = s.replace("[account]", "1000200030004000").replace("[ACCOUNT]", "1000200030004000")
    s = s.replace("[user_phone]", "01012345678").replace("[USER_PHONE]", "01012345678")
    return s


def _resolve_sender_from_bucket(sender_bucket: str, config: Dict) -> str:
    head = sender_bucket.split("|", 1)[0].strip()
    if head.startswith("verified:"):
        brand_id = head[len("verified:") :]
        for p in config.get("providers", []):
            if p.get("brand_id") == brand_id and p.get("official_sender_ids"):
                return str(p["official_sender_ids"][0])
    if head == "type:mobile":
        return "01099887766"
    if head == "type:short_code":
        return "19623"
    return "ServiceInfo"


def _read_raw_learned_rows(db_path: Path, csv_path: Path) -> Tuple[List[Dict], str]:
    """Reads authoritative learned patterns from reputation.db when present, else falls back to CSV."""
    if db_path.exists():
        try:
            conn = sqlite3.connect(str(db_path))
            conn.row_factory = sqlite3.Row
            tbl = conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='learned_sms_patterns'"
            ).fetchone()
            if tbl is not None:
                db_rows = [
                    {
                        "verdict": r["verdict"],
                        "source": r["source"],
                        "canonical_pattern": r["canonical_pattern"],
                        "risk_score": r["risk_score"],
                        "hit_count": r["hit_count"],
                        "sender_bucket": r["sender_bucket"],
                        "scam_type": r["scam_type"],
                    }
                    for r in conn.execute("SELECT * FROM learned_sms_patterns").fetchall()
                ]
                conn.close()
                return db_rows, db_path.name
            conn.close()
        except Exception:
            pass

    if not csv_path.exists():
        return [], ""
    try:
        with open(csv_path, "r", encoding="utf-8-sig", newline="") as f:
            return list(csv.DictReader(f)), csv_path.name
    except Exception:
        return [], ""


def load_learned_patterns_rows(
    csv_path: Path,
    config: Dict,
    existing_norm_bodies: set[str],
    heldout_norm_bodies: set[str],
    max_safe_rows: int = 40,
    db_path: Path = REPUTATION_DB,
) -> Tuple[List[Dict], str]:
    """Loads verified/high-confidence runtime patterns from SQLite (authoritative) or CSV."""
    raw_rows, origin_name = _read_raw_learned_rows(db_path, csv_path)
    if not raw_rows:
        return [], origin_name

    rows_safe: List[Dict] = []
    rows_risky: List[Dict] = []
    try:
        for idx, r in enumerate(raw_rows, start=1):
            verdict = (r.get("verdict") or "").strip().lower()
            source = (r.get("source") or "").strip().lower()
            canonical = (r.get("canonical_pattern") or "").strip()
            if not canonical or verdict not in ("safe", "scam", "suspicious"):
                continue
            try:
                risk_score = int(float(r.get("risk_score") or 50))
                hit_count = int(float(r.get("hit_count") or 1))
            except ValueError:
                continue

            is_user = source == "user_confirmed"
            if not is_user:
                if verdict == "safe" and risk_score > 22:
                    continue
                if verdict == "scam" and risk_score < 78:
                    continue
                if verdict == "suspicious" and risk_score < 60:
                    continue

            hydrated = _hydrate_canonical_pattern(canonical)
            norm_hydrated = normalize_text(hydrated)
            if norm_hydrated in heldout_norm_bodies or norm_hydrated in existing_norm_bodies:
                continue
            existing_norm_bodies.add(norm_hydrated)

            sender = _resolve_sender_from_bucket(r.get("sender_bucket") or "", config)
            base_weight = 2.0 if is_user else min(1.85, 0.75 + 0.15 * math.log1p(max(1, hit_count)))
            scam_target = 1.0 if verdict == "scam" else (0.65 if verdict == "suspicious" else 0.0)
            entry = {
                "id": f"learned_{idx:04d}",
                "sender": sender,
                "body": hydrated,
                "label": verdict,
                "category": f"learned_{(r.get('scam_type') or 'unknown')}",
                "is_money_scam": verdict == "scam",
                "in_contacts": False,
                "custom_weight": float(base_weight),
                "targets": {
                    "scam": scam_target,
                    "action_pressure": 0.9 if verdict == "scam" else (0.65 if verdict == "suspicious" else 0.0),
                    "cred_request": 0.5 if verdict == "scam" else 0.0,
                    "financial_claim": 0.6 if verdict != "safe" else 0.2,
                    "uncertain": 1.0 if verdict == "suspicious" else 0.0,
                },
            }
            if verdict == "safe":
                rows_safe.append(entry)
            else:
                rows_risky.append(entry)
    except Exception:
        return [], origin_name

    rows_safe.sort(key=lambda x: x["custom_weight"], reverse=True)
    return rows_risky + rows_safe[:max_safe_rows], origin_name


def main() -> None:
    ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
    config = load_verified_config()
    train_rows = load_jsonl(DATA_DIR / "train_messages_egypt.jsonl")
    heldout_path = DATA_DIR / "test_messages_egypt.jsonl"
    heldout_norm = (
        {normalize_text(r["body"]) for r in load_jsonl(heldout_path)}
        if heldout_path.exists()
        else set()
    )
    train_norm = {normalize_text(r["body"]) for r in train_rows}
    csv_learned_rows, learned_origin = load_learned_patterns_rows(
        LEARNED_PATTERNS_CSV,
        config,
        existing_norm_bodies=train_norm,
        heldout_norm_bodies=heldout_norm,
        db_path=REPUTATION_DB,
    )
    if csv_learned_rows:
        train_rows = train_rows + csv_learned_rows
        print(f"Merged {len(csv_learned_rows)} real-world rows from {learned_origin}")

    x_all = np.stack(
        [
            vectorize_message(
                r["sender"], r["body"], config, in_contacts=bool(r.get("in_contacts", False))
            )
            for r in train_rows
        ],
        axis=0,
    ).astype(np.float32)

    y_all = np.array(
        [
            [
                r["targets"]["scam"],
                r["targets"]["action_pressure"],
                r["targets"]["cred_request"],
                r["targets"]["financial_claim"],
                r["targets"]["uncertain"],
            ]
            for r in train_rows
        ],
        dtype=np.float32,
    )
    # Mild label smoothing keeps TFLite probabilities well-calibrated instead of 0.000/1.000 saturation
    y_all = y_all * 0.94 + 0.03

    # Extra penalty for false negatives on money scams and false positives on tricky legit alerts
    sample_weights = np.ones(len(train_rows), dtype=np.float32)
    for i, r in enumerate(train_rows):
        if "custom_weight" in r:
            sample_weights[i] = float(r["custom_weight"])
        elif r.get("is_money_scam"):
            sample_weights[i] = 1.65
        elif r.get("category") in ("legit_tricky_warning", "legit_otp"):
            sample_weights[i] = 1.45

    rng = np.random.default_rng(2026)
    perm = rng.permutation(len(train_rows))
    val_count = max(40, int(0.15 * len(train_rows)))
    val_idx, tr_idx = perm[:val_count], perm[val_count:]

    layers, metrics = train_mlp(
        x_all[tr_idx],
        y_all[tr_idx],
        sample_weights[tr_idx],
        x_all[val_idx],
        y_all[val_idx],
    )

    tflite_path = ARTIFACTS_DIR / "sms_scam_classifier.tflite"
    model_bytes = export_mlp_to_tflite(layers, str(tflite_path))

    # Verify TFLite runtime parity
    interp = Interpreter(model_content=model_bytes)
    interp.allocate_tensors()
    in_idx = interp.get_input_details()[0]["index"]
    out_idx = interp.get_output_details()[0]["index"]

    max_diff = 0.0
    for i in val_idx[:15]:
        inp = x_all[i : i + 1]
        interp.set_tensor(in_idx, inp)
        interp.invoke()
        tfl_out = interp.get_tensor(out_idx)[0]
        h1 = np.maximum(0.0, inp @ layers[0][0] + layers[0][1])
        h2 = np.maximum(0.0, h1 @ layers[1][0] + layers[1][1])
        np_out = sigmoid(h2 @ layers[2][0] + layers[2][1])[0]
        max_diff = max(max_diff, float(np.max(np.abs(tfl_out - np_out))))

    metadata = {
        "model_version": "1.0.0",
        "total_features": TOTAL_FEATURES,
        "hash_buckets": N_HASH_BUCKETS,
        "struct_features": N_STRUCT_FEATURES,
        "outputs": [
            "scam_probability",
            "intent_action_pressure",
            "intent_credential_request",
            "intent_financial_claim",
            "suspicious_uncertainty",
        ],
        "ambiguity_band": {"low": 0.28, "high": 0.78},
        "best_val_loss": metrics["best_val_loss"],
        "tflite_parity_max_diff": max_diff,
        "model_size_bytes": len(model_bytes),
        "learned_csv_samples_merged": len(csv_learned_rows),
    }
    with open(ARTIFACTS_DIR / "model_metadata.json", "w", encoding="utf-8") as f:
        json.dump(metadata, f, indent=2, ensure_ascii=False)

    # Save cross-language feature parity vectors for Android JVM tests
    parity_samples = [
        {"sender": "VF-Cash", "body": "تم استلام 1500 جنيه من 01012345678 رصيدك 2500 جنيه رقم العملية 99887766", "in_contacts": False},
        {"sender": "01094827163", "body": "معلش حولتلك 2000 جنيه بالغلط رجعهم ع 01094827163", "in_contacts": False},
        {"sender": "NBE", "body": "رمز التحقق OTP هو 849201 لا تشاركه مع أحد", "in_contacts": False},
        {"sender": "InstaPay", "body": "فـ و د ا فـ و ن كاش: اضغط https://vfcash-eg.xyz/kyc فورا", "in_contacts": False},
        {"sender": "01192837461", "body": "m3lsh ya basha 7aweltlk 650 gneh belghalat raga3hom 3la 01192837461", "in_contacts": False},
        {"sender": "01022114433", "body": "ازيك يا أحمد ابعتلي اللوكيشن", "in_contacts": True},
        {"sender": "Yango", "body": "Your confirmation code: 651-103.", "in_contacts": False},
        {"sender": "Oriflame EG", "body": "We're sending you telephone verification code for 00201032333456. Visit your profile.", "in_contacts": False},
        {"sender": "Verify", "body": "رمز التحقق هو 𝟟７𝟠𝟭 صالح لمدة 5 دقائق", "in_contacts": False},
        {"sender": "we-data", "body": "عرض باقة الإنترنت المنزلي بـ 25 جنيه عبر https://www.wa3i.net", "in_contacts": False},
    ]
    parity_out = []
    for s in parity_samples:
        vec = vectorize_message(s["sender"], s["body"], config, in_contacts=s["in_contacts"])
        interp.set_tensor(in_idx, vec[None, :])
        interp.invoke()
        pred = interp.get_tensor(out_idx)[0].tolist()
        parity_out.append({
            **s,
            "vector_head16": vec[:16].tolist(),
            "struct_tail16": vec[N_HASH_BUCKETS:].tolist(),
            "l2_norm": float(np.linalg.norm(vec)),
            "tflite_outputs": pred,
        })
    with open(ARTIFACTS_DIR / "parity_vectors.json", "w", encoding="utf-8") as f:
        json.dump(parity_out, f, indent=2, ensure_ascii=False)

    print(f"Exported TFLite model ({len(model_bytes)} bytes) -> {tflite_path}")
    print(f"Val loss={metrics['best_val_loss']:.4f}, LiteRT max_diff={max_diff:.2e}")


if __name__ == "__main__":
    main()
