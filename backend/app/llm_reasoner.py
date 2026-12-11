"""LLM Reasoning Layer client (Gemini / OpenAI / Ollama) with strict JSON validation."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, Optional

import httpx
from pydantic import ValidationError

from .config import Settings, get_settings, load_verified_senders_config
from .schemas import (
    AnalyzeRequest,
    ConsistencyAssessment,
    IntentAssessment,
    LlmVerdictResponse,
    ReputationLookupResponse,
    UrlCheckResponse,
)


def _load_system_prompt(prompts_dir: Path) -> str:
    main_p = prompts_dir / "sms_verdict_system_prompt.md"
    intent_p = prompts_dir / "intent_system_prompt.md"
    parts = []
    if main_p.exists():
        parts.append(main_p.read_text(encoding="utf-8"))
    if intent_p.exists():
        parts.append(intent_p.read_text(encoding="utf-8"))
    return "\n\n---\n\n".join(parts)


def _strip_json_fences(raw: str) -> str:
    s = raw.strip()
    s = re.sub(r"<think>.*?</think>", "", s, flags=re.DOTALL | re.IGNORECASE).strip()
    s = re.sub(r"^```(?:json)?\s*", "", s, flags=re.IGNORECASE)
    s = re.sub(r"\s*```$", "", s)
    s = s.strip()
    if not s.startswith("{"):
        start = s.find("{")
        end = s.rfind("}")
        if start != -1 and end > start:
            s = s[start : end + 1]
    return s


def _coerce_llm_payload(parsed: Dict[str, Any]) -> Dict[str, Any]:
    """Normalizes common minor LLM JSON format variations while keeping strict schema compliance."""
    out = dict(parsed)
    conf = out.get("confidence", 0.7)
    if isinstance(conf, str):
        conf_map = {"high": 0.9, "medium": 0.65, "low": 0.35}
        out["confidence"] = conf_map.get(conf.strip().lower(), 0.7)
    elif isinstance(conf, (int, float)) and conf > 1.0:
        out["confidence"] = min(1.0, float(conf) / 100.0)

    for list_field in ("reasons", "what_to_verify"):
        val = out.get(list_field)
        if isinstance(val, str) and val.strip():
            out[list_field] = [val.strip()]
        elif isinstance(val, list):
            out[list_field] = [str(x).strip() for x in val if str(x).strip()][:6]

    if not out.get("reasons"):
        out["reasons"] = ["تم تحليل نص الرسالة وسياقها من خلال نموذج الذكاء الاصطناعي."]
    if not out.get("what_to_verify"):
        out["what_to_verify"] = ["تأكد دايماً من الرصيد وسجل العمليات من التطبيق الرسمي فقط."]
    if not out.get("recommended_action"):
        out["recommended_action"] = "راجع التطبيق الرسمي قبل اتخاذ أي إجراء."
    if not out.get("scam_type"):
        out["scam_type"] = "unknown_suspicious"
    else:
        out["scam_type"] = (
            str(out["scam_type"]).strip().lower().replace("-", "_").replace(" ", "_")[:64]
        )

    verdict_str = str(out.get("verdict", "unsure")).strip().lower()
    if verdict_str not in ("safe", "suspicious", "scam", "unsure"):
        verdict_str = "unsure"
    out["verdict"] = verdict_str

    try:
        rs = int(round(float(out.get("risk_score", 50))))
    except Exception:
        rs = 50
    if 0 < rs <= 10 and verdict_str in ("scam", "suspicious", "unsure"):
        rs *= 10
    if verdict_str == "scam":
        rs = max(72, min(99, rs))
    elif verdict_str == "suspicious":
        rs = max(42, min(74, rs))
    elif verdict_str == "unsure":
        rs = max(28, min(60, rs))
    else:
        rs = max(3, min(30, rs))
    out["risk_score"] = rs

    intent = out.get("intent_assessment")
    if isinstance(intent, dict):
        try:
            isc = int(round(float(intent.get("score", rs))))
        except Exception:
            isc = rs
        if 0 < isc <= 10 and str(intent.get("category", "")).lower() != "informational":
            isc *= 10
        intent["score"] = max(0, min(100, isc))

    cons = out.get("consistency_assessment")
    if isinstance(cons, dict):
        plausible = bool(cons.get("plausible", verdict_str == "safe"))
        try:
            csc = int(round(float(cons.get("score", 20 if plausible else 80))))
        except Exception:
            csc = 20 if plausible else 80
        if not plausible and csc < 50:
            csc = max(70, 100 - csc * 10 if csc <= 10 else 100 - csc)
        elif plausible and csc > 50 and verdict_str == "safe":
            csc = 15
        cons["score"] = max(0, min(100, csc))
    return out


def _enforce_epistemic_rules(verdict: LlmVerdictResponse) -> LlmVerdictResponse:
    """Enforces mandatory prompt safety constraints (never claim 100% safe)."""
    risk = max(3, min(99, verdict.risk_score)) if verdict.verdict == "safe" else verdict.risk_score
    conf = min(0.96, verdict.confidence)
    return verdict.model_copy(update={"risk_score": risk, "confidence": round(conf, 3)})


def _infer_fallback_category(
    req: AnalyzeRequest,
    verdict: str,
    url_res: UrlCheckResponse,
    provider_category: Optional[str] = None,
) -> str:
    cat = (provider_category or "").strip().lower()
    if verdict == "safe":
        msg_text = req.sanitized_message or ""
        if "[OTP]" in msg_text:
            return "legit_otp"
        if cat == "otp_service":
            return "legit_otp" if "[OTP]" in msg_text else "account_notice"
        if cat == "telecom":
            return "telecom_bill" if (req.entities.stated_balances and not req.entities.urls) else "telecom_offer"
        if cat == "bank":
            return "legit_transaction" if (req.entities.amounts or req.entities.stated_balances) else "bank_notification"
        if cat in ("wallet", "payment_network"):
            return "legit_transaction" if (req.entities.amounts or req.entities.stated_balances) else "legit_service"
        if cat == "delivery":
            return "delivery_notice"
        if cat == "ecommerce":
            return "ecommerce_retail"
        if cat == "healthcare":
            return "healthcare_notice"
        if cat == "education":
            return "education_notice"
        if cat == "entertainment":
            return "entertainment_media"
        if cat in ("govt", "utility"):
            return "govt_utility"
        if req.sender.sender_type == "mobile":
            return "personal_chat"
        return "legit_service"

    if url_res.findings:
        return "wallet_phishing"
    if req.on_device_ml.intent_credential_request >= 0.55:
        return "credential_harvesting"
    if cat == "delivery":
        return "fake_delivery_fee"
    if cat == "bank":
        return "bank_impersonation"
    if cat == "telecom":
        return "fake_telecom_offer"
    if req.entities.amounts or req.on_device_ml.intent_financial_claim >= 0.50:
        return "fake_transfer_mistake"
    return "unknown_suspicious"


def _deterministic_signal_fallback(
    req: AnalyzeRequest,
    url_res: UrlCheckResponse,
    rep_res: ReputationLookupResponse,
    reason_note: str = "التحليل تم بمحرك الإشارات الاحتياطي (الخادم السحابي للذكاء الاصطناعي غير مفعّل بمفتاح API)",
    provider_category: Optional[str] = None,
) -> LlmVerdictResponse:
    """Honest, signal-based fallback when LLM API keys are not yet configured."""
    ml = req.on_device_ml
    base_score = ml.scam_probability * 100.0
    max_sig = max([s.score for s in req.local_signals if s.score >= 0] + [0.0])
    combined = 0.50 * base_score + 0.25 * url_res.max_risk_score + 0.15 * rep_res.overall_risk_score + 0.10 * max_sig

    if url_res.max_risk_score >= 80.0:
        combined = max(combined, 78.0)
    if rep_res.overall_risk_score >= 70.0:
        combined = max(combined, 74.0)

    cat = (provider_category or "").strip().lower()
    is_financial_cat = cat in ("", "wallet", "bank", "payment_network")

    if combined >= 68.0:
        verdict = "scam"
        scam_type = _infer_fallback_category(req, verdict, url_res, provider_category)
        action = "ما تنفذش أي طلب في الرسالة، وما تضغطش على روابط، وتأكد بنفسك من التطبيق الرسمي بس."
    elif combined >= 40.0 or (0.30 <= ml.scam_probability <= 0.72):
        verdict = "unsure" if combined < 55.0 else "suspicious"
        scam_type = _infer_fallback_category(req, verdict, url_res, provider_category)
        action = (
            "الرسالة فيها علامات تستدعي الحذر. تأكد بنفسك من التطبيق الرسمي قبل أي تصرف."
            if is_financial_cat
            else "راجع الرسالة بحذر وما تفتحش روابط أو تشارك أي بيانات قبل ما تتأكد من الخدمة الرسمية."
        )
    else:
        verdict = "safe"
        scam_type = _infer_fallback_category(req, verdict, url_res, provider_category)
        if scam_type == "legit_otp":
            action = "ده كود تحقق/تفعيل — استخدمه بنفسك جوا الخدمة اللي طلبتها فقط وما تشاركوش مع أي شخص."
        elif is_financial_cat:
            action = "مؤشرات الرسالة طبيعية مبدئياً، وبرضه دايماً راجع التطبيق الرسمي في أي معاملة مالية."
        else:
            action = "مؤشرات الرسالة طبيعية ومفيش علامات خطر واضحة."

    reasons = [s.reason_ar for s in req.local_signals if s.triggered][:3]
    if url_res.findings and url_res.max_risk_score >= 50:
        reasons.append(url_res.summary_reason_ar)
    if not reasons:
        reasons = [reason_note]

    if scam_type == "legit_otp":
        verify_steps = [
            "استخدم الكود جوا التطبيق أو الموقع اللي انت فتحته بنفسك، وما تبعتوش لأي حد مهما كان.",
            "لو ما طلبتش كود تفعيل، تجاهل الرسالة تماماً.",
        ]
    elif not is_financial_cat:
        verify_steps = [
            "لو حابب تتأكد، راجع حسابك أو الخدمة من التطبيق أو الموقع الرسمي بنفسك.",
            "ما تضغطش على روابط مختصرة أو مجهولة إلا لو متأكد إنك طالب الخدمة.",
        ]
    else:
        verify_steps = [
            "افتح تطبيق البنك أو المحفظة الرسمي بنفسك (مش من أي رابط في الرسالة) وراجع الرصيد وآخر العمليات.",
            "لو شاكك في الرسالة، اتصل بالخط الساخن الرسمي للجهة مش بأي رقم مكتوب جوا الرسالة.",
        ]

    return _enforce_epistemic_rules(
        LlmVerdictResponse(
            verdict=verdict,
            risk_score=int(round(min(98.0, max(5.0, combined)))),
            confidence=0.62,
            scam_type=scam_type,
            reasons=reasons[:5],
            what_to_verify=verify_steps,
            recommended_action=action,
            intent_assessment=IntentAssessment(
                score=int(round((0.55 * ml.intent_action_pressure + 0.45 * ml.intent_credential_request) * 100)),
                category="action_pressure" if ml.intent_action_pressure > 0.5 else "informational",
                reason_egyptian_arabic="تقييم النية المبدئي من النموذج المحلي بناءً على وجود ضغط للتصرف أو طلب بيانات سرية.",
            ),
            consistency_assessment=ConsistencyAssessment(
                score=int(round(max_sig)),
                plausible=combined < 50.0,
                reason_egyptian_arabic=reason_note,
            ),
            used_fallback=True,
        )
    )


def _levenshtein_distance(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i]
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[-1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def _deleet_sender(input_s: str, one_as_i: bool = True) -> str:
    cleaned = re.sub(r"[^a-z0-9@$]", "", (input_s or "").strip().lower())
    trans = {"0": "o", "1": "i" if one_as_i else "l", "3": "e", "4": "a", "5": "s", "@": "a", "$": "s"}
    return "".join(trans.get(ch, ch) for ch in cleaned)


_SHARED_SENDER_SUFFIXES = (
    "egypt", "data", "bank", "cash", "pay", "mobile", "store",
    "app", "online", "offers", "business", "support", "info",
)
_GENERIC_OTP_SENDER_KEYS = {
    "verify", "notice", "content", "parent", "signal", "ding",
    "qsms", "authmsg", "onetimemsg", "cloudotp", "infosms", "bwsms",
}


def _detect_sender_lookalike(sender_raw: str, providers: list[dict]) -> Optional[Dict[str, Any]]:
    raw_s = (sender_raw or "").strip()
    if not raw_s or all(ch.isdigit() or ch in "+- " for ch in raw_s):
        return None
    raw_key = re.sub(r"[^a-z0-9]", "", raw_s.lower())
    if len(raw_key) < 3:
        return None
    leet_i = _deleet_sender(raw_s, one_as_i=True)
    leet_l = _deleet_sender(raw_s, one_as_i=False)
    best: Optional[Dict[str, Any]] = None

    for p in providers:
        for sid in p.get("official_sender_ids", []):
            sid_s = str(sid).strip()
            off_key = re.sub(r"[^a-z0-9]", "", sid_s.lower())
            if len(off_key) < 3 or sid_s.isdigit():
                continue
            if raw_key == off_key:
                return None
            if raw_key.startswith(off_key):
                suffix = raw_key[len(off_key):]
                if suffix and suffix.isdigit():
                    continue
            off_leet = _deleet_sender(sid_s, one_as_i=True)
            sim = 0.0
            is_typo_mutation = True
            if leet_i == off_leet or leet_l == off_leet:
                sim = 0.96
            elif raw_key.startswith(off_key) and len(raw_key[len(off_key):]) >= 2:
                sim = 0.72
                is_typo_mutation = False
            elif len(off_key) >= 6 and off_key in raw_key:
                sim = 0.72
                is_typo_mutation = False
            elif off_key not in _GENERIC_OTP_SENDER_KEYS and len(raw_key) >= 5 and len(off_key) >= 5:
                shared_sfx = next(
                    (sfx for sfx in _SHARED_SENDER_SUFFIXES if raw_key.endswith(sfx) and off_key.endswith(sfx)),
                    None,
                )
                if shared_sfx is not None:
                    core_raw = raw_key[: -len(shared_sfx)]
                    core_off = off_key[: -len(shared_sfx)]
                    if len(core_raw) >= 4 and len(core_off) >= 4:
                        cd = _levenshtein_distance(core_raw, core_off)
                        cs = 1.0 - (cd / max(len(core_raw), len(core_off)))
                        if cd <= 2 and cs >= 0.65:
                            sim = cs
                else:
                    d = min(
                        _levenshtein_distance(raw_key, off_key),
                        _levenshtein_distance(leet_i, off_leet),
                        _levenshtein_distance(leet_l, off_leet),
                    )
                    s = 1.0 - (d / max(len(raw_key), len(off_key)))
                    if d <= 2 and s >= 0.70:
                        sim = s
            best_sim = float((best or {}).get("similarity", 0.0))
            better = sim > best_sim or (
                sim > 0.0
                and is_typo_mutation
                and best is not None
                and not best.get("is_typo_mutation", True)
                and sim >= 0.70
            )
            if better:
                best = {
                    "impersonated_brand_id": p.get("brand_id"),
                    "display_name_ar": p.get("display_name_ar"),
                    "closest_official_sender_id": sid_s,
                    "similarity": round(sim, 3),
                    "is_typo_mutation": is_typo_mutation,
                }
    if best and not best.get("is_typo_mutation", True):
        return None
    return best


async def reason_with_llm(
    req: AnalyzeRequest,
    url_res: UrlCheckResponse,
    rep_res: ReputationLookupResponse,
    settings: Optional[Settings] = None,
) -> LlmVerdictResponse:
    st = settings or get_settings()
    provider = st.llm_provider

    system_prompt = _load_system_prompt(st.prompts_dir)
    matched_provider_info = None
    sender_lookalike_warning = None
    try:
        cfg = load_verified_senders_config(st.verified_config_path)
        providers = cfg.get("providers", [])
        if req.sender.matched_brand_id:
            for p in providers:
                if p.get("brand_id") == req.sender.matched_brand_id:
                    matched_provider_info = {
                        "brand_id": p.get("brand_id"),
                        "display_name_ar": p.get("display_name_ar"),
                        "category": p.get("category"),
                        "official_domains": p.get("official_domains", []),
                        "official_hotlines": p.get("official_hotlines", []),
                        "ussd_verification_code": p.get("ussd_verification_code"),
                        "sender_id_spoofable": p.get("sender_id_spoofable", True),
                    }
                    break
        elif req.sender.sender_type == "alphanumeric":
            sender_lookalike_warning = _detect_sender_lookalike(req.sender.raw, providers)
    except Exception:
        matched_provider_info = None
        sender_lookalike_warning = None

    user_payload = {
        "sanitized_message": req.sanitized_message,
        "sender": req.sender.model_dump(),
        "matched_provider_info": matched_provider_info,
        "sender_lookalike_warning": sender_lookalike_warning,
        "entities": req.entities.model_dump(),
        "on_device_ml": req.on_device_ml.model_dump(),
        "local_signals": [s.model_dump() for s in req.local_signals],
        "server_url_analysis": url_res.model_dump(),
        "community_reputation": rep_res.model_dump(),
        "user_expected_transaction": req.user_expected_transaction,
    }
    user_prompt = json.dumps(user_payload, ensure_ascii=False, indent=2)

    raw_json: Optional[str] = None
    try:
        if provider == "gemini" and st.gemini_api_key:
            from google import genai
            from google.genai import types

            client = genai.Client(api_key=st.gemini_api_key)
            resp = client.models.generate_content(
                model=st.llm_model or "gemini-2.5-flash",
                contents=user_prompt,
                config=types.GenerateContentConfig(
                    system_instruction=system_prompt,
                    temperature=0.1,
                    response_mime_type="application/json",
                ),
            )
            raw_json = resp.text

        elif provider in ("internlm", "openai"):
            api_key = (
                st.internlm_api_key or st.openai_api_key
                if provider == "internlm"
                else st.openai_api_key
            )
            base_url = (
                st.internlm_base_url or st.openai_base_url
                if provider == "internlm"
                else st.openai_base_url
            )
            if api_key:
                from openai import AsyncOpenAI

                client_kwargs: Dict[str, Any] = {"api_key": api_key, "timeout": 30.0}
                if base_url:
                    client_kwargs["base_url"] = base_url
                client = AsyncOpenAI(**client_kwargs)
                model_name = st.llm_model or (
                    "intern-latest" if provider == "internlm" else "gpt-4o-mini"
                )
                messages = [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ]
                extra = {"thinking_mode": False} if provider == "internlm" else {}
                try:
                    resp = await client.chat.completions.create(
                        model=model_name,
                        temperature=0.1,
                        max_tokens=750,
                        response_format={"type": "json_object"},
                        extra_body=extra or None,
                        messages=messages,
                    )
                except Exception:
                    resp = await client.chat.completions.create(
                        model=model_name,
                        temperature=0.1,
                        max_tokens=750,
                        extra_body=extra or None,
                        messages=messages,
                    )
                raw_json = resp.choices[0].message.content

        elif provider == "ollama":
            async with httpx.AsyncClient(timeout=25.0) as client:
                r = await client.post(
                    f"{st.ollama_base_url.rstrip('/')}/api/chat",
                    json={
                        "model": st.llm_model or "qwen2.5:7b",
                        "stream": False,
                        "format": "json",
                        "messages": [
                            {"role": "system", "content": system_prompt},
                            {"role": "user", "content": user_prompt},
                        ],
                    },
                )
                if r.status_code == 200:
                    raw_json = r.json().get("message", {}).get("content")
    except Exception:
        raw_json = None

    if not raw_json:
        return _deterministic_signal_fallback(
            req,
            url_res,
            rep_res,
            provider_category=(matched_provider_info or {}).get("category"),
        )

    try:
        parsed = json.loads(_strip_json_fences(raw_json))
        coerced = _coerce_llm_payload(parsed)
        verdict = LlmVerdictResponse.model_validate(coerced)
        return _enforce_epistemic_rules(verdict)
    except (json.JSONDecodeError, ValidationError):
        return _deterministic_signal_fallback(
            req,
            url_res,
            rep_res,
            reason_note="تعذر قراءة رد الذكاء الاصطناعي بصيغة JSON القياسية، فتم تطبيق التقييم الاحتياطي",
            provider_category=(matched_provider_info or {}).get("category"),
        )
