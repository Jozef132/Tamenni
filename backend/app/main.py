"""FastAPI backend proxy for SMS Guard (zero raw SMS persistence, no hardcoded API keys)."""

from __future__ import annotations

from fastapi import Depends, FastAPI, HTTPException

from .config import Settings, get_settings, load_verified_senders_config
from .federated_model import FederatedModelStore
from .llm_reasoner import reason_with_llm
from .pattern_cache import PatternCacheStore
from .privacy_guard import enforce_pii_sanitization
from .reputation_db import ReputationStore
from .schemas import (
    AnalyzeRequest,
    AnalyzeResponse,
    FamilyAlertRequest,
    FederatedUpdateRequest,
    GlobalWeightsResponse,
    LlmVerdictResponse,
    PatternFeedbackRequest,
    ReputationLookupRequest,
    ReputationLookupResponse,
    ReputationReportRequest,
    UrlCheckRequest,
    UrlCheckResponse,
)
from .url_analyzer import analyze_urls

app = FastAPI(
    title="SMS Guard Backend Proxy",
    version="1.0.0",
    description="Privacy-preserving Egyptian SMS fraud analysis proxy (URL inspection, community hashes, LLM reasoning).",
)


def get_reputation_store(settings: Settings = Depends(get_settings)) -> ReputationStore:
    return ReputationStore(settings.reputation_db_path, settings.reputation_hash_salt)


def get_federated_store(settings: Settings = Depends(get_settings)) -> FederatedModelStore:
    return FederatedModelStore(settings.reputation_db_path)


def get_pattern_cache(settings: Settings = Depends(get_settings)) -> PatternCacheStore:
    return PatternCacheStore(settings.reputation_db_path, settings.learned_patterns_csv_path)


@app.get("/health")
async def health(settings: Settings = Depends(get_settings)) -> dict:
    llm_configured = (
        (settings.llm_provider == "internlm" and bool(settings.internlm_api_key or settings.openai_api_key))
        or (settings.llm_provider == "gemini" and bool(settings.gemini_api_key))
        or (settings.llm_provider == "openai" and bool(settings.openai_api_key))
        or (settings.llm_provider == "ollama")
    )
    return {
        "status": "ok",
        "llm_provider": settings.llm_provider,
        "llm_model": settings.llm_model,
        "llm_configured": llm_configured,
        "safe_browsing_enabled": bool(settings.google_safe_browsing_key),
        "virustotal_enabled": bool(settings.virustotal_api_key),
    }


@app.get("/v1/config/verified-senders")
async def get_verified_senders_config(settings: Settings = Depends(get_settings)) -> dict:
    return load_verified_senders_config(settings.verified_config_path)


@app.post("/v1/url/check", response_model=UrlCheckResponse)
async def check_urls(
    payload: UrlCheckRequest,
    settings: Settings = Depends(get_settings),
) -> UrlCheckResponse:
    return await analyze_urls(payload.urls, settings)


@app.post("/v1/reputation/lookup", response_model=ReputationLookupResponse)
async def lookup_reputation(
    payload: ReputationLookupRequest,
    store: ReputationStore = Depends(get_reputation_store),
) -> ReputationLookupResponse:
    return store.lookup(payload.sender, payload.urls)


@app.post("/v1/reputation/report")
async def report_reputation(
    payload: ReputationReportRequest,
    store: ReputationStore = Depends(get_reputation_store),
) -> dict:
    updated = store.record_report(
        report_type=payload.report_type,
        sender=payload.sender,
        urls=payload.urls,
        scam_type=payload.scam_type,
    )
    return {"status": "recorded", "hashed_keys_updated": updated}


@app.post("/v1/analyze", response_model=AnalyzeResponse)
async def analyze_sms(
    payload: AnalyzeRequest,
    settings: Settings = Depends(get_settings),
    store: ReputationStore = Depends(get_reputation_store),
    pattern_cache: PatternCacheStore = Depends(get_pattern_cache),
) -> AnalyzeResponse:
    # Defense-in-depth PII mask check before any URL, pattern-cache, or LLM step
    scrubbed_msg, changed = enforce_pii_sanitization(payload.sanitized_message)
    clean_req = payload.model_copy(update={"sanitized_message": scrubbed_msg})

    url_res = await analyze_urls(clean_req.entities.urls, settings)
    rep_res = store.lookup(clean_req.sender.raw, clean_req.entities.urls)

    # Fast Pattern Cache Lookup ("seen another one like this before")
    cached_hit = (
        None
        if clean_req.bypass_pattern_cache
        else pattern_cache.lookup(
            sanitized_message=clean_req.sanitized_message,
            sender_type=clean_req.sender.sender_type,
            matched_brand_id=clean_req.sender.matched_brand_id,
            urls=clean_req.entities.urls,
        )
    )
    llm_res: LlmVerdictResponse | None = None
    if cached_hit is not None:
        pat, sim = cached_hit
        # Security invariant: never accept a cached "safe" verdict if URL/community signals flag risk
        safe_cache_blocked = (
            pat.verdict == "safe"
            and (url_res.max_risk_score >= 35.0 or rep_res.overall_risk_score >= 45.0)
        )
        if not safe_cache_blocked:
            reasons = [f"تطابق فوري مع رسالة مشابهة مفحوصة مسبقاً (تشابه {int(sim * 100)}%)"] + pat.reasons_ar
            llm_res = LlmVerdictResponse(
                verdict=pat.verdict,  # type: ignore[arg-type]
                risk_score=pat.risk_score,
                confidence=pat.confidence,
                scam_type=pat.scam_type,
                reasons=reasons[:6],
                what_to_verify=pat.what_to_verify_ar,
                recommended_action=pat.recommended_action_ar,
                used_fallback=False,
                from_pattern_cache=True,
                cache_similarity=sim,
            )

    if llm_res is None:
        llm_res = await reason_with_llm(clean_req, url_res, rep_res, settings)
        # Save AI verdict + reasons into DB + CSV (only when real AI ran or strong clear verdict)
        if not llm_res.used_fallback and llm_res.verdict in ("safe", "scam", "suspicious"):
            pattern_cache.save_pattern(
                sanitized_message=clean_req.sanitized_message,
                sender_type=clean_req.sender.sender_type,
                matched_brand_id=clean_req.sender.matched_brand_id,
                urls=clean_req.entities.urls,
                verdict=llm_res.verdict,
                risk_score=llm_res.risk_score,
                confidence=llm_res.confidence,
                scam_type=llm_res.scam_type,
                reasons_ar=llm_res.reasons,
                what_to_verify_ar=llm_res.what_to_verify,
                recommended_action_ar=llm_res.recommended_action,
                source="internlm",
            )

    # Zero raw SMS stored or logged anywhere
    return AnalyzeResponse(
        llm_verdict=llm_res,
        url_analysis=url_res,
        reputation=rep_res,
        server_pii_scrub_applied=changed,
    )


@app.post("/v1/family-alert")
async def relay_family_alert(
    payload: FamilyAlertRequest,
    settings: Settings = Depends(get_settings),
) -> dict:
    """Optional relay webhook for Family Protection mode (only receives masked alert summary)."""
    scrubbed_summary, _ = enforce_pii_sanitization(payload.masked_summary_ar)
    if settings.family_webhook_url:
        import httpx

        async with httpx.AsyncClient(timeout=5.0) as client:
            await client.post(
                settings.family_webhook_url,
                json={
                    "contact_label": payload.trusted_contact_label,
                    "sender": payload.sender_display,
                    "risk_score": payload.risk_score,
                    "scam_type": payload.scam_type,
                    "message_ar": scrubbed_summary,
                },
            )
        return {"status": "relayed_to_webhook"}
    return {"status": "accepted_no_webhook_configured"}


@app.get("/v1/model/global-weights", response_model=GlobalWeightsResponse)
async def get_global_weights(
    fed_store: FederatedModelStore = Depends(get_federated_store),
) -> GlobalWeightsResponse:
    return GlobalWeightsResponse(**fed_store.get_global_weights())


@app.post("/v1/model/federated-update", response_model=GlobalWeightsResponse)
async def submit_federated_update(
    payload: FederatedUpdateRequest,
    fed_store: FederatedModelStore = Depends(get_federated_store),
) -> GlobalWeightsResponse:
    try:
        updated = fed_store.apply_federated_update(
            delta_weights=payload.delta_weights,
            delta_bias=payload.delta_bias,
            sample_count=payload.sample_count,
            user_corrections=payload.user_corrections,
        )
        return GlobalWeightsResponse(**updated)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/v1/patterns/feedback")
async def record_pattern_feedback(
    payload: PatternFeedbackRequest,
    pattern_cache: PatternCacheStore = Depends(get_pattern_cache),
) -> dict:
    scrubbed, _ = enforce_pii_sanitization(payload.sanitized_message)
    verdict = "scam" if payload.is_scam else "safe"
    risk = 88 if payload.is_scam else 12
    default_reasons = payload.reasons_ar or (
        ["المستخدم أكد أن هذا النمط احتيال/نصب"] if payload.is_scam else ["المستخدم أكد أن هذا النمط رسالة سليمة"]
    )
    ph = pattern_cache.save_pattern(
        sanitized_message=scrubbed,
        sender_type=payload.sender_type,
        matched_brand_id=payload.matched_brand_id,
        urls=payload.urls,
        verdict=verdict,
        risk_score=risk,
        confidence=0.9,
        scam_type=payload.scam_type or ("unknown_suspicious" if payload.is_scam else "legit_service"),
        reasons_ar=default_reasons,
        what_to_verify_ar=["تأكد دايماً من الرصيد وسجل المعاملات جوا التطبيق الرسمي."],
        recommended_action_ar="احذر وحظر المرسل لو نصب." if payload.is_scam else "مؤشرات الرسالة مطمئنة مبدئياً.",
        source="user_confirmed",
        overwrite_user_confirmed=True,
    )
    return {"status": "saved", "pattern_hash": ph, "stats": pattern_cache.stats()}


@app.get("/v1/patterns/stats")
async def get_pattern_stats(
    pattern_cache: PatternCacheStore = Depends(get_pattern_cache),
) -> dict:
    return pattern_cache.stats()
