from pathlib import Path
import sys

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.config import Settings, get_settings
from app.main import app, get_reputation_store
from app.reputation_db import ReputationStore


def test_end_to_end_api_flow(tmp_path):
    test_settings = Settings()
    test_settings.llm_provider = "disabled"
    test_settings.allow_rdap_lookup = False
    test_settings.allow_url_unshorten = False
    test_settings.reputation_db_path = str(tmp_path / "api_rep.db")
    test_settings.learned_patterns_csv_path = str(tmp_path / "api_patterns.csv")

    store = ReputationStore(test_settings.reputation_db_path, "test-salt")
    app.dependency_overrides[get_settings] = lambda: test_settings
    app.dependency_overrides[get_reputation_store] = lambda: store

    client = TestClient(app)

    cfg = client.get("/v1/config/verified-senders")
    assert cfg.status_code == 200
    assert any(p["brand_id"] == "vodafone_cash" for p in cfg.json()["providers"])

    rep_post = client.post(
        "/v1/reputation/report",
        json={"sender": "01099887766", "urls": ["https://vf-fake.xyz/login"], "report_type": "scam"},
    )
    assert rep_post.status_code == 200

    analyze_res = client.post(
        "/v1/analyze",
        json={
            "sanitized_message": "محفظتك اتوقفت ادخل هنا https://vf-fake.xyz/login وكودك [OTP]",
            "sender": {"raw": "01099887766", "sender_type": "mobile", "in_verified_config": False},
            "entities": {"urls": ["https://vf-fake.xyz/login"], "amounts": []},
            "on_device_ml": {
                "scam_probability": 0.91,
                "intent_action_pressure": 0.88,
                "intent_credential_request": 0.45,
                "intent_financial_claim": 0.72,
                "uncertainty": 0.12,
            },
            "local_signals": [
                {"signal_id": "sender", "score": 80.0, "reason_ar": "رقم موبايل عادي", "triggered": True}
            ],
        },
    )
    assert analyze_res.status_code == 200
    data = analyze_res.json()
    assert data["llm_verdict"]["verdict"] == "scam"
    assert data["llm_verdict"]["risk_score"] >= 75
    assert data["url_analysis"]["max_risk_score"] >= 80.0
    assert data["reputation"]["overall_risk_score"] >= 35.0

    app.dependency_overrides.clear()


def test_internlm_coercion_and_think_tag_stripping():
    from app.llm_reasoner import _coerce_llm_payload, _strip_json_fences

    raw = '<think>analyzing egyptian dialect...</think>\n```json\n{"verdict": "scam", "risk_score": 9, "confidence": "high", "scam_type": "fake_transfer_mistake", "reasons": "تحويل وهمي", "what_to_verify": "افتح التطبيق", "recommended_action": "احظر الرقم", "consistency_assessment": {"score": 2, "plausible": false, "reason_egyptian_arabic": "غير منطقي"}}\n```'
    cleaned = _strip_json_fences(raw)
    import json
    coerced = _coerce_llm_payload(json.loads(cleaned))
    assert coerced["risk_score"] == 90
    assert coerced["confidence"] == 0.9
    assert coerced["reasons"] == ["تحويل وهمي"]
    assert coerced["what_to_verify"] == ["افتح التطبيق"]
    assert coerced["consistency_assessment"]["score"] >= 70


def test_pattern_cache_fast_path_in_analyze_endpoint(tmp_path):
    test_settings = Settings()
    test_settings.llm_provider = "disabled"
    test_settings.allow_rdap_lookup = False
    test_settings.allow_url_unshorten = False
    test_settings.reputation_db_path = str(tmp_path / "pat_api.db")
    test_settings.learned_patterns_csv_path = str(tmp_path / "pat_api.csv")

    store = ReputationStore(test_settings.reputation_db_path, "test-salt")
    app.dependency_overrides[get_settings] = lambda: test_settings
    app.dependency_overrides[get_reputation_store] = lambda: store

    client = TestClient(app)

    # Record a confirmed safe pattern (e.g., official VF-Cash store offer)
    fb = client.post(
        "/v1/patterns/feedback",
        json={
            "sanitized_message": "5000 وحدة مستنياك! افتح محفظة فودافون كاش من أي فرع فودافون واستمتع بهديتك http://vf.eg/vfstores",
            "sender_type": "alphanumeric",
            "matched_brand_id": "vodafone_cash",
            "urls": ["http://vf.eg/vfstores"],
            "is_scam": False,
            "scam_type": "legit_service",
            "reasons_ar": ["رسالة رسمية من فودافون كاش لفتح المحفظة من الفرع"],
        },
    )
    assert fb.status_code == 200
    assert fb.json()["stats"]["safe_patterns"] == 1

    # Similar unseen message hits the pattern cache instantly!
    hit_res = client.post(
        "/v1/analyze",
        json={
            "sanitized_message": "2500 وحدة مستنياك! افتح محفظة فودافون كاش من أي فرع فودافون واستمتع بهديتك http://vf.eg/vfstores",
            "sender": {"raw": "VF-Cash", "sender_type": "alphanumeric", "in_verified_config": True, "matched_brand_id": "vodafone_cash"},
            "entities": {"urls": ["http://vf.eg/vfstores"], "amounts": []},
            "on_device_ml": {"scam_probability": 0.45, "intent_action_pressure": 0.2, "intent_credential_request": 0.05, "intent_financial_claim": 0.3, "uncertainty": 0.3},
        },
    )
    assert hit_res.status_code == 200
    v = hit_res.json()["llm_verdict"]
    assert v["from_pattern_cache"] is True
    assert v["verdict"] == "safe"
    assert v["cache_similarity"] >= 0.86

    app.dependency_overrides.clear()


def test_reason_with_llm_includes_matched_provider_info(monkeypatch):
    import asyncio
    import json
    from types import SimpleNamespace
    from app import llm_reasoner
    from app.config import get_settings
    from app.schemas import AnalyzeRequest, ExtractedEntitiesPayload, OnDeviceMlSummary, ReputationLookupResponse, SenderMeta, UrlCheckResponse

    captured = {}

    fake_resp = SimpleNamespace(
        choices=[
            SimpleNamespace(
                message=SimpleNamespace(
                    content='{"verdict": "scam", "risk_score": 88, "confidence": 0.92, "scam_type": "fake_delivery_fee", "reasons": ["تعارض فئة المرسل"], "what_to_verify": ["اتصل بـ 16789"], "recommended_action": "احذر"}'
                )
            )
        ]
    )

    class _FakeCompletions:
        async def create(self, **kwargs):
            captured["messages"] = kwargs["messages"]
            return fake_resp

    class _FakeChat:
        completions = _FakeCompletions()

    class _FakeOpenAI:
        def __init__(self, **kwargs):
            self.chat = _FakeChat()

    import openai
    monkeypatch.setattr(openai, "AsyncOpenAI", _FakeOpenAI)

    st = get_settings()
    st.llm_provider = "internlm"
    st.internlm_api_key = "test-dummy-key"

    req = AnalyzeRequest(
        sanitized_message="تم تسجيل مخالفة مرورية على مركبتك يرجى سداد الغرامة",
        sender=SenderMeta(raw="EgyptPost", sender_type="alphanumeric", in_verified_config=True, matched_brand_id="egypt_post"),
        entities=ExtractedEntitiesPayload(),
        on_device_ml=OnDeviceMlSummary(scam_probability=0.8, intent_action_pressure=0.85, intent_credential_request=0.5, intent_financial_claim=0.7, uncertainty=0.1),
    )
    res = asyncio.run(
        llm_reasoner.reason_with_llm(
            req,
            UrlCheckResponse(max_risk_score=0.0, summary_reason_ar="لا روابط", findings=[]),
            ReputationLookupResponse(overall_risk_score=15.0, reason_ar="لا بلاغات", records=[]),
            st,
        )
    )
    assert res.verdict == "scam"
    assert res.risk_score == 88
    payload_sent = json.loads(captured["messages"][1]["content"])
    assert payload_sent["matched_provider_info"]["category"] == "delivery"
    assert "16789" in payload_sent["matched_provider_info"]["official_hotlines"]


def test_analyze_endpoint_bypass_pattern_cache_forces_llm(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient
    from app.main import app, get_settings, get_reputation_store
    from app.config import Settings
    from app.reputation_db import ReputationStore
    from app.schemas import LlmVerdictResponse, IntentAssessment, ConsistencyAssessment

    test_settings = Settings()
    test_settings.llm_provider = "disabled"
    test_settings.allow_rdap_lookup = False
    test_settings.allow_url_unshorten = False
    test_settings.reputation_db_path = str(tmp_path / "bypass.db")
    test_settings.learned_patterns_csv_path = str(tmp_path / "bypass.csv")

    store = ReputationStore(test_settings.reputation_db_path, "test-salt")
    app.dependency_overrides[get_settings] = lambda: test_settings
    app.dependency_overrides[get_reputation_store] = lambda: store

    llm_calls = {"n": 0}

    async def fake_reason_with_llm(req, url_res, rep_res, settings=None):
        llm_calls["n"] += 1
        return LlmVerdictResponse(
            verdict="scam",
            risk_score=91,
            confidence=0.95,
            scam_type="fake_delivery_fee",
            reasons=["تحليل حي عبر InternLM"],
            what_to_verify=["تواصل مع 16789"],
            recommended_action="تجاهل الرسالة",
            intent_assessment=IntentAssessment(score=90, category="action_pressure", reason_egyptian_arabic="ضغط واضح"),
            consistency_assessment=ConsistencyAssessment(score=85, plausible=False, reason_egyptian_arabic="تعارض واضح"),
            used_fallback=False,
        )

    import app.main as main_mod
    monkeypatch.setattr(main_mod, "reason_with_llm", fake_reason_with_llm)

    client = TestClient(app)
    # Seed cached safe pattern first
    fb = client.post(
        "/v1/patterns/feedback",
        json={
            "sanitized_message": "تم تسجيل مخالفة مرورية على مركبتك يرجى سداد الغرامة",
            "sender_type": "alphanumeric",
            "matched_brand_id": "egypt_post",
            "urls": [],
            "is_scam": False,
            "scam_type": "legit_service",
            "reasons_ar": ["قديم"],
        },
    )
    assert fb.status_code == 200

    # Manual check sends bypass_pattern_cache=True -> MUST call live LLM instead of cache!
    res = client.post(
        "/v1/analyze",
        json={
            "sanitized_message": "تم تسجيل مخالفة مرورية على مركبتك يرجى سداد الغرامة",
            "sender": {"raw": "EgyptPost", "sender_type": "alphanumeric", "in_verified_config": True, "matched_brand_id": "egypt_post"},
            "entities": {"urls": [], "amounts": []},
            "on_device_ml": {"scam_probability": 0.9, "intent_action_pressure": 0.9, "intent_credential_request": 0.6, "intent_financial_claim": 0.8, "uncertainty": 0.1},
            "bypass_pattern_cache": True,
        },
    )
    assert res.status_code == 200
    assert llm_calls["n"] == 1
    assert res.json()["llm_verdict"]["verdict"] == "scam"
    assert res.json()["llm_verdict"]["from_pattern_cache"] is False

    app.dependency_overrides.clear()


def test_sender_lookalike_warning_detects_typosquatted_brands(monkeypatch):
    import asyncio
    import json
    from types import SimpleNamespace
    from app import llm_reasoner
    from app.config import get_settings
    from app.schemas import AnalyzeRequest, ExtractedEntitiesPayload, OnDeviceMlSummary, ReputationLookupResponse, SenderMeta, UrlCheckResponse

    captured = {}

    class _FakeComp:
        async def create(self, **kwargs):
            captured["messages"] = kwargs["messages"]
            return SimpleNamespace(
                choices=[
                    SimpleNamespace(
                        message=SimpleNamespace(
                            content='{"verdict": "scam", "risk_score": 90, "confidence": 0.94, "scam_type": "fake_transfer_mistake", "reasons": ["المرسل VF-Cesh يقلد VF-Cash"], "what_to_verify": ["اطلب *9#"], "recommended_action": "احذر"}'
                        )
                    )
                ]
            )

    import openai
    monkeypatch.setattr(openai, "AsyncOpenAI", lambda **kwargs: SimpleNamespace(chat=SimpleNamespace(completions=_FakeComp())))

    st = get_settings()
    st.llm_provider = "internlm"
    st.internlm_api_key = "test-dummy-key"

    req = AnalyzeRequest(
        sanitized_message="تم تحويل مبلغ 420.50 جنيه إلى محفظتك من 01098765432 بنجاح.",
        sender=SenderMeta(raw="VF-Cesh", sender_type="alphanumeric", in_verified_config=False, matched_brand_id=None),
        entities=ExtractedEntitiesPayload(amounts=[420.5], mobile_phones=["01098765432"]),
        on_device_ml=OnDeviceMlSummary(scam_probability=0.5, intent_action_pressure=0.5, intent_credential_request=0.2, intent_financial_claim=0.8, uncertainty=0.2),
    )
    res = asyncio.run(
        llm_reasoner.reason_with_llm(
            req,
            UrlCheckResponse(max_risk_score=0.0, summary_reason_ar="لا روابط", findings=[]),
            ReputationLookupResponse(overall_risk_score=15.0, reason_ar="لا بلاغات", records=[]),
            st,
        )
    )
    assert res.verdict == "scam"
    payload_sent = json.loads(captured["messages"][1]["content"])
    assert payload_sent["sender_lookalike_warning"]["impersonated_brand_id"] == "vodafone_cash"
    assert payload_sent["sender_lookalike_warning"]["closest_official_sender_id"] in ("VF-Cash", "VF Cash")
    assert payload_sent["sender_lookalike_warning"]["similarity"] >= 0.80


def test_vodafone365_telecom_offer_is_not_lookalike_and_gets_telecom_category():
    from app.config import load_verified_senders_config
    from app.llm_reasoner import _detect_sender_lookalike, _deterministic_signal_fallback
    from app.schemas import AnalyzeRequest, ExtractedEntitiesPayload, OnDeviceMlSummary, ReputationLookupResponse, SenderMeta, UrlCheckResponse

    cfg = load_verified_senders_config()
    providers = cfg["providers"]

    # Brand + numeric suffix or official telecom ID must never trigger false typosquatting
    assert _detect_sender_lookalike("Vodafone365", providers) is None
    assert _detect_sender_lookalike("Orange365", providers) is None
    assert _detect_sender_lookalike("Vodafone-Offers", providers) is None

    # Fallback category honors provider telecom category
    req = AnalyzeRequest(
        sanitized_message="استمتع بـ 750 ميجا هدية زائد 750 ميجا ب 20 جنيه لمدة شهرين",
        sender=SenderMeta(raw="Vodafone365", sender_type="alphanumeric", in_verified_config=True, matched_brand_id="vodafone_telecom"),
        entities=ExtractedEntitiesPayload(amounts=[20.0]),
        on_device_ml=OnDeviceMlSummary(scam_probability=0.08, intent_action_pressure=0.05, intent_credential_request=0.02, intent_financial_claim=0.10, uncertainty=0.08),
    )
    res = _deterministic_signal_fallback(
        req,
        UrlCheckResponse(max_risk_score=0.0, summary_reason_ar="لا روابط", findings=[]),
        ReputationLookupResponse(overall_risk_score=10.0, reason_ar="لا بلاغات", records=[]),
        provider_category="telecom",
    )
    assert res.verdict == "safe"
    assert res.scam_type == "telecom_offer"


def test_multi_category_classification_and_no_false_sender_lookalike():
    from app.config import load_verified_senders_config
    from app.llm_reasoner import _detect_sender_lookalike, _deterministic_signal_fallback
    from app.schemas import AnalyzeRequest, ExtractedEntitiesPayload, OnDeviceMlSummary, ReputationLookupResponse, SenderMeta, UrlCheckResponse

    cfg = load_verified_senders_config()
    providers = cfg["providers"]

    # Shared-suffix or multi-word official IDs and generic OTP IDs must NOT false-trigger lookalike
    for safe_sender in ["we-data", "UberEgypt", "DHL Egypt", "Verify", "CloudOTP", "TWVerify", "Vodafone365", "Fawry Pay"]:
        assert _detect_sender_lookalike(safe_sender, providers) is None, f"False lookalike for {safe_sender}"

    # Actual typosquatted impersonators must still be detected
    assert _detect_sender_lookalike("VF-Cesh", providers) is not None
    assert _detect_sender_lookalike("VF-COUSH", providers) is not None

    zero_ml = OnDeviceMlSummary(scam_probability=0.06, intent_action_pressure=0.05, intent_credential_request=0.02, intent_financial_claim=0.08, uncertainty=0.05)
    no_url = UrlCheckResponse(max_risk_score=0.0, summary_reason_ar="لا روابط", findings=[])
    clean_rep = ReputationLookupResponse(overall_risk_score=10.0, reason_ar="لا بلاغات", records=[])

    cases = [
        ("Fawry Pay", "fawry", "payment_network", "لدفع 91.5 ج.م ادخل كود #9622788535 قبل 20-05-2026", ExtractedEntitiesPayload(amounts=[91.5]), "legit_transaction"),
        ("HUE", "egypt_education", "education", "جامعة حورس: تم إعلان جدول امتحانات الفصل الدراسي الثاني", ExtractedEntitiesPayload(), "education_notice"),
        ("HUE", "egypt_education", "education", "كود التحقق من جامعة حورس: [OTP]", ExtractedEntitiesPayload(), "legit_otp"),
        ("ALMOKHTABAR", "egypt_healthcare", "healthcare", "معمل المختبر: نتيجة تحاليلك جاهزة الآن", ExtractedEntitiesPayload(), "healthcare_notice"),
        ("TWVerify", "global_otp_platforms", "otp_service", "<#>Your Tinder code is [OTP]", ExtractedEntitiesPayload(), "legit_otp"),
        ("WatchiT", "entertainment_media", "entertainment", "تم تجديد اشتراك WATCH IT بنجاح للشهر الحالي", ExtractedEntitiesPayload(), "entertainment_media"),
    ]
    for raw_sender, brand_id, prov_cat, msg, ents, expected_cat in cases:
        req = AnalyzeRequest(
            sanitized_message=msg,
            sender=SenderMeta(raw=raw_sender, sender_type="alphanumeric", in_verified_config=True, matched_brand_id=brand_id),
            entities=ents,
            on_device_ml=zero_ml,
        )
        out = _deterministic_signal_fallback(req, no_url, clean_rep, provider_category=prov_cat)
        assert out.verdict == "safe", f"Expected safe for {raw_sender}, got {out.verdict}"
        assert out.scam_type == expected_cat, f"Expected {expected_cat} for {raw_sender}, got {out.scam_type}"


