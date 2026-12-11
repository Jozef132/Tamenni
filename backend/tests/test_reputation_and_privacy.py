from pathlib import Path
import sqlite3
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.privacy_guard import enforce_pii_sanitization
from app.reputation_db import ReputationStore


def test_privacy_guard_masks_residual_pii():
    raw = "كود التأكيد هو 492817 ورقم البطاقة 4111 2222 3333 4444 وحساب EG380019000500000000263180002"
    scrubbed, changed = enforce_pii_sanitization(raw)
    assert changed is True
    assert "492817" not in scrubbed
    assert "4111" not in scrubbed
    assert "EG3800" not in scrubbed
    assert "[OTP]" in scrubbed
    assert "[CARD]" in scrubbed
    assert "[ACCOUNT]" in scrubbed


def test_reputation_stores_only_salted_hashes_never_raw_values(tmp_path):
    db_file = str(tmp_path / "rep.db")
    store = ReputationStore(db_file, salt="test-secret-salt")
    phone = "01094827163"
    url = "https://vfcash-eg.xyz/claim"

    store.record_report("scam", sender=phone, urls=[url], scam_type="fake_transfer_mistake")
    store.record_report("scam", sender="+201094827163", urls=[url], scam_type="fake_transfer_mistake")

    # Verify normalized +20 matches 010 and yields risk > 50
    res = store.lookup(phone, [url])
    assert res.overall_risk_score >= 55.0
    assert res.records[0].scam_reports == 2

    # Ensure raw phone/url NEVER exist anywhere in SQLite table
    conn = sqlite3.connect(db_file)
    dump = "\n".join(str(r) for r in conn.execute("SELECT * FROM reputation_hashes").fetchall())
    conn.close()
    assert phone not in dump
    assert "vfcash-eg.xyz" not in dump


def test_privacy_guard_intl_phone_not_card_and_multilingual_otps():
    # International 0020... number (14 digits) must NOT be misclassified as [CARD]
    oriflame = "We're sending you telephone verification code for 00201032333456. Visit your Oriflame profile."
    s1, _ = enforce_pii_sanitization(oriflame)
    assert "00201032333456" in s1
    assert "[CARD]" not in s1

    # Dashed OTPs, Unicode bold digits, German/Turkish trailing OTPs -> [OTP]
    for sample in [
        "Your confirmation code: 651-103.",
        "الرمز Zoho 4011654 صالح لمدة 5 دقائق.",
        "رمز التحقق هو 𝟟７𝟠𝟭",
        "328460 - Ihre Bestätigungs-TAN für CLICKDOC.",
        "251309 dogrulama kodu telefon numarasi icin gonderilmistir.",
    ]:
        scrubbed, changed = enforce_pii_sanitization(sample)
        assert changed is True, f"Expected OTP mask change for {sample}"
        assert "[OTP]" in scrubbed, f"Expected [OTP] in {scrubbed}"

    # 10-digit Fawry payment ref code + date must NOT be falsely masked as [OTP]
    fawry = "لدفع 91.5 ج.م ادخل كود #9622788535 قبل 20-05-2026 في خدمة FawryPay"
    s2, changed2 = enforce_pii_sanitization(fawry)
    assert changed2 is False
    assert "9622788535" in s2
    assert "20-05-2026" in s2
    assert "[OTP]" not in s2
