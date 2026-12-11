import csv
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.pattern_cache import PatternCacheStore, canonicalize_sms_pattern


def test_pattern_cache_privacy_csv_and_fast_similarity_hit(tmp_path):
    db_path = str(tmp_path / "patterns.db")
    csv_path = str(tmp_path / "learned_patterns.csv")
    store = PatternCacheStore(db_path, csv_path)

    msg1 = "معلش يا فندم حولتلك 1850 جنيه بالغلط على محفظتك، رجعهملي على 01094827163"
    store.save_pattern(
        sanitized_message=msg1,
        sender_type="mobile",
        matched_brand_id=None,
        urls=[],
        verdict="scam",
        risk_score=92,
        confidence=0.93,
        scam_type="fake_transfer_mistake",
        reasons_ar=["خدعة التحويل بالغلط من رقم موبايل عادي"],
        what_to_verify_ar=["راجع رصيدك في التطبيق الرسمي"],
        recommended_action_ar="ماتحولش فلوس واحظر الرقم",
        source="internlm",
    )

    # Verify CSV exists and contains ZERO raw amounts or phone numbers
    assert Path(csv_path).exists()
    raw_csv = Path(csv_path).read_text(encoding="utf-8-sig")
    assert "1850" not in raw_csv
    assert "01094827163" not in raw_csv
    assert "<NUM>" in raw_csv
    assert "<PHONE>" in raw_csv

    with open(csv_path, "r", encoding="utf-8-sig") as f:
        rows = list(csv.DictReader(f))
    assert len(rows) == 1
    assert rows[0]["verdict"] == "scam"

    # Second unseen message with DIFFERENT amount and DIFFERENT phone must hit instantly!
    msg2 = "معلش يا فندم حولتلك 3200 جنيه بالغلط على محفظتك، رجعهملي على 01122334455"
    hit = store.lookup(msg2, sender_type="mobile", matched_brand_id=None, urls=[])
    assert hit is not None
    pat, sim = hit
    assert sim == 1.0
    assert pat.verdict == "scam"
    assert pat.risk_score == 92

    # Slightly modified wording still hits via fuzzy Jaccard similarity
    msg3 = "معلش يا فندم حولتلك 950 جنيه بالغلط على محفظتك، بالله عليك رجعهملي على 01255667788"
    fuzzy_hit = store.lookup(msg3, sender_type="mobile", matched_brand_id=None, urls=[], min_similarity=0.75)
    assert fuzzy_hit is not None
    assert fuzzy_hit[0].verdict == "scam"

    # Ensure www. prefix stripping never eats leading 'w' on domains like www.wa3i.net
    canon_url = canonicalize_sms_pattern("ادخل على https://www.wa3i.net لمعرفة التفاصيل")
    assert "<URL:wa3i.net>" in canon_url
    assert "<URL:a3i.net>" not in canon_url
