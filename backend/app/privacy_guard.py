"""Server-side defense-in-depth PII scrubber ensuring zero raw secrets reach LLM or logs."""

from __future__ import annotations

import re
import unicodedata
from typing import Tuple

_DIGIT_TRANS = str.maketrans("٠١٢٣٤٥٦٧٨٩۰۱۲۳۴۵۶۷۸۹", "01234567890123456789")
_RE_IBAN = re.compile(r"(?i)\bEG\d{2}[A-Z0-9]{10,27}\b")
_RE_CARD = re.compile(r"(?<!\d)(?:\d[ \-]?){13,19}(?!\d)")
_RE_OTP = re.compile(
    r"(?i)(?:otp|one[\s\-]*time\s+password|passcode|(?:verification|confirmation|security|registration|authentication|validation|login|sign[\-\s]?in|activation)\s+(?:code|pin)|code|pin|cvv|bestätigungs-tan|dogrulama\s+kodu|c[oó]digo(?:\s+de\s+\w+)?|codice|kod(?:\s+\w+)?|код|(?:ال)?كود(?:\s+التأكيد|\s+التحقق|\s+التفعيل|\s+الأمان|\s+السري)?|(?:ال)?رمز(?:\s+التأكيد|\s+التحقق|\s+التفعيل|\s+الأمان|\s+الحماية|\s+الدخول|\s+تعريفك)?|كلمة\s+المرور|الرقم\s+السري|باسوورد)[^\d\n.,،!؟]{0,35}[:#=\-]?\s*(?<!\d-)(\d{2,4}-\d{2,4}(?!-\d)|\d{4,8}(?!-\d))\b(?!\s*(?:جنيه|ج\.م|جم|egp|l\.e\.|le))"
)
_RE_OTP_TRAILING = re.compile(
    r"(?i)(?<!\d-)\b(\d{2,4}-\d{2,4}(?!-\d)|\d{4,8}(?!-\d))\b(?!\s*(?:جنيه|ج\.م|جم|egp|l\.e\.|le))[^\d\n.,،!؟]{0,45}(?:(?:ال)?كود|(?:ال)?رمز|otp|(?:verification|confirmation|security|registration|authentication|validation|login|sign[\-\s]?in|activation)\s+(?:code|pin)|passcode|bestätigungs-tan|dogrulama\s+kodu|c[oó]digo(?:\s+de\s+\w+)?|codice|kod(?:\s+\w+)?|код|pin)"
)
_RE_ACCT = re.compile(r"(?i)(?:حساب(?:\s+رقم)?|account(?:\s+no\.?)?|acct|acc)\s*[:#\-]?\s*(\d{8,20})")


def _normalize_digits(text: str) -> str:
    s = text.translate(_DIGIT_TRANS)
    out = []
    for ch in s:
        if "0" <= ch <= "9":
            out.append(ch)
            continue
        norm_ch = unicodedata.normalize("NFKC", ch)
        if len(norm_ch) == 1 and "0" <= norm_ch <= "9":
            out.append(norm_ch)
        elif unicodedata.category(ch) == "Nd":
            try:
                out.append(str(unicodedata.digit(ch)))
            except Exception:
                out.append(ch)
        else:
            out.append(ch)
    return "".join(out)


def enforce_pii_sanitization(text: str) -> Tuple[str, bool]:
    """Scrubs any residual OTP/card/account numbers that bypassed client masking."""
    scrubbed = _normalize_digits(text)
    changed = False

    if _RE_IBAN.search(scrubbed):
        scrubbed = _RE_IBAN.sub("[ACCOUNT]", scrubbed)
        changed = True

    def _sub_card(m: re.Match) -> str:
        nonlocal changed
        digits = re.sub(r"\D", "", m.group(0))
        if 13 <= len(digits) <= 19 and not digits.startswith("00"):
            changed = True
            return "[CARD]"
        return m.group(0)

    scrubbed = _RE_CARD.sub(_sub_card, scrubbed)

    def _sub_acct(m: re.Match) -> str:
        nonlocal changed
        changed = True
        start, end = m.start(1) - m.start(0), m.end(1) - m.start(0)
        return m.group(0)[:start] + "[ACCOUNT]" + m.group(0)[end:]

    scrubbed = _RE_ACCT.sub(_sub_acct, scrubbed)

    def _sub_otp(m: re.Match) -> str:
        nonlocal changed
        changed = True
        start, end = m.start(1) - m.start(0), m.end(1) - m.start(0)
        return m.group(0)[:start] + "[OTP]" + m.group(0)[end:]

    scrubbed = _RE_OTP.sub(_sub_otp, scrubbed)
    scrubbed = _RE_OTP_TRAILING.sub(_sub_otp, scrubbed)
    return scrubbed, changed
