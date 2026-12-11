"""Deterministic, zero-keyword-rule feature extraction & entity/PII helpers.

Parity note:
    `normalize_text`, `extract_entities`, `mask_pii`, and `vectorize_message`
    mirror the Kotlin implementations in:
      - `TextNormalizer.kt`
      - `EntityExtractor.kt`
      - `PrivacyMasker.kt`
      - `FeatureVectorizer.kt`
    Any change here must stay synchronized and pass `FeatureVectorizerParityTest.kt`.
"""

from __future__ import annotations

import json
import math
import re
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlparse

import numpy as np

N_HASH_BUCKETS = 2048
N_STRUCT_FEATURES = 16
TOTAL_FEATURES = N_HASH_BUCKETS + N_STRUCT_FEATURES

# Regex ONLY for entity extraction & PII masking — NEVER for verdict decisions.
_RE_ZERO_WIDTH = re.compile(r"[\u200B-\u200F\u202A-\u202E\u2060\uFEFF\u061C]")
_RE_TASHKEEL = re.compile(r"[\u064B-\u065F\u0670\u06D6-\u06ED]")
_RE_TATWEEL = re.compile(r"\u0640+")
_RE_REPEAT_CHAR = re.compile(r"(.)\1{2,}", re.UNICODE)

# URL extraction (handles http(s)://, www., and bare domains with known or common domain structure, plus defanged [.] )
_RE_URL = re.compile(
    r"(?i)\b((?:https?://|www\.)[^\s<>\"'\]\)]+|(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?(?:\[\.\]|\.))+(?:com|net|org|eg|co|io|xyz|top|click|tk|ml|ga|cf|gq|icu|buzz|online|site|club|live|shop|cfd|sbs|ly|gd|gy|gl|me|info|biz)(?:/[^\s<>\"'\]\)]*)?)"
)

# Egyptian mobile (010/011/012/015, optional +20/0020) and short hotlines (4-6 digits only when preceded by call/hotline context or extracted carefully)
_RE_EG_MOBILE = re.compile(r"(?<!\d)(?:\+?20|0020)?0?1[0125]\d{8}(?!\d)")
_RE_INTL_PHONE = re.compile(r"(?<!\d)(?:\+|00)[1-9]\d{7,14}(?!\d)")

# Monetary amounts in EGP / LE / جنيه / جم
_RE_AMOUNT = re.compile(
    r"(?i)(\d[\d,]*(?:\.\d{1,2})?)\s*(?:جنيه(?:ا|اً)?|ج\.م|جم|egp|l\.e\.?|le)\b|\b(?:egp|l\.e\.?|le)\s*(\d[\d,]*(?:\.\d{1,2})?)"
)

# Stated balance pattern
_RE_BALANCE = re.compile(
    r"(?i)(?:رصيدك(?:\s+الحالي)?|الرصيد(?:\s+الحالي|\s+المتاح)?|bal(?:ance)?|avail(?:able)?\.?\s*bal(?:ance)?)\s*(?:هو|الان|الآن|:|=|is)?\s*(\d[\d,]*(?:\.\d{1,2})?)"
)

# Transaction IDs: alphanumeric or long digit IDs preceded by ref/tx/عملية/مرجع context or #/ID:
_RE_TX_ID = re.compile(
    r"(?i)(?:رقم\s*(?:العملية|المرجع|التحويل|الطلب)|كود\s*العملية|tx(?:n)?(?:\s*id)?|ref(?:\s*no\.?)?|id|trace)\s*[:#=\-]?\s*([A-Z0-9]{6,24})"
)

# PII Masking patterns
_RE_CARD_PAN = re.compile(r"(?<!\d)(?:\d[ \-]?){13,19}(?!\d)")
_RE_IBAN = re.compile(r"(?i)\bEG\d{2}[A-Z0-9]{10,27}\b")
_RE_ACCOUNT_NUM = re.compile(
    r"(?i)(?:حساب(?:\s+رقم)?|account(?:\s+no\.?)?|acct|acc)\s*[:#\-]?\s*(\d{8,20})"
)
_RE_OTP_CONTEXT = re.compile(
    r"(?i)(?:otp|one[\s\-]*time\s+password|passcode|(?:verification|confirmation|security|registration|authentication|validation|login|sign[\-\s]?in|activation)\s+(?:code|pin)|code|pin|cvv|bestätigungs-tan|dogrulama\s+kodu|c[oó]digo(?:\s+de\s+\w+)?|codice|kod(?:\s+\w+)?|код|(?:ال)?كود(?:\s+التأكيد|\s+التحقق|\s+التفعيل|\s+الأمان|\s+السري)?|(?:ال)?رمز(?:\s+التأكيد|\s+التحقق|\s+التفعيل|\s+الأمان|\s+الحماية|\s+الدخول|\s+تعريفك)?|كلمة\s+المرور|الرقم\s+السري|باسوورد)[^\d\n.,،!؟]{0,35}[:#=\-]?\s*(?<!\d-)(\d{2,4}-\d{2,4}(?!-\d)|\d{4,8}(?!-\d))\b(?!\s*(?:جنيه|ج\.م|جم|egp|l\.e\.|le))"
)
_RE_OTP_TRAILING = re.compile(
    r"(?i)(?<!\d-)\b(\d{2,4}-\d{2,4}(?!-\d)|\d{4,8}(?!-\d))\b(?!\s*(?:جنيه|ج\.م|جم|egp|l\.e\.|le))[^\d\n.,،!؟]{0,45}(?:(?:ال)?كود|(?:ال)?رمز|otp|(?:verification|confirmation|security|registration|authentication|validation|login|sign[\-\s]?in|activation)\s+(?:code|pin)|passcode|bestätigungs-tan|dogrulama\s+kodu|c[oó]digo(?:\s+de\s+\w+)?|codice|kod(?:\s+\w+)?|код|pin)"
)

_DIGIT_TRANS = str.maketrans("٠١٢٣٤٥٦٧٨٩۰۱۲۳۴۵۶۷۸۹", "01234567890123456789")
_ARABIC_CHAR_TRANS = str.maketrans("أإآٱىةؤئ", "اااايهوي")

_LOOKALIKE_PROTECTED_CATEGORIES = {
    "wallet", "bank", "payment_network", "telecom", "delivery", "ecommerce", "govt", "utility"
}
_SYNTHETIC_BRAND_IDS = {
    "egypt_retail_chains", "egypt_gov_services", "egypt_utilities",
    "global_ecommerce_mobility", "global_tech", "global_otp_platforms",
    "global_finance_fintech", "egypt_healthcare", "egypt_education",
    "entertainment_media", "charity_ngo",
}


def extract_protected_brand_tokens(verified_config: Dict[str, Any]) -> List[str]:
    out: List[str] = []
    for p in verified_config.get("providers", []):
        brand_id = str(p.get("brand_id", ""))
        category = str(p.get("category", "")).lower()
        if brand_id and brand_id not in _SYNTHETIC_BRAND_IDS:
            out.append(brand_id)
        if category in _LOOKALIKE_PROTECTED_CATEGORIES:
            out.extend(str(s) for s in p.get("official_sender_ids", []))
    return [t for t in out if len(t) >= 3 and not t.isdigit()]


def normalize_digits(text: str) -> str:
    if not text:
        return text
    s = text.translate(_DIGIT_TRANS)
    out: List[str] = []
    for ch in s:
        if "0" <= ch <= "9":
            out.append(ch)
        elif unicodedata.category(ch) == "Nd":
            try:
                out.append(str(unicodedata.digit(ch)))
            except Exception:
                out.append(ch)
        else:
            out.append(ch)
    return "".join(out)


@dataclass
class ExtractedEntities:
    sender_raw: str
    sender_type: str  # "alphanumeric" | "mobile" | "short_code" | "international"
    urls: List[str] = field(default_factory=list)
    phones: List[str] = field(default_factory=list)
    mobile_phones: List[str] = field(default_factory=list)
    amounts: List[float] = field(default_factory=list)
    stated_balances: List[float] = field(default_factory=list)
    tx_ids: List[str] = field(default_factory=list)
    masked_otp_or_card: bool = False


def normalize_text(text: str) -> str:
    """Normalizes Arabic variants, digits, zero-width obfuscation, and whitespace."""
    if not text:
        return ""
    s = unicodedata.normalize("NFKC", text)
    s = _RE_ZERO_WIDTH.sub("", s)
    s = _RE_TASHKEEL.sub("", s)
    s = _RE_TATWEEL.sub("", s)
    s = normalize_digits(s)
    s = s.translate(_ARABIC_CHAR_TRANS)
    s = s.lower()
    s = _RE_REPEAT_CHAR.sub(r"\1\1", s)
    s = re.sub(r"\s+", " ", s).strip()
    return s


def classify_sender_type(sender: str) -> str:
    s = normalize_digits((sender or "").strip())
    if not s:
        return "alphanumeric"
    compact = re.sub(r"[\s\-]", "", s)
    if re.fullmatch(r"(?:\+?20|0020)?0?1[0125]\d{8}", compact):
        return "mobile"
    if re.fullmatch(r"\d{3,6}", compact):
        return "short_code"
    if re.fullmatch(r"(?:\+|00)\d{7,15}", compact):
        return "international"
    if re.fullmatch(r"\d{7,15}", compact):
        return "international"
    return "alphanumeric"


def normalize_eg_phone(phone: str) -> str:
    digits = re.sub(r"\D", "", normalize_digits(phone))
    if digits.startswith("0020"):
        digits = "0" + digits[4:]
    elif digits.startswith("20") and len(digits) >= 11:
        digits = "0" + digits[2:]
    elif len(digits) == 10 and digits.startswith("1"):
        digits = "0" + digits
    return digits


def mask_pii(text: str, user_phone: Optional[str] = None) -> Tuple[str, bool]:
    """Masks OTPs, card numbers, account numbers, and user's phone before cloud upload."""
    if not text:
        return "", False
    norm_digits = normalize_digits(text)
    masked = norm_digits
    had_sensitive = False

    if user_phone:
        norm_user = normalize_eg_phone(user_phone)
        if len(norm_user) >= 8:
            variants = {norm_user, norm_user.lstrip("0"), "+2" + norm_user, "2" + norm_user}
            for v in sorted(variants, key=len, reverse=True):
                if v in masked:
                    masked = masked.replace(v, "[USER_PHONE]")
                    had_sensitive = True

    if _RE_IBAN.search(masked):
        masked = _RE_IBAN.sub("[ACCOUNT]", masked)
        had_sensitive = True

    def _mask_pan(m: re.Match) -> str:
        nonlocal had_sensitive
        digits = re.sub(r"\D", "", m.group(0))
        if 13 <= len(digits) <= 19 and not digits.startswith("00"):
            had_sensitive = True
            return "[CARD]"
        return m.group(0)

    masked = _RE_CARD_PAN.sub(_mask_pan, masked)

    def _mask_acct(m: re.Match) -> str:
        nonlocal had_sensitive
        had_sensitive = True
        s, e = m.start(1) - m.start(0), m.end(1) - m.start(0)
        return m.group(0)[:s] + "[ACCOUNT]" + m.group(0)[e:]

    masked = _RE_ACCOUNT_NUM.sub(_mask_acct, masked)

    def _mask_otp(m: re.Match) -> str:
        nonlocal had_sensitive
        had_sensitive = True
        s, e = m.start(1) - m.start(0), m.end(1) - m.start(0)
        return m.group(0)[:s] + "[OTP]" + m.group(0)[e:]

    masked = _RE_OTP_CONTEXT.sub(_mask_otp, masked)
    masked = _RE_OTP_TRAILING.sub(_mask_otp, masked)
    if "[OTP]" in masked:
        had_sensitive = True

    return masked, had_sensitive


def extract_entities(sender: str, body: str, user_phone: Optional[str] = None) -> ExtractedEntities:
    norm_body = normalize_digits(body)
    sender_type = classify_sender_type(sender)

    urls: List[str] = []
    for m in _RE_URL.finditer(norm_body):
        u = m.group(0).replace("[.]", ".").rstrip(".,;:!?)")
        if u not in urls:
            urls.append(u)

    mobile_phones: List[str] = []
    phones: List[str] = []
    for m in _RE_EG_MOBILE.finditer(norm_body):
        p = normalize_eg_phone(m.group(0))
        if p not in mobile_phones:
            mobile_phones.append(p)
        if p not in phones:
            phones.append(p)
    for m in _RE_INTL_PHONE.finditer(norm_body):
        p = re.sub(r"\s+", "", m.group(0))
        if p not in phones and normalize_eg_phone(p) not in phones:
            phones.append(p)

    amounts: List[float] = []
    for m in _RE_AMOUNT.finditer(norm_body):
        raw = (m.group(1) or m.group(2) or "").replace(",", "")
        try:
            val = float(raw)
            amounts.append(val)
        except ValueError:
            pass

    balances: List[float] = []
    for m in _RE_BALANCE.finditer(norm_body):
        raw = m.group(1).replace(",", "")
        try:
            balances.append(float(raw))
        except ValueError:
            pass

    tx_ids: List[str] = []
    for m in _RE_TX_ID.finditer(norm_body):
        tid = m.group(1).strip()
        if tid not in tx_ids:
            tx_ids.append(tid)

    _, has_masked = mask_pii(body, user_phone=user_phone)

    return ExtractedEntities(
        sender_raw=sender,
        sender_type=sender_type,
        urls=urls,
        phones=phones,
        mobile_phones=mobile_phones,
        amounts=amounts,
        stated_balances=balances,
        tx_ids=tx_ids,
        masked_otp_or_card=has_masked,
    )


def _extract_host(url: str) -> str:
    candidate = url if "://" in url else f"https://{url}"
    try:
        parsed = urlparse(candidate)
        host = (parsed.hostname or "").lower().strip(".")
        return host[4:] if host.startswith("www.") else host
    except Exception:
        return ""


def _levenshtein(a: str, b: str) -> int:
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


_SECOND_LEVEL_CCTLDS = {"com.eg", "org.eg", "net.eg", "gov.eg", "edu.eg", "co.uk", "com.sa"}
_GENERIC_DOM_ROOTS = {
    "digital", "accept", "call", "web", "app", "mail", "online", "portal",
    "site", "info", "news", "shop", "moi", "bec", "tra"
}


def _registrable_domain_root(dom: str) -> str:
    clean = dom.lower().strip(".")
    if clean.startswith("www."):
        clean = clean[4:]
    parts = [p for p in clean.split(".") if p]
    if len(parts) <= 2:
        reg = clean
    elif len(parts) >= 3 and f"{parts[-2]}.{parts[-1]}" in _SECOND_LEVEL_CCTLDS:
        reg = ".".join(parts[-3:])
    else:
        reg = ".".join(parts[-2:])
    return reg.split(".")[0]


def compute_domain_lookalike_score(
    host: str, official_domains: Sequence[str], brand_tokens: Sequence[str] = ()
) -> float:
    """Computes pure edit-distance/containment similarity vs config domains/brands (0 if exact official)."""
    if not host or (not official_domains and not brand_tokens):
        return 0.0
    for dom in official_domains:
        d = dom.lower()
        if d.startswith("www."):
            d = d[4:]
        if host == d or host.endswith("." + d):
            return 0.0
    host_label = host.split(".")[0]
    host_tokens = {tok for tok in re.split(r"[^a-z0-9]+", host.lower()) if tok}
    best = 0.0
    candidates = [_registrable_domain_root(dom) for dom in official_domains] + [
        b.lower().replace("_", "") for b in brand_tokens
    ]
    for raw_root in candidates:
        dom_root = re.sub(r"[^a-z0-9]", "", raw_root)
        if len(dom_root) < 3 or dom_root in _GENERIC_DOM_ROOTS:
            continue
        if (len(dom_root) >= 4 and dom_root in host) or (dom_root in host_tokens):
            best = max(best, 0.95)
            continue
        if len(dom_root) < 4 or len(host_label) < 4:
            continue
        dist = _levenshtein(host_label, dom_root)
        max_len = max(len(host_label), len(dom_root))
        sim = 1.0 - (dist / max_len)
        if 0.72 <= sim < 1.0 and (dist == 1 or max_len >= 7):
            best = max(best, sim)
    return float(best)


def fnv1a_32(text: str) -> int:
    """Unsigned 32-bit FNV-1a hash on UTF-8 bytes (exact Kotlin parity)."""
    h = 0x811C9DC5
    for b in text.encode("utf-8"):
        h ^= b
        h = (h * 0x01000193) & 0xFFFFFFFF
    return h


def _collapse_spaced_letters(norm_text: str) -> str:
    """Collapses single-character-spaced obfuscation like 'ف و د ا ف و ن' or 'v o d a'."""
    tokens = norm_text.split()
    out: List[str] = []
    run: List[str] = []
    for tok in tokens:
        if len(tok) == 1 and tok.isalpha():
            run.append(tok)
        else:
            if len(run) >= 3:
                out.append("".join(run))
            else:
                out.extend(run)
            run = []
            out.append(tok)
    if len(run) >= 3:
        out.append("".join(run))
    else:
        out.extend(run)
    return " ".join(out)


def _replace_long_digits_with_shape(norm_text: str) -> str:
    def _repl(m: re.Match) -> str:
        n = len(m.group(0))
        if n <= 3:
            return f"<D{n}>"
        if n <= 6:
            return "<D4_6>"
        if n <= 11:
            return "<D7_11>"
        return "<D12P>"
    return re.sub(r"\d+", _repl, norm_text)


def vectorize_message(
    sender: str,
    body: str,
    verified_config: Dict[str, Any],
    in_contacts: bool = False,
    user_phone: Optional[str] = None,
) -> np.ndarray:
    """Produces float32[2064] feature vector without any hardcoded keyword verdicts."""
    masked_body, _ = mask_pii(body, user_phone=user_phone)
    entities = extract_entities(sender, body, user_phone=user_phone)

    norm_body = normalize_text(masked_body)
    shaped_body = _replace_long_digits_with_shape(norm_body)
    deobf_body = _collapse_spaced_letters(shaped_body)
    norm_sender = normalize_text(sender)

    vec = np.zeros(TOTAL_FEATURES, dtype=np.float32)

    def _add_ngrams(s: str, min_n: int, max_n: int, prefix: str, weight: float) -> None:
        padded = f" {s} "
        length = len(padded)
        for n in range(min_n, max_n + 1):
            if length < n:
                continue
            for i in range(length - n + 1):
                gram = prefix + padded[i : i + n]
                hv = fnv1a_32(gram)
                bucket = hv % N_HASH_BUCKETS
                sign = 1.0 if ((hv >> 31) & 1) == 0 else -1.0
                vec[bucket] += sign * weight

    _add_ngrams(shaped_body, 3, 5, "b:", 1.0)
    if deobf_body != shaped_body:
        _add_ngrams(deobf_body, 3, 4, "d:", 0.8)
    _add_ngrams(norm_sender, 3, 4, "s:", 0.7)

    # L2-normalize hashed n-gram slice only
    ngram_norm = float(np.linalg.norm(vec[:N_HASH_BUCKETS]))
    if ngram_norm > 1e-8:
        vec[:N_HASH_BUCKETS] /= ngram_norm

    # Extract dynamic config sets
    providers = verified_config.get("providers", [])
    verified_senders = {
        re.sub(r"[\s\-_]", "", s_id.lower())
        for p in providers
        for s_id in p.get("official_sender_ids", [])
    }
    official_domains = [
        dom.lower()
        for p in providers
        for dom in p.get("official_domains", [])
    ]
    brand_tokens = extract_protected_brand_tokens(verified_config)
    shorteners = {d.lower() for d in verified_config.get("known_url_shorteners", [])}
    suspicious_tlds = tuple(t.lower() for t in verified_config.get("suspicious_tlds", []))

    has_shortener = 0.0
    has_susp_tld_or_ip = 0.0
    max_lookalike = 0.0
    for url in entities.urls:
        host = _extract_host(url)
        if not host:
            continue
        is_official = any(host == d or host.endswith("." + d) for d in official_domains)
        if host in shorteners:
            has_shortener = 1.0
        if any(host.endswith(tld) for tld in suspicious_tlds) or re.fullmatch(r"\d+\.\d+\.\d+\.\d+", host):
            has_susp_tld_or_ip = 1.0
        if url.lower().startswith("http://") and not is_official:
            has_susp_tld_or_ip = 1.0
        max_lookalike = max(
            max_lookalike, compute_domain_lookalike_score(host, official_domains, brand_tokens)
        )

    latin_alpha = sum(1 for c in body if "a" <= c.lower() <= "z")
    upper_latin = sum(1 for c in body if "A" <= c <= "Z")
    excl_q = body.count("!") + body.count("؟") + body.count("?")
    urgency_punct = min(1.0, (excl_q * 0.25) + (upper_latin / max(1, latin_alpha)) * 0.4)

    norm_sender_key = re.sub(r"[\s\-_]", "", sender.strip().lower())
    sender_verified = 1.0 if norm_sender_key in verified_senders else 0.0

    offset = N_HASH_BUCKETS
    vec[offset + 0] = 1.0 if entities.sender_type == "alphanumeric" else 0.0
    vec[offset + 1] = 1.0 if entities.sender_type == "mobile" else 0.0
    vec[offset + 2] = 1.0 if entities.sender_type == "short_code" else 0.0
    vec[offset + 3] = sender_verified
    vec[offset + 4] = 1.0 if in_contacts else 0.0
    vec[offset + 5] = min(len(entities.urls), 3) / 3.0
    vec[offset + 6] = has_shortener
    vec[offset + 7] = has_susp_tld_or_ip
    vec[offset + 8] = max_lookalike
    vec[offset + 9] = min(len(entities.phones), 3) / 3.0
    vec[offset + 10] = 1.0 if len(entities.mobile_phones) > 0 else 0.0
    vec[offset + 11] = min(len(entities.amounts), 3) / 3.0
    vec[offset + 12] = 1.0 if len(entities.stated_balances) > 0 else 0.0
    vec[offset + 13] = 1.0 if len(entities.tx_ids) > 0 else 0.0
    vec[offset + 14] = 1.0 if entities.masked_otp_or_card else 0.0
    vec[offset + 15] = float(urgency_punct)

    return vec


def load_verified_config(path: str | Path | None = None) -> Dict[str, Any]:
    if path is None:
        path = Path(__file__).resolve().parent.parent / "config" / "verified_senders.json"
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)
