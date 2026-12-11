"""Server-side-only URL inspection engine (never runs on the user's phone).

Checks:
    1. SSRF-safe HTTP redirect resolution for URL shorteners (no JS/HTML execution)
    2. Lookalike / typosquatting & homoglyph / Punycode checks against dynamic config
    3. Suspicious TLDs, IP literals, non-HTTPS, brand-in-subdomain tricks
    4. Domain registration age via RDAP (when live lookup enabled)
    5. Google Safe Browsing v4 & VirusTotal v3 reputation (when API keys configured)
"""

from __future__ import annotations

import asyncio
import base64
import ipaddress
import re
import socket
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import urljoin, urlparse

import httpx

from .config import Settings, get_settings, load_verified_senders_config
from .schemas import UrlCheckResponse, UrlFinding

_SECOND_LEVEL_CCTLDS = {"com.eg", "org.eg", "net.eg", "gov.eg", "edu.eg", "co.uk", "com.sa"}
_RDAP_CACHE: Dict[str, Tuple[Optional[int], float]] = {}
_RDAP_TTL_SECONDS = 3600.0


def _registrable_domain(host: str) -> str:
    h = host.lower().strip(".")
    if h.startswith("www."):
        h = h[4:]
    parts = h.split(".")
    if len(parts) <= 2:
        return h
    tail2 = ".".join(parts[-2:])
    if tail2 in _SECOND_LEVEL_CCTLDS and len(parts) >= 3:
        return ".".join(parts[-3:])
    return tail2


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def _is_public_routable_host(host: str) -> bool:
    """Blocks SSRF targets (loopback, RFC1918, link-local, metadata IPs)."""
    clean = host.strip("[]")
    if not clean or clean in ("localhost",):
        return False
    try:
        if _is_ip_literal(clean):
            ip = ipaddress.ip_address(clean)
            return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved)
        infos = socket.getaddrinfo(clean, None, proto=socket.IPPROTO_TCP)
        for info in infos:
            ip = ipaddress.ip_address(info[4][0])
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved:
                return False
        return len(infos) > 0
    except Exception:
        return False


def _has_homoglyph_or_punycode(host: str) -> bool:
    if "xn--" in host.lower():
        return True
    return any(ord(ch) > 127 for ch in host)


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


_LOOKALIKE_PROTECTED_CATEGORIES = {
    "wallet", "bank", "payment_network", "telecom", "delivery", "ecommerce", "govt", "utility"
}
_SYNTHETIC_BRAND_IDS = {
    "egypt_retail_chains", "egypt_gov_services", "egypt_utilities",
    "global_ecommerce_mobility", "global_tech", "global_otp_platforms",
    "global_finance_fintech", "egypt_healthcare", "egypt_education",
    "entertainment_media", "charity_ngo",
}
_GENERIC_LOOKALIKE_TOKENS = {
    "digital", "accept", "call", "web", "app", "mail", "online", "portal",
    "site", "info", "news", "shop", "moi", "bec", "tra",
}


def _strip_www(host: str) -> str:
    h = (host or "").lower().strip(".")
    return h[4:] if h.startswith("www.") else h


def _check_brand_lookalike(host: str, providers: Sequence[Dict[str, Any]]) -> Tuple[Optional[str], float]:
    clean_host = _strip_www(host)
    for p in providers:
        for dom in p.get("official_domains", []):
            d = _strip_www(dom)
            if clean_host == d or clean_host.endswith("." + d):
                return None, 0.0

    reg_label = _registrable_domain(clean_host).split(".")[0]
    host_tokens = {tok for tok in re.split(r"[^a-z0-9]+", clean_host) if tok}
    best_brand: Optional[str] = None
    best_sim = 0.0

    for p in providers:
        brand_id = str(p.get("brand_id", ""))
        category = str(p.get("category", "")).lower()
        brand_name = p.get("display_name_ar") or brand_id
        tokens: List[str] = []
        if category in _LOOKALIKE_PROTECTED_CATEGORIES:
            tokens.extend(
                _registrable_domain(d).split(".")[0]
                for d in p.get("official_domains", [])
            )
            tokens.extend(
                s.lower().replace("-", "")
                for s in p.get("official_sender_ids", [])
                if not str(s).isdigit()
            )
        if brand_id and brand_id not in _SYNTHETIC_BRAND_IDS:
            tokens.append(brand_id.replace("_", ""))
        for tok in tokens:
            t = re.sub(r"[^a-z0-9]", "", tok.lower())
            if len(t) < 3 or t in _GENERIC_LOOKALIKE_TOKENS:
                continue
            if (len(t) >= 4 and t in clean_host) or (t in host_tokens):
                if 0.95 > best_sim:
                    best_sim = 0.95
                    best_brand = brand_name
                continue
            if len(t) < 4 or len(reg_label) < 4:
                continue
            dist = _levenshtein(reg_label, t)
            max_len = max(len(reg_label), len(t))
            sim = 1.0 - (dist / max_len)
            if 0.72 <= sim < 1.0 and (dist == 1 or max_len >= 7) and sim > best_sim:
                best_sim = sim
                best_brand = brand_name
    return best_brand, round(best_sim, 3)


async def _unshorten_safely(url: str, max_hops: int = 5) -> str:
    current = url if "://" in url else f"https://{url}"
    async with httpx.AsyncClient(follow_redirects=False, timeout=4.0) as client:
        for _ in range(max_hops):
            parsed = urlparse(current)
            if parsed.scheme not in ("http", "https") or not parsed.hostname:
                break
            if not _is_public_routable_host(parsed.hostname):
                break
            try:
                resp = await client.head(current, headers={"User-Agent": "SMSGuard-URLScanner/1.0"})
                if resp.status_code in (405, 403):
                    resp = await client.get(current, headers={"User-Agent": "SMSGuard-URLScanner/1.0"})
                if 300 <= resp.status_code < 400 and "location" in resp.headers:
                    nxt = urljoin(current, resp.headers["location"])
                    if nxt == current:
                        break
                    current = nxt
                else:
                    break
            except Exception:
                break
    return current


async def _lookup_rdap_age_days(domain: str) -> Optional[int]:
    now = time.time()
    cached = _RDAP_CACHE.get(domain)
    if cached and (now - cached[1]) < _RDAP_TTL_SECONDS:
        return cached[0]

    age_days: Optional[int] = None
    try:
        async with httpx.AsyncClient(timeout=4.0) as client:
            resp = await client.get(f"https://rdap.org/domain/{domain}")
            if resp.status_code == 200:
                data = resp.json()
                for ev in data.get("events", []):
                    if ev.get("eventAction") in ("registration", "created"):
                        dt_str = ev.get("eventDate", "")
                        if dt_str:
                            dt = datetime.fromisoformat(dt_str.replace("Z", "+00:00"))
                            age_days = max(0, (datetime.now(timezone.utc) - dt).days)
                            break
    except Exception:
        age_days = None

    _RDAP_CACHE[domain] = (age_days, now)
    return age_days


async def _check_safe_browsing(url: str, api_key: str) -> bool:
    if not api_key:
        return False
    endpoint = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={api_key}"
    payload = {
        "client": {"clientId": "sms-guard-egypt", "clientVersion": "1.0.0"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }
    try:
        async with httpx.AsyncClient(timeout=4.0) as client:
            r = await client.post(endpoint, json=payload)
            if r.status_code == 200:
                return bool(r.json().get("matches"))
    except Exception:
        pass
    return False


async def _check_virustotal(url: str, api_key: str) -> int:
    if not api_key:
        return 0
    url_id = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")
    endpoint = f"https://www.virustotal.com/api/v3/urls/{url_id}"
    try:
        async with httpx.AsyncClient(timeout=4.0) as client:
            r = await client.get(endpoint, headers={"x-apikey": api_key})
            if r.status_code == 200:
                stats = (
                    r.json()
                    .get("data", {})
                    .get("attributes", {})
                    .get("last_analysis_stats", {})
                )
                return int(stats.get("malicious", 0)) + int(stats.get("phishing", 0))
    except Exception:
        pass
    return 0


async def analyze_single_url(
    raw_url: str,
    config: Dict[str, Any],
    settings: Settings,
) -> UrlFinding:
    normalized_input = raw_url.replace("[.]", ".").strip()
    if "://" not in normalized_input:
        normalized_input = f"https://{normalized_input}"

    parsed_in = urlparse(normalized_input)
    in_host = _strip_www(parsed_in.hostname or "")
    shorteners = {d.lower() for d in config.get("known_url_shorteners", [])}
    suspicious_tlds = tuple(t.lower() for t in config.get("suspicious_tlds", []))
    providers = config.get("providers", [])

    is_shortener = in_host in shorteners
    expanded = (
        await _unshorten_safely(normalized_input)
        if (is_shortener and settings.allow_url_unshorten)
        else normalized_input
    )

    parsed_exp = urlparse(expanded)
    exp_host = _strip_www(parsed_exp.hostname or in_host)
    reg_domain = _registrable_domain(exp_host)
    is_ip = _is_ip_literal(exp_host)
    is_non_https = parsed_exp.scheme.lower() == "http" or raw_url.lower().startswith("http://")
    has_homo = _has_homoglyph_or_punycode(exp_host)
    susp_tld = any(exp_host.endswith(t) for t in suspicious_tlds)
    lookalike_brand, lookalike_sim = _check_brand_lookalike(exp_host, providers)

    is_official = any(
        exp_host == d.lower() or exp_host.endswith("." + d.lower())
        for p in providers
        for d in p.get("official_domains", [])
    )

    age_days: Optional[int] = None
    sb_flagged = False
    vt_malicious = 0

    if not is_official and not is_ip:
        tasks = []
        if settings.allow_rdap_lookup and reg_domain:
            tasks.append(_lookup_rdap_age_days(reg_domain))
        else:
            tasks.append(asyncio.sleep(0, result=None))
        tasks.append(_check_safe_browsing(expanded, settings.google_safe_browsing_key))
        tasks.append(_check_virustotal(expanded, settings.virustotal_api_key))
        age_days, sb_flagged, vt_malicious = await asyncio.gather(*tasks)

    score = 0.0
    reasons_ar: List[str] = []

    if is_official:
        score = 16.0 if is_non_https else 5.0
        reasons_ar.append(
            f"الرابط راجع لنطاق رسمي معروف ({reg_domain}) لكنه بصيغة http غير مشفرة"
            if is_non_https
            else f"الرابط راجع لنطاق رسمي معروف ({reg_domain})"
        )
    else:
        if sb_flagged:
            score = max(score, 96.0)
            reasons_ar.append("الرابط متبلغ عنه في Google Safe Browsing كموقع احتيال")
        if vt_malicious > 0:
            score = max(score, 92.0)
            reasons_ar.append(f"محركات فحص الأمان (VirusTotal) رصدت الموقع ده كخطر ({vt_malicious})")
        if lookalike_brand and lookalike_sim >= 0.62:
            score = max(score, 88.0)
            reasons_ar.append(f"الدومين بيقلد اسم جهة معروفة ({lookalike_brand}) وده أسلوب انتحال مشهور")
        if is_ip:
            score = max(score, 90.0)
            reasons_ar.append("الرابط بيفتح عنوان IP مباشر مش موقع رسمي")
        if has_homo:
            score = max(score, 85.0)
            reasons_ar.append("اسم الموقع فيه حروف مموهة أو غير قياسية (Homoglyph/Punycode)")
        if susp_tld:
            score = max(score, 82.0)
            reasons_ar.append("امتداد الرابط من الامتدادات المنتشرة في مواقع النصب")
        if is_shortener:
            score = max(score, 68.0 if expanded == normalized_input else 55.0)
            reasons_ar.append("الرابط مختصر وبيخفي العنوان الحقيقي للموقع")
        if age_days is not None and age_days < 60:
            score = max(score, 80.0)
            reasons_ar.append(f"الموقع ده لسه معمول جديد من {age_days} يوم بس، وده علامة خطر")
        if is_non_https:
            score = max(score, 58.0)
            reasons_ar.append("الرابط غير مشفر (http) ومش آمن")
        if "@" in (parsed_exp.netloc or ""):
            score = max(score, 86.0)
            reasons_ar.append("الرابط فيه خدعة @ لتضليل العنوان الحقيقي")
        if not reasons_ar:
            score = 35.0
            reasons_ar.append("الرابط مش تبع موقع رسمي معروف في قائمتنا، خليك حذر")

    return UrlFinding(
        original_url=raw_url,
        expanded_url=expanded,
        registrable_domain=reg_domain,
        is_shortener=is_shortener,
        suspicious_tld=susp_tld,
        lookalike_brand=lookalike_brand,
        lookalike_similarity=lookalike_sim,
        domain_age_days=age_days,
        safe_browsing_flagged=sb_flagged,
        virustotal_malicious=vt_malicious,
        is_ip_literal=is_ip,
        is_non_https=is_non_https,
        has_homoglyph_or_punycode=has_homo,
        risk_score=round(min(100.0, score), 1),
        reason_ar="، ".join(reasons_ar[:2]),
    )


async def analyze_urls(urls: Sequence[str], settings: Optional[Settings] = None) -> UrlCheckResponse:
    cfg = load_verified_senders_config()
    st = settings or get_settings()
    if not urls:
        return UrlCheckResponse(
            max_risk_score=0.0,
            summary_reason_ar="الرسالة مافيهاش روابط",
            findings=[],
        )
    findings = await asyncio.gather(*(analyze_single_url(u, cfg, st) for u in urls[:10]))
    top = max(findings, key=lambda f: f.risk_score)
    return UrlCheckResponse(
        max_risk_score=top.risk_score,
        summary_reason_ar=top.reason_ar,
        findings=list(findings),
    )
