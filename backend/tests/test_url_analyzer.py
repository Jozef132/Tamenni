import asyncio
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.config import Settings
from app.url_analyzer import _is_public_routable_host, analyze_urls


def _offline_settings() -> Settings:
    s = Settings()
    s.allow_rdap_lookup = False
    s.allow_url_unshorten = False
    s.google_safe_browsing_key = ""
    s.virustotal_api_key = ""
    return s


def test_ssrf_blocks_private_and_loopback_hosts():
    assert _is_public_routable_host("127.0.0.1") is False
    assert _is_public_routable_host("169.254.169.254") is False
    assert _is_public_routable_host("10.0.0.5") is False
    assert _is_public_routable_host("192.168.1.1") is False
    assert _is_public_routable_host("localhost") is False


def test_official_domains_low_risk_vs_lookalikes_high_risk():
    st = _offline_settings()
    res_official = asyncio.run(
        analyze_urls(["https://www.nbe.com.eg", "https://vodafone.com.eg/cash", "http://vf.eg/vfstores"], st)
    )
    assert res_official.max_risk_score <= 18.0

    res_phish = asyncio.run(
        analyze_urls(["https://vodafonecash-egypt.xyz/login", "http://185.10.20.30/ipn"], st)
    )
    assert res_phish.max_risk_score >= 85.0
    assert any(f.lookalike_brand is not None for f in res_phish.findings)
    assert any(f.is_ip_literal for f in res_phish.findings)
    assert any(f.suspicious_tld for f in res_phish.findings)


def test_shortener_and_punycode_flagged():
    st = _offline_settings()
    res = asyncio.run(analyze_urls(["https://bit.ly/vf-cash-eg", "https://xn--vodafne-9za.com"], st))
    assert res.max_risk_score >= 68.0
    assert res.findings[0].is_shortener is True
    assert res.findings[1].has_homoglyph_or_punycode is True


def test_registrable_domain_lookalike_catches_3char_banks_without_generic_false_positives():
    st = _offline_settings()

    # Official Charity/NGO domain with www. works cleanly, and benign generic words (digital/call/web/accept) are not flagged
    res_safe = asyncio.run(
        analyze_urls(
            [
                "https://www.wa3i.net/guide",
                "https://maps.app.goo.gl/abc123",
                "https://forms.office.com/r/sample",
                "https://myfawryapp.com:9443/fawry-server/wap",
                "https://digitalocean.com/docs",
                "https://callcenter.net/help",
                "https://web-portal.org/home",
            ],
            st,
        )
    )
    assert res_safe.findings[0].risk_score <= 15.0
    assert res_safe.findings[1].risk_score <= 15.0
    assert res_safe.findings[2].risk_score <= 15.0
    assert res_safe.findings[3].risk_score <= 15.0
    assert "نطاق رسمي" in res_safe.findings[0].reason_ar
    assert all(f.lookalike_brand is None for f in res_safe.findings)

    # 3-char Egyptian banks separated by hyphens must still be caught cleanly
    res_bank_phish = asyncio.run(
        analyze_urls(
            [
                "https://nbe-egypt-portal.com/verify",
                "https://cib-egypt-help.com/cancel",
            ],
            st,
        )
    )
    assert all(f.lookalike_brand is not None and f.lookalike_similarity >= 0.9 for f in res_bank_phish.findings)
    assert res_bank_phish.max_risk_score >= 85.0
