"""Fast canonical SMS pattern cache + automatic CSV knowledge-base persistence.

Stores ONLY PII-masked, generalized structural templates (e.g., <NUM>, <PHONE>, [OTP], [CARD])
with their AI/user-verified verdicts and Egyptian Arabic reasons.
Never stores raw phone numbers, amounts, OTPs, cards, or user identifiers.
"""

from __future__ import annotations

import csv
import hashlib
import json
import re
import sqlite3
import threading
import unicodedata
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlparse

_DIGIT_TRANS = str.maketrans("٠١٢٣٤٥٦٧٨٩۰۱۲۳۴۵۶۷۸۹", "01234567890123456789")
_ARABIC_TRANS = str.maketrans("أإآٱىةؤئ", "اااايهوي")
_RE_ZERO_WIDTH = re.compile(r"[\u200B-\u200F\u202A-\u202E\u2060\uFEFF\u061C]")
_RE_TASHKEEL = re.compile(r"[\u064B-\u065F\u0670\u06D6-\u06ED]")
_RE_TATWEEL = re.compile(r"\u0640+")
_RE_URL = re.compile(r"(?i)\b(?:https?://|www\.)[^\s<>\"'\]\)]+")
_RE_MOBILE = re.compile(r"(?<!\d)(?:\+?20|0020)?0?1[0125]\d{8}(?!\d)")
_RE_DATE = re.compile(r"\b\d{1,4}[-/]\d{1,2}[-/]\d{1,4}\b")
_RE_NUM = re.compile(r"\b\d[\d,]*(?:\.\d+)?\b")

CSV_HEADERS = [
    "pattern_hash",
    "sender_bucket",
    "canonical_pattern",
    "verdict",
    "risk_score",
    "confidence",
    "scam_type",
    "reasons_ar",
    "what_to_verify_ar",
    "recommended_action_ar",
    "source",
    "hit_count",
    "updated_at",
]


@dataclass
class CachedPattern:
    pattern_hash: str
    sender_bucket: str
    canonical_pattern: str
    tokens: frozenset[str]
    verdict: str
    risk_score: int
    confidence: float
    scam_type: str
    reasons_ar: List[str]
    what_to_verify_ar: List[str]
    recommended_action_ar: str
    source: str
    hit_count: int
    updated_at: str


def build_sender_bucket(
    sender_type: str,
    matched_brand_id: Optional[str],
    urls: Sequence[str],
) -> str:
    base = f"verified:{matched_brand_id}" if matched_brand_id else f"type:{sender_type}"
    if not urls:
        return f"{base}|nourl"
    hosts = []
    for u in urls[:2]:
        c = u if "://" in u else f"https://{u}"
        try:
            h = (urlparse(c).hostname or "").lower()
            if h.startswith("www."):
                h = h[4:]
            if h:
                hosts.append(h)
        except Exception:
            pass
    host_tag = ",".join(sorted(set(hosts))) if hosts else "unknown_url"
    return f"{base}|url:{host_tag}"


def canonicalize_sms_pattern(sanitized_message: str) -> str:
    """Generalizes sanitized SMS text into a PII-free structural template."""
    s = unicodedata.normalize("NFKC", sanitized_message or "")
    s = _RE_ZERO_WIDTH.sub("", s)
    s = _RE_TASHKEEL.sub("", s)
    s = _RE_TATWEEL.sub("", s)
    s = s.translate(_DIGIT_TRANS)
    s = s.translate(_ARABIC_TRANS)
    s = s.lower()

    def _url_repl(m: re.Match) -> str:
        raw = m.group(0)
        try:
            h = (urlparse(raw if "://" in raw else f"https://{raw}").hostname or "").lower()
            if h.startswith("www."):
                h = h[4:]
            return f"<URL:{h}>" if h else "<URL>"
        except Exception:
            return "<URL>"

    s = _RE_URL.sub(_url_repl, s)
    s = _RE_MOBILE.sub("<PHONE>", s)
    s = _RE_DATE.sub("<DATE>", s)
    s = _RE_NUM.sub("<NUM>", s)
    s = re.sub(r"\s+", " ", s).strip()
    return s


def _tokenize_for_similarity(canonical_text: str) -> frozenset[str]:
    words = canonical_text.split()
    grams = set(words)
    compact = canonical_text.replace(" ", "_")
    for i in range(max(0, len(compact) - 3)):
        grams.add(compact[i : i + 4])
    return frozenset(grams)


def _pattern_hash(sender_bucket: str, canonical_text: str) -> str:
    return hashlib.sha256(f"{sender_bucket}||{canonical_text}".encode("utf-8")).hexdigest()[:32]


class PatternCacheStore:
    def __init__(self, db_path: str, csv_path: str) -> None:
        self.db_path = db_path
        self.csv_path = csv_path
        self._lock = threading.Lock()
        self._cache: Dict[str, CachedPattern] = {}

        if db_path != ":memory:":
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        Path(csv_path).parent.mkdir(parents=True, exist_ok=True)
        self._init_db()
        self._load_cache_into_memory()
        self._export_csv_unlocked()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS learned_sms_patterns (
                    pattern_hash TEXT PRIMARY KEY,
                    sender_bucket TEXT NOT NULL,
                    canonical_pattern TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    confidence REAL NOT NULL,
                    scam_type TEXT NOT NULL,
                    reasons_json TEXT NOT NULL,
                    what_to_verify_json TEXT NOT NULL,
                    recommended_action_ar TEXT NOT NULL,
                    source TEXT NOT NULL,
                    hit_count INTEGER NOT NULL DEFAULT 1,
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.commit()

    def _row_to_pattern(self, row: sqlite3.Row) -> CachedPattern:
        cp = row["canonical_pattern"]
        return CachedPattern(
            pattern_hash=row["pattern_hash"],
            sender_bucket=row["sender_bucket"],
            canonical_pattern=cp,
            tokens=_tokenize_for_similarity(cp),
            verdict=row["verdict"],
            risk_score=int(row["risk_score"]),
            confidence=float(row["confidence"]),
            scam_type=row["scam_type"],
            reasons_ar=json.loads(row["reasons_json"]),
            what_to_verify_ar=json.loads(row["what_to_verify_json"]),
            recommended_action_ar=row["recommended_action_ar"],
            source=row["source"],
            hit_count=int(row["hit_count"]),
            updated_at=row["updated_at"],
        )

    def _load_cache_into_memory(self) -> None:
        with self._lock:
            with self._connect() as conn:
                rows = conn.execute("SELECT * FROM learned_sms_patterns").fetchall()
                self._cache = {r["pattern_hash"]: self._row_to_pattern(r) for r in rows}

    def _export_csv_unlocked(self) -> None:
        try:
            items = sorted(self._cache.values(), key=lambda p: (p.hit_count, p.updated_at), reverse=True)
            with open(self.csv_path, "w", encoding="utf-8-sig", newline="") as f:
                writer = csv.writer(f)
                writer.writerow(CSV_HEADERS)
                for p in items:
                    writer.writerow([
                        p.pattern_hash,
                        p.sender_bucket,
                        p.canonical_pattern,
                        p.verdict,
                        p.risk_score,
                        p.confidence,
                        p.scam_type,
                        " | ".join(p.reasons_ar),
                        " | ".join(p.what_to_verify_ar),
                        p.recommended_action_ar,
                        p.source,
                        p.hit_count,
                        p.updated_at,
                    ])
        except Exception:
            pass

    def lookup(
        self,
        sanitized_message: str,
        sender_type: str,
        matched_brand_id: Optional[str],
        urls: Sequence[str],
        min_similarity: float = 0.86,
    ) -> Optional[Tuple[CachedPattern, float]]:
        canonical = canonicalize_sms_pattern(sanitized_message)
        if len(canonical) < 8:
            return None
        bucket = build_sender_bucket(sender_type, matched_brand_id, urls)
        exact_hash = _pattern_hash(bucket, canonical)

        with self._lock:
            exact = self._cache.get(exact_hash)
            if exact is not None:
                self._increment_hit_unlocked(exact.pattern_hash)
                return exact, 1.0

            q_tokens = _tokenize_for_similarity(canonical)
            if not q_tokens:
                return None

            best_pat: Optional[CachedPattern] = None
            best_sim = 0.0
            for pat in self._cache.values():
                if pat.sender_bucket != bucket:
                    continue
                inter = len(q_tokens & pat.tokens)
                if inter == 0:
                    continue
                union = len(q_tokens | pat.tokens)
                sim = inter / union
                if sim >= min_similarity and sim > best_sim:
                    best_sim = sim
                    best_pat = pat

            if best_pat is not None:
                self._increment_hit_unlocked(best_pat.pattern_hash)
                return best_pat, round(best_sim, 3)
        return None

    def _increment_hit_unlocked(self, pattern_hash: str) -> None:
        pat = self._cache.get(pattern_hash)
        if not pat:
            return
        now = datetime.now(timezone.utc).isoformat()
        pat.hit_count += 1
        pat.updated_at = now
        with self._connect() as conn:
            conn.execute(
                "UPDATE learned_sms_patterns SET hit_count = ?, updated_at = ? WHERE pattern_hash = ?",
                (pat.hit_count, now, pattern_hash),
            )
            conn.commit()
        if pat.hit_count % 5 == 0:
            self._export_csv_unlocked()

    def save_pattern(
        self,
        sanitized_message: str,
        sender_type: str,
        matched_brand_id: Optional[str],
        urls: Sequence[str],
        verdict: str,
        risk_score: int,
        confidence: float,
        scam_type: str,
        reasons_ar: List[str],
        what_to_verify_ar: List[str],
        recommended_action_ar: str,
        source: str = "internlm",
        overwrite_user_confirmed: bool = False,
    ) -> str:
        canonical = canonicalize_sms_pattern(sanitized_message)
        bucket = build_sender_bucket(sender_type, matched_brand_id, urls)
        ph = _pattern_hash(bucket, canonical)
        now = datetime.now(timezone.utc).isoformat()

        with self._lock:
            existing = self._cache.get(ph)
            if existing and existing.source == "user_confirmed" and not overwrite_user_confirmed:
                return ph
            hits = (existing.hit_count + 1) if existing else 1
            pat = CachedPattern(
                pattern_hash=ph,
                sender_bucket=bucket,
                canonical_pattern=canonical,
                tokens=_tokenize_for_similarity(canonical),
                verdict=verdict,
                risk_score=int(risk_score),
                confidence=float(confidence),
                scam_type=scam_type,
                reasons_ar=reasons_ar,
                what_to_verify_ar=what_to_verify_ar,
                recommended_action_ar=recommended_action_ar,
                source=source,
                hit_count=hits,
                updated_at=now,
            )
            self._cache[ph] = pat
            with self._connect() as conn:
                conn.execute(
                    """
                    INSERT INTO learned_sms_patterns (
                        pattern_hash, sender_bucket, canonical_pattern, verdict, risk_score,
                        confidence, scam_type, reasons_json, what_to_verify_json,
                        recommended_action_ar, source, hit_count, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(pattern_hash) DO UPDATE SET
                        verdict = excluded.verdict,
                        risk_score = excluded.risk_score,
                        confidence = excluded.confidence,
                        scam_type = excluded.scam_type,
                        reasons_json = excluded.reasons_json,
                        what_to_verify_json = excluded.what_to_verify_json,
                        recommended_action_ar = excluded.recommended_action_ar,
                        source = excluded.source,
                        hit_count = hit_count + 1,
                        updated_at = excluded.updated_at
                    """,
                    (
                        ph,
                        bucket,
                        canonical,
                        verdict,
                        int(risk_score),
                        float(confidence),
                        scam_type,
                        json.dumps(reasons_ar, ensure_ascii=False),
                        json.dumps(what_to_verify_ar, ensure_ascii=False),
                        recommended_action_ar,
                        source,
                        hits,
                        now,
                    ),
                )
                conn.commit()
            self._export_csv_unlocked()
        return ph

    def stats(self) -> dict:
        with self._lock:
            total = len(self._cache)
            scams = sum(1 for p in self._cache.values() if p.verdict == "scam")
            safes = sum(1 for p in self._cache.values() if p.verdict == "safe")
            total_hits = sum(p.hit_count for p in self._cache.values())
            return {
                "total_patterns": total,
                "scam_patterns": scams,
                "safe_patterns": safes,
                "total_hits": total_hits,
                "csv_path": self.csv_path,
            }
