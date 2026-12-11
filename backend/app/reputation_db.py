"""Salted SHA-256 community reputation store (zero raw SMS or raw PII stored)."""

from __future__ import annotations

import hashlib
import math
import os
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional, Tuple
from urllib.parse import urlparse

from .schemas import ReputationLookupResponse, ReputationRecordView


def _normalize_sender(sender: str) -> str:
    s = sender.strip().lower()
    digits = re.sub(r"\D", "", s)
    if digits.startswith("0020"):
        digits = "0" + digits[4:]
    elif digits.startswith("20") and len(digits) >= 11:
        digits = "0" + digits[2:]
    elif len(digits) == 10 and digits.startswith("1"):
        digits = "0" + digits
    if digits and len(digits) >= 8 and re.fullmatch(r"[\d\+\-\s]+", s):
        return digits
    return s


def _normalize_url_and_domain(url: str) -> Tuple[str, str]:
    clean = url.replace("[.]", ".").strip()
    if "://" not in clean:
        clean = "https://" + clean
    parsed = urlparse(clean)
    host = (parsed.hostname or "").lower().lstrip("www.")
    norm_url = f"{host}{parsed.path.rstrip('/')}".lower()
    return norm_url, host


def _wilson_risk_score(scam: int, legit: int) -> float:
    total = scam + legit
    if total == 0:
        return 15.0  # Neutral baseline when unseen in community DB
    # Bayesian Beta-Binomial posterior mean with asymmetric caution prior:
    # 1 scam / 0 legit -> ~47 (warning); 2 scam / 0 legit -> ~63 (high risk);
    # 0 scam / 2 legit -> ~9 (reassuring)
    alpha_prior = 0.6
    beta_prior = 2.0
    posterior = (scam + alpha_prior) / (total + alpha_prior + beta_prior)
    return round(min(98.0, max(5.0, posterior * 100.0)), 1)


class ReputationStore:
    def __init__(self, db_path: str, salt: str) -> None:
        self.db_path = db_path
        self.salt = salt
        if db_path != ":memory:":
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS reputation_hashes (
                    key_hash TEXT PRIMARY KEY,
                    key_type TEXT NOT NULL,
                    scam_reports INTEGER NOT NULL DEFAULT 0,
                    legit_reports INTEGER NOT NULL DEFAULT 0,
                    last_scam_type TEXT,
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.commit()

    def _hash_key(self, key_type: str, value: str) -> str:
        payload = f"{self.salt}:{key_type}:{value}".encode("utf-8")
        return hashlib.sha256(payload).hexdigest()

    def record_report(
        self,
        report_type: str,
        sender: Optional[str] = None,
        urls: Optional[List[str]] = None,
        scam_type: Optional[str] = None,
    ) -> int:
        keys: List[Tuple[str, str]] = []
        if sender and sender.strip():
            keys.append(("sender", _normalize_sender(sender)))
        for u in urls or []:
            nu, dom = _normalize_url_and_domain(u)
            if nu:
                keys.append(("url", nu))
            if dom:
                keys.append(("domain", dom))

        if not keys:
            return 0

        now = datetime.now(timezone.utc).isoformat()
        scam_inc = 1 if report_type == "scam" else 0
        legit_inc = 1 if report_type == "legit" else 0

        with self._connect() as conn:
            for ktype, val in keys:
                kh = self._hash_key(ktype, val)
                conn.execute(
                    """
                    INSERT INTO reputation_hashes (key_hash, key_type, scam_reports, legit_reports, last_scam_type, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(key_hash) DO UPDATE SET
                        scam_reports = scam_reports + excluded.scam_reports,
                        legit_reports = legit_reports + excluded.legit_reports,
                        last_scam_type = COALESCE(excluded.last_scam_type, last_scam_type),
                        updated_at = excluded.updated_at
                    """,
                    (kh, ktype, scam_inc, legit_inc, scam_type, now),
                )
            conn.commit()
        return len(keys)

    def lookup(self, sender: str, urls: Optional[List[str]] = None) -> ReputationLookupResponse:
        keys: List[Tuple[str, str]] = []
        if sender.strip():
            keys.append(("sender", _normalize_sender(sender)))
        for u in urls or []:
            nu, dom = _normalize_url_and_domain(u)
            if nu:
                keys.append(("url", nu))
            if dom:
                keys.append(("domain", dom))

        records: List[ReputationRecordView] = []
        with self._connect() as conn:
            for ktype, val in keys:
                kh = self._hash_key(ktype, val)
                row = conn.execute(
                    "SELECT scam_reports, legit_reports FROM reputation_hashes WHERE key_hash = ?",
                    (kh,),
                ).fetchone()
                scam_c = int(row["scam_reports"]) if row else 0
                legit_c = int(row["legit_reports"]) if row else 0
                records.append(
                    ReputationRecordView(
                        key_type=ktype,
                        scam_reports=scam_c,
                        legit_reports=legit_c,
                        reputation_risk_score=_wilson_risk_score(scam_c, legit_c),
                    )
                )

        if not records:
            return ReputationLookupResponse(
                overall_risk_score=15.0,
                reason_ar="مفيش بلاغات سابقة في قاعدة بيانات المجتمع للرقم أو الرابط ده",
                records=[],
            )

        total_scam = sum(r.scam_reports for r in records)
        total_legit = sum(r.legit_reports for r in records)
        max_risk = max(r.reputation_risk_score for r in records)

        if total_scam > 0 and max_risk >= 45.0:
            reason = f"تم الإبلاغ عن المرسل أو الرابط ده كمحاولة نصب ({total_scam} بلاغ من المستخدمين)"
        elif total_legit >= 3 and total_scam == 0:
            max_risk = 8.0
            reason = f"في تقييمات إيجابية من المجتمع ({total_legit} تأكيد أمان) ومفيش بلاغات نصب"
        else:
            reason = "مفيش بلاغات كافية في قاعدة بيانات المجتمع حتى الآن"

        return ReputationLookupResponse(
            overall_risk_score=max_risk,
            reason_ar=reason,
            records=records,
        )
