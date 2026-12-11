"""Configuration loader for SMS Guard backend proxy (zero hardcoded secrets)."""

from __future__ import annotations

import json
import os
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict

from dotenv import load_dotenv

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
load_dotenv(Path(__file__).resolve().parent.parent / ".env")


class Settings:
    def __init__(self) -> None:
        self.llm_provider: str = os.getenv("LLM_PROVIDER", "internlm").strip().lower()
        self.gemini_api_key: str = os.getenv("GEMINI_API_KEY", "").strip()
        self.openai_api_key: str = os.getenv("OPENAI_API_KEY", "").strip()
        self.openai_base_url: str = os.getenv("OPENAI_BASE_URL", "").strip()
        self.internlm_api_key: str = os.getenv("INTERNLM_API_KEY", "").strip()
        self.internlm_base_url: str = os.getenv(
            "INTERNLM_BASE_URL", "https://chat.intern-ai.org.cn/api/v1"
        ).strip()
        self.ollama_base_url: str = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434").strip()
        self.llm_model: str = os.getenv("LLM_MODEL", "intern-latest").strip()

        self.google_safe_browsing_key: str = os.getenv("GOOGLE_SAFE_BROWSING_API_KEY", "").strip()
        self.virustotal_api_key: str = os.getenv("VIRUSTOTAL_API_KEY", "").strip()

        default_db = str(Path(__file__).resolve().parent.parent / "data" / "reputation.db")
        self.reputation_db_path: str = os.getenv("REPUTATION_DB_PATH", default_db)
        default_csv = str(Path(__file__).resolve().parent.parent / "data" / "learned_patterns.csv")
        self.learned_patterns_csv_path: str = os.getenv("LEARNED_PATTERNS_CSV_PATH", default_csv)
        self.reputation_hash_salt: str = os.getenv(
            "REPUTATION_HASH_SALT", "smsguard-dev-salt-replace-in-prod"
        )

        self.allow_rdap_lookup: bool = (
            os.getenv("ALLOW_RDAP_LIVE_LOOKUP", "true").strip().lower() == "true"
        )
        self.allow_url_unshorten: bool = (
            os.getenv("ALLOW_URL_UNSHORTEN_NETWORK", "true").strip().lower() == "true"
        )
        self.family_webhook_url: str = os.getenv("FAMILY_ALERT_WEBHOOK_URL", "").strip()
        self.verified_config_path: Path = Path(
            os.getenv("VERIFIED_CONFIG_PATH", str(REPO_ROOT / "config" / "verified_senders.json"))
        )
        self.prompts_dir: Path = Path(os.getenv("PROMPTS_DIR", str(REPO_ROOT / "prompts")))


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()


def load_verified_senders_config(path: Path | None = None) -> Dict[str, Any]:
    cfg_path = path or get_settings().verified_config_path
    with open(cfg_path, "r", encoding="utf-8") as f:
        return json.load(f)
