from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_DIR = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=BACKEND_DIR / ".env", extra="ignore", protected_namespaces=("settings_",)
    )

    google_safe_browsing_api_key: str = ""
    urlscan_api_key: str = ""
    virustotal_api_key: str = ""

    database_path: Path = BACKEND_DIR / "guard.db"
    # Trained by ml/train_url_model.py. Missing file = rules only.
    model_path: Path = BACKEND_DIR.parent / "ml" / "models" / "url_domain_model.joblib"

    # Outside lookups must fit the ~1 second fast-check budget.
    safe_browsing_timeout_s: float = 1.5
    rdap_timeout_s: float = 1.5
    # Hard deadline for all outside lookups together; a slow one is skipped.
    fast_check_budget_s: float = 1.0

    # How long cached verdicts live.
    ttl_safe_s: int = 24 * 3600
    ttl_suspicious_s: int = 6 * 3600
    ttl_dangerous_s: int = 21 * 24 * 3600


@lru_cache
def get_settings() -> Settings:
    return Settings()
