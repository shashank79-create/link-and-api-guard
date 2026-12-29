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

    # App login and rate limits (access.py). Empty = both off, for local use and evaluation only.
    auth_secret: str = ""
    # Header the host sets to the caller's real address. Only name one that callers cannot fake
    # (Render: CF-Connecting-IP; never X-Forwarded-For). Empty = the connection's own address.
    client_ip_header: str = ""
    # Stay under the free quotas, all callers together (urlscan: 100 private scans an hour, VirusTotal:
    # 500 lookups a day, Safe Browsing: about 10,000 a day, see your Google Cloud console).
    # Reused and cached answers do not count.
    safe_browsing_daily_budget: int = 9000
    urlscan_hourly_budget: int = 80
    virustotal_daily_budget: int = 400

    database_path: Path = BACKEND_DIR / "guard.db"
    # Trained by ml/train_url_model.py. Missing file = rules only.
    model_path: Path = BACKEND_DIR.parent / "ml" / "models" / "url_domain_model.joblib"

    # Outside lookups. Measured live: Safe Browsing ~0.1 s on a warm connection but
    # ~1.2 s on a cold one; RDAP 0.9-3 s. The server warms the Safe Browsing
    # connection at startup and keeps it open (see main.py).
    safe_browsing_timeout_s: float = 2.5
    rdap_timeout_s: float = 1.5
    # Hard deadlines; a lookup that is too slow is skipped and reported as unavailable.
    safe_browsing_budget_s: float = 2.5
    fast_check_budget_s: float = 1.0  # domain age
    # A verdict made without Safe Browsing is cached only this long.
    ttl_incomplete_s: int = 300

    virustotal_timeout_s: float = 4.0

    # Layer 3 deep scan (urlscan.io). Scans take 10-30 s.
    urlscan_timeout_s: float = 10.0
    urlscan_country: str = ""  # e.g. "in" to scan from India (if your urlscan plan allows it)
    deep_scan_first_poll_s: float = 10.0
    deep_scan_poll_interval_s: float = 3.0
    deep_scan_timeout_s: float = 120.0
    deep_scan_reuse_s: int = 24 * 3600

    # How long cached verdicts live.
    ttl_safe_s: int = 24 * 3600
    ttl_suspicious_s: int = 6 * 3600
    ttl_dangerous_s: int = 21 * 24 * 3600


@lru_cache
def get_settings() -> Settings:
    return Settings()
