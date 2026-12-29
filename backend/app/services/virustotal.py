"""VirusTotal file-hash lookup (API v3).

Only the SHA-256 is sent. Files are never uploaded: a user's APK may contain
personal data, and the server never handles app binaries at all.
"""

from __future__ import annotations

import logging
import re
from dataclasses import asdict, dataclass

import httpx

from ..access import RateLimiter

log = logging.getLogger(__name__)

ENDPOINT = "https://www.virustotal.com/api/v3/files/{sha256}"
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


@dataclass
class VtReport:
    found: bool
    malicious: int = 0
    suspicious: int = 0
    harmless: int = 0
    undetected: int = 0
    threat_label: str | None = None

    @property
    def engines(self) -> int:
        return self.malicious + self.suspicious + self.harmless + self.undetected

    def as_dict(self) -> dict:
        d = asdict(self)
        d["engines"] = self.engines
        return d


def parse_vt(data: dict) -> VtReport:
    attrs = ((data or {}).get("data") or {}).get("attributes") or {}
    stats = attrs.get("last_analysis_stats") or {}
    label = ((attrs.get("popular_threat_classification") or {}).get("suggested_threat_label"))
    return VtReport(
        found=True,
        malicious=int(stats.get("malicious") or 0),
        suspicious=int(stats.get("suspicious") or 0),
        harmless=int(stats.get("harmless") or 0),
        undetected=int(stats.get("undetected") or 0),
        threat_label=str(label)[:100] if label else None,
    )


class VirusTotalClient:
    def __init__(self, http: httpx.AsyncClient, api_key: str, timeout_s: float = 4.0,
                 daily_budget: int = 400):
        self._http = http
        self._key = api_key
        self._timeout = timeout_s
        self._budget = RateLimiter()
        self._daily_budget = daily_budget

    @property
    def enabled(self) -> bool:
        return bool(self._key)

    async def lookup(self, sha256: str) -> VtReport | None:
        """VirusTotal's verdict for this hash; found=False if it has never seen
        the file; None if the lookup could not be made (no key, rate limit, error)."""
        sha256 = sha256.lower()
        if not self._key or not SHA256_RE.match(sha256):
            return None
        if self._budget.hit("lookups", self._daily_budget, 24 * 3600) is not None:
            log.warning("VirusTotal daily budget reached")
            return None
        try:
            r = await self._http.get(
                ENDPOINT.format(sha256=sha256), headers={"x-apikey": self._key}, timeout=self._timeout
            )
        except httpx.HTTPError as e:
            log.warning("VirusTotal lookup failed: %s", type(e).__name__)
            return None
        if r.status_code == 404:
            return VtReport(found=False)
        if r.status_code != 200:
            log.warning("VirusTotal returned %s", r.status_code)
            return None
        try:
            return parse_vt(r.json())
        except (ValueError, TypeError):
            return None
