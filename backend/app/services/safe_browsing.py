"""Google Safe Browsing v4 Lookup API.

Returns the list of threat types for the URL, [] if clean, or None if the
lookup could not be made (no key, timeout, error). None never blocks a verdict.
"""

from __future__ import annotations

import logging

import httpx

from ..access import RateLimiter

log = logging.getLogger(__name__)

ENDPOINT = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
THREAT_TYPES = ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"]


class SafeBrowsingClient:
    def __init__(self, http: httpx.AsyncClient, api_key: str, timeout_s: float, daily_budget: int = 9000):
        self._http = http
        self._key = api_key
        self._timeout = timeout_s
        self._budget = RateLimiter()
        self._daily_budget = daily_budget

    @property
    def enabled(self) -> bool:
        return bool(self._key)

    async def lookup(self, url: str) -> list[str] | None:
        if not self._key:
            return None
        if self._budget.hit("lookups", self._daily_budget, 24 * 3600) is not None:
            log.warning("Safe Browsing daily budget reached")
            return None
        body = {
            "client": {"clientId": "link-apk-guard", "clientVersion": "0.1.0"},
            "threatInfo": {
                "threatTypes": THREAT_TYPES,
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": url}],
            },
        }
        try:
            r = await self._http.post(ENDPOINT, params={"key": self._key}, json=body, timeout=self._timeout)
            r.raise_for_status()
            data = r.json()
        except (httpx.HTTPError, ValueError) as e:
            log.warning("Safe Browsing lookup failed: %s", type(e).__name__)
            return None
        return sorted({m.get("threatType", "UNKNOWN") for m in data.get("matches", [])})
