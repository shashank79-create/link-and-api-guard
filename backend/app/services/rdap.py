"""Domain age via RDAP (the JSON successor to WHOIS).

Only the registered domain name is sent, to rdap.org's bootstrap service, never
the URL itself. Returns age in days, or None when unknown.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone

import httpx

log = logging.getLogger(__name__)

ENDPOINT = "https://rdap.org/domain/{domain}"


def parse_registration_age(data: dict, now: datetime | None = None) -> int | None:
    now = now or datetime.now(timezone.utc)
    for ev in data.get("events", []):
        if ev.get("eventAction") == "registration" and ev.get("eventDate"):
            try:
                created = datetime.fromisoformat(ev["eventDate"].replace("Z", "+00:00"))
            except ValueError:
                return None
            if created.tzinfo is None:
                created = created.replace(tzinfo=timezone.utc)
            return max(0, (now - created).days)
    return None


class RdapClient:
    def __init__(self, http: httpx.AsyncClient, timeout_s: float):
        self._http = http
        self._timeout = timeout_s
        self._cache: dict[str, int | None] = {}

    async def domain_age_days(self, registered_domain: str) -> int | None:
        if not registered_domain or "." not in registered_domain:
            return None
        if registered_domain in self._cache:
            return self._cache[registered_domain]
        try:
            r = await self._http.get(
                ENDPOINT.format(domain=registered_domain),
                timeout=self._timeout,
                follow_redirects=True,
                headers={"Accept": "application/rdap+json"},
            )
            if r.status_code == 404:
                return None
            r.raise_for_status()
            age = parse_registration_age(r.json())
        except (httpx.HTTPError, ValueError) as e:
            log.info("RDAP lookup failed for domain: %s", type(e).__name__)
            return None
        if len(self._cache) > 10_000:
            self._cache.clear()
        self._cache[registered_domain] = age
        return age
