"""urlscan.io API client (layer 3 deep scan).

urlscan visits the page in its own sandbox. This server only talks to
urlscan.io's API; it never opens the scanned page itself. Page HTML from
urlscan is attacker-controlled text and is only parsed, never rendered.
"""

from __future__ import annotations

import logging
import re

import httpx

from ..access import RateLimiter

log = logging.getLogger(__name__)

API = "https://urlscan.io/api/v1"
SCREENSHOT = "https://urlscan.io/screenshots/{uuid}.png"
DOM = "https://urlscan.io/dom/{uuid}/"
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

MAX_DOM_BYTES = 2_000_000
MAX_SCREENSHOT_BYTES = 5_000_000


class UrlscanError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def _check_uuid(uuid: str) -> str:
    if not UUID_RE.match(uuid or ""):
        raise UrlscanError("bad_uuid", "Invalid scan id from urlscan.")
    return uuid


class UrlscanClient:
    def __init__(self, http: httpx.AsyncClient, api_key: str, timeout_s: float = 10.0, country: str = "",
                 hourly_budget: int = 80):
        self._http = http
        self._key = api_key
        self._timeout = timeout_s
        self._country = country
        self._budget = RateLimiter()
        self._hourly_budget = hourly_budget

    @property
    def enabled(self) -> bool:
        return bool(self._key)

    async def submit(self, url: str) -> str:
        """Submit an unlisted scan. Returns urlscan's scan uuid."""
        if not self._key:
            raise UrlscanError("not_configured", "Deep scan is not set up on the server (no urlscan API key).")
        if self._budget.hit("scans", self._hourly_budget, 3600) is not None:
            raise UrlscanError("rate_limited", "The deep scan has reached its hourly limit. Try again later.")
        body: dict = {"url": url, "visibility": "unlisted"}
        if self._country:
            body["country"] = self._country
        try:
            r = await self._http.post(
                f"{API}/scan/", json=body, headers={"API-Key": self._key}, timeout=self._timeout
            )
        except httpx.HTTPError as e:
            raise UrlscanError("unavailable", f"Could not reach urlscan.io ({type(e).__name__}).") from e
        if r.status_code == 429:
            raise UrlscanError("rate_limited", "Deep scan is busy right now. Try again in a minute.")
        if r.status_code == 400:
            # urlscan refuses some targets (e.g. its own blocklist of big sites, bad hosts).
            msg = _safe_json(r).get("message") or "urlscan.io refused to scan this link."
            raise UrlscanError("refused", str(msg)[:200])
        if r.status_code in (401, 403):
            raise UrlscanError("not_configured", "urlscan.io rejected the server's API key.")
        if r.status_code >= 400:
            raise UrlscanError("unavailable", f"urlscan.io error {r.status_code}.")
        return _check_uuid(_safe_json(r).get("uuid", ""))

    async def result(self, uuid: str) -> dict | None:
        """The finished result, or None while the scan is still running."""
        _check_uuid(uuid)
        try:
            # Unlisted scans are visible only to their owner, so every read needs the key.
            r = await self._http.get(f"{API}/result/{uuid}/", headers={"API-Key": self._key}, timeout=self._timeout)
        except httpx.HTTPError as e:
            raise UrlscanError("unavailable", f"Could not reach urlscan.io ({type(e).__name__}).") from e
        if r.status_code == 404:
            return None
        if r.status_code == 410:
            raise UrlscanError("deleted", "The scan result was deleted.")
        if r.status_code >= 400:
            raise UrlscanError("unavailable", f"urlscan.io error {r.status_code}.")
        data = _safe_json(r)
        if not data:
            raise UrlscanError("unavailable", "urlscan.io returned an unreadable result.")
        return data

    async def dom(self, uuid: str) -> str | None:
        _check_uuid(uuid)
        try:
            r = await self._http.get(DOM.format(uuid=uuid), headers={"API-Key": self._key}, timeout=self._timeout)
        except httpx.HTTPError:
            return None
        if r.status_code != 200:
            return None
        return r.content[:MAX_DOM_BYTES].decode("utf-8", errors="replace")

    async def screenshot(self, uuid: str) -> bytes | None:
        _check_uuid(uuid)
        try:
            r = await self._http.get(SCREENSHOT.format(uuid=uuid), headers={"API-Key": self._key}, timeout=self._timeout)
        except httpx.HTTPError:
            return None
        if r.status_code != 200 or not r.headers.get("content-type", "").startswith("image/"):
            return None
        if len(r.content) > MAX_SCREENSHOT_BYTES:
            return None
        return r.content


def _safe_json(r: httpx.Response) -> dict:
    try:
        d = r.json()
    except ValueError:
        return {}
    return d if isinstance(d, dict) else {}
