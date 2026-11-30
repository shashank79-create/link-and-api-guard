"""Layer 3: run a urlscan.io sandbox scan and track it until it finishes.

Flow: the phone calls POST /v1/deep-scan, gets a scan_id, opens the page in
Safe Mode meanwhile, and polls GET /v1/deep-scan/{scan_id} every few seconds.
Polling urlscan happens lazily inside those GETs, so no background worker is
needed.
"""

from __future__ import annotations

import secrets
import time
from typing import Literal
from urllib.parse import urlsplit

from pydantic import BaseModel

from .checker import Checker
from .config import Settings
from .deep_scan import analyze
from .features import FREE_HOSTING_SUFFIXES, URL_SHORTENERS, host_matches
from .services.urlscan import UrlscanClient, UrlscanError
from .threat_db import ThreatDB
from .url_guard import UrlRejected, normalize


class DeepScanStatus(BaseModel):
    scan_id: str | None = None  # None when no sandbox scan was needed
    status: Literal["pending", "done", "failed"]
    poll_after_s: float | None = None
    verdict: Literal["safe", "suspicious", "dangerous"] | None = None
    score: int | None = None
    reasons: list[str] = []
    final_domain: str | None = None
    redirected: bool | None = None
    page_title: str | None = None  # text from the scanned page; show as plain text only
    screenshot_url: str | None = None
    error_code: str | None = None
    error: str | None = None


class DeepScanner:
    def __init__(self, settings: Settings, db: ThreatDB, checker: Checker, urlscan: UrlscanClient):
        self.settings = settings
        self.db = db
        self.checker = checker
        self.urlscan = urlscan

    def _view(self, job: dict) -> DeepScanStatus:
        s = DeepScanStatus(scan_id=job["scan_id"], status=job["status"])
        if job["status"] == "pending":
            elapsed = time.time() - job["created_at"]
            s.poll_after_s = round(max(self.settings.deep_scan_poll_interval_s,
                                       self.settings.deep_scan_first_poll_s - elapsed), 1)
        elif job["status"] == "done" and job["result"]:
            r = job["result"]
            s.verdict, s.score, s.reasons = r["verdict"], r["score"], r["reasons"]
            s.final_domain, s.redirected, s.page_title = r["final_domain"], r["redirected"], r["page_title"]
            s.screenshot_url = f"/v1/deep-scan/{job['scan_id']}/screenshot"
        else:
            s.error_code, s.error = job["error_code"], job["error"]
        return s

    async def start(self, raw_url: str) -> DeepScanStatus:
        u = normalize(raw_url)  # rejects private / local targets and bad schemes
        if u.has_token:
            raise UrlRejected(
                "token_link",
                "This link looks like it contains a private code (login, reset or order link), "
                "so it is not sent to the sandbox.",
            )

        fast = await self.checker.check(raw_url)
        if fast.layer == 0 or (fast.verdict == "dangerous" and fast.layer == 1 and not fast.cached):
            # Trusted site, or already on the shared blocklist: nothing to learn from a scan.
            return DeepScanStatus(status="done", verdict=fast.verdict, score=fast.score, reasons=fast.reasons)

        existing = self.db.recent_deep_scan(u.url_hash, self.settings.deep_scan_reuse_s)
        if existing:
            return await self.status(existing["scan_id"])

        scan_id = secrets.token_urlsafe(16)
        self.db.create_deep_scan(scan_id, u.url_hash, fast.score, fast.reasons)
        try:
            uuid = await self.urlscan.submit(u.url)
        except UrlscanError as e:
            self.db.update_deep_scan(scan_id, status="failed", error_code=e.code, error=e.message)
        else:
            self.db.update_deep_scan(scan_id, urlscan_uuid=uuid)
        return self._view(self.db.get_deep_scan(scan_id))

    async def status(self, scan_id: str) -> DeepScanStatus | None:
        job = self.db.get_deep_scan(scan_id)
        if job is None:
            return None
        if job["status"] != "pending":
            return self._view(job)

        now = time.time()
        s = self.settings
        if now - job["created_at"] > s.deep_scan_timeout_s:
            self.db.update_deep_scan(scan_id, status="failed", error_code="timeout",
                                     error="The sandbox scan took too long.")
            return self._view(self.db.get_deep_scan(scan_id))
        if now - job["created_at"] < s.deep_scan_first_poll_s or now - job["polled_at"] < s.deep_scan_poll_interval_s:
            return self._view(job)

        self.db.update_deep_scan(scan_id, polled_at=now)
        try:
            result = await self.urlscan.result(job["urlscan_uuid"])
        except UrlscanError as e:
            self.db.update_deep_scan(scan_id, status="failed", error_code=e.code, error=e.message)
            return self._view(self.db.get_deep_scan(scan_id))
        if result is None:
            return self._view(self.db.get_deep_scan(scan_id))

        dom = await self.urlscan.dom(job["urlscan_uuid"])
        d = analyze(result, dom, job["fast_score"], job["fast_reasons"])
        self.db.update_deep_scan(scan_id, status="done", result={
            "verdict": d.verdict, "score": d.score, "reasons": d.reasons, "signals": d.signals,
            "final_domain": d.final_domain, "redirected": d.redirected, "page_title": d.page_title,
        })
        # The sandbox verdict replaces the fast-check verdict for this link.
        ttl = {"safe": s.ttl_safe_s, "suspicious": s.ttl_suspicious_s}.get(d.verdict, s.ttl_dangerous_s)
        self.db.put_verdict(job["url_hash"], d.verdict, d.score, d.reasons, ttl)
        if d.malicious_by_urlscan:
            self._block_confirmed(result)
        return self._view(self.db.get_deep_scan(scan_id))

    def _block_confirmed(self, result: dict) -> None:
        """urlscan confirmed it: block the start and final hosts for every user."""
        urls = [(result.get("task") or {}).get("url", ""), (result.get("page") or {}).get("url", "")]
        for url in urls:
            host = (urlsplit(url).hostname or "").lower()
            if not host:
                continue
            try:
                normalize(url)
            except UrlRejected:
                continue
            if host_matches(host, FREE_HOSTING_SUFFIXES) or host_matches(host, URL_SHORTENERS):
                continue  # shared platforms: the per-URL verdict cache covers these
            self.db.block_host(host, "urlscan.io sandbox", "urlscan")

    async def screenshot(self, scan_id: str) -> bytes | None:
        job = self.db.get_deep_scan(scan_id)
        if not job or job["status"] != "done" or not job["urlscan_uuid"]:
            return None
        try:
            return await self.urlscan.screenshot(job["urlscan_uuid"])
        except UrlscanError:
            return None
