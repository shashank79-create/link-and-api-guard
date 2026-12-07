"""Layered fast check (layers 0-2). Never fetches the checked URL itself."""

from __future__ import annotations

import asyncio
import time
from typing import Awaitable, Callable, Literal

from pydantic import BaseModel

from .config import Settings
from .features import extract_features, site_of
from .rules import is_allowlisted
from .scoring import UrlModel, score
from .threat_db import ThreatDB
from .url_guard import normalize

SafeBrowsingLookup = Callable[[str], Awaitable[list[str] | None]]
DomainAgeLookup = Callable[[str], Awaitable[int | None]]


class CheckResult(BaseModel):
    verdict: Literal["safe", "suspicious", "dangerous"]
    score: int
    reasons: list[str]
    layer: int  # 0 allowlist, 1 blocklist/cache, 2 fast check
    url_hash: str
    cached: bool
    needs_deep_scan: bool
    deep_scan_allowed: bool  # False for links that may carry a secret token
    domain: str
    domain_age_days: int | None = None
    checks_unavailable: list[str] = []
    elapsed_ms: int


class Checker:
    def __init__(
        self,
        settings: Settings,
        db: ThreatDB,
        safe_browsing: SafeBrowsingLookup,
        domain_age: DomainAgeLookup,
        model: UrlModel | None = None,
    ):
        self.settings = settings
        self.db = db
        self.safe_browsing = safe_browsing
        self.domain_age = domain_age
        self.model = model

    def _ttl(self, verdict: str) -> int:
        s = self.settings
        return {"safe": s.ttl_safe_s, "suspicious": s.ttl_suspicious_s}.get(verdict, s.ttl_dangerous_s)

    async def check(self, raw_url: str) -> CheckResult:
        t0 = time.perf_counter()
        u = normalize(raw_url)  # raises UrlRejected
        f = extract_features(u)

        def done(**kw) -> CheckResult:
            kw.setdefault("needs_deep_scan", False)
            kw.setdefault("cached", False)
            return CheckResult(
                url_hash=u.url_hash,
                domain=site_of(u.host),
                deep_scan_allowed=not u.has_token,
                elapsed_ms=int((time.perf_counter() - t0) * 1000),
                **kw,
            )

        # Layer 0: well-known site.
        if is_allowlisted(u, f):
            return done(verdict="safe", score=0, layer=0,
                        reasons=["A well-known, trusted website."])

        # Layer 1: shared blocklist, then cached verdict.
        if (blocked := self.db.blocked_host(u.host)) is not None:
            return done(verdict="dangerous", score=100, layer=1,
                        reasons=[f"Reported as a scam site ({blocked[1]})."])
        def needs_deep(verdict: str) -> bool:
            # A short link hides its destination, and anyone can publish on free hosting
            # (71% of fresh phishing in our evaluation): never settle these without the sandbox.
            return verdict == "suspicious" or ((f.is_shortener or f.is_free_hosting) and verdict != "dangerous")

        if (cached := self.db.get_verdict(u.url_hash)) is not None:
            return done(verdict=cached.verdict, score=cached.score, layer=1, cached=True,
                        reasons=cached.reasons, needs_deep_scan=needs_deep(cached.verdict))

        # Layer 2: Safe Browsing + domain age in parallel, then score.
        # Safe Browsing is the strongest signal, so it gets the longer deadline;
        # domain age (RDAP is often slow) is skipped if it is late.
        sb, age = await asyncio.gather(
            _bounded(self.safe_browsing(u.lookup_url), self.settings.safe_browsing_budget_s),
            _bounded(self.domain_age(f.registered_domain), self.settings.fast_check_budget_s, keep_running=True)
            if not u.is_ip_host else _none(),
        )
        unavailable = []
        if sb is None:
            unavailable.append("safe_browsing")
        if age is None and not u.is_ip_host:
            unavailable.append("domain_age")

        result = score(u, f, domain_age_days=age, safe_browsing_threats=sb, model=self.model)

        if sb and not (f.is_free_hosting or f.is_shortener):
            # Confirmed by an outside list: protect every user at host level.
            self.db.block_host(u.host, "Google Safe Browsing", "safe_browsing")
        reasons = result.reasons
        if f.is_shortener and result.verdict != "dangerous":
            reasons = ["Shortened link: the real destination is hidden until it is scanned."] + reasons[:2]
        ttl = self._ttl(result.verdict)
        if sb is None:
            # Checked without Safe Browsing: don't let an incomplete "safe" stick for a day.
            ttl = min(ttl, self.settings.ttl_incomplete_s)
        self.db.put_verdict(u.url_hash, result.verdict, result.score, reasons, ttl)

        return done(verdict=result.verdict, score=result.score, layer=2, reasons=reasons,
                    needs_deep_scan=needs_deep(result.verdict), domain_age_days=age, checks_unavailable=unavailable)


async def _none() -> None:
    return None


_background: set[asyncio.Task] = set()


async def _bounded(coro, timeout_s: float, keep_running: bool = False):
    """Run a lookup with a hard deadline; None (unknown) if it is too slow.

    keep_running: let a late lookup finish in the background instead of
    cancelling it, so its client-side cache (e.g. RDAP domain age) is filled
    for the next link to the same site.
    """
    if not keep_running:
        try:
            return await asyncio.wait_for(coro, timeout_s)
        except asyncio.TimeoutError:
            return None
    task = asyncio.ensure_future(coro)
    try:
        return await asyncio.wait_for(asyncio.shield(task), timeout_s)
    except asyncio.TimeoutError:
        _background.add(task)  # keep a reference so it isn't garbage-collected
        task.add_done_callback(_background.discard)
        return None
