"""Link & APK Guard backend: fast link check API.

Run:  uvicorn app.main:app --reload   (from backend/)
"""

from __future__ import annotations

import asyncio
import logging
import time
from contextlib import asynccontextmanager

import httpx
from fastapi import Depends, FastAPI, HTTPException, Request, Response
from pydantic import BaseModel, Field

from .access import Access
from .apk import ApkChecker, ApkReport, ApkVerdict
from .checker import Checker, CheckResult
from .config import get_settings
from .deep_scanner import DeepScanner, DeepScanStatus
from .model import load_model
from .services.urlscan import UrlscanClient
from .services.rdap import RdapClient
from .services.safe_browsing import SafeBrowsingClient
from .services.virustotal import VirusTotalClient
from .threat_db import ThreatDB
from .url_guard import UrlRejected


log = logging.getLogger("uvicorn.error")


class CheckRequest(BaseModel):
    url: str = Field(..., max_length=4096, description="The link the user tapped.")


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = get_settings()
    app.state.access = Access(settings.auth_secret, settings.client_ip_header)
    if not app.state.access.enabled:
        log.warning("AUTH_SECRET is not set: login and rate limits are OFF. Never host the server like this.")
    # Keep connections open for a few minutes: a cold TLS connection to Google
    # costs ~1 s, a warm one ~0.1 s. (httpx's default keep-alive is only 5 s.)
    http = httpx.AsyncClient(
        headers={"User-Agent": "link-apk-guard/0.1"},
        limits=httpx.Limits(keepalive_expiry=240),
    )
    db = ThreatDB(settings.database_path)
    sb = SafeBrowsingClient(http, settings.google_safe_browsing_api_key, settings.safe_browsing_timeout_s,
                            settings.safe_browsing_daily_budget)
    rdap = RdapClient(http, settings.rdap_timeout_s)
    model = load_model(settings.model_path)
    app.state.checker = Checker(settings, db, sb.lookup, rdap.domain_age_days, model=model)
    urlscan = UrlscanClient(http, settings.urlscan_api_key, settings.urlscan_timeout_s, settings.urlscan_country,
                            settings.urlscan_hourly_budget)
    app.state.deep = DeepScanner(settings, db, app.state.checker, urlscan)
    vt = VirusTotalClient(http, settings.virustotal_api_key, settings.virustotal_timeout_s,
                          settings.virustotal_daily_budget)
    app.state.apk = ApkChecker(db, vt)
    app.state.safe_browsing_enabled = sb.enabled
    app.state.urlscan_enabled = urlscan.enabled
    app.state.virustotal_enabled = vt.enabled
    app.state.model_loaded = model is not None
    # Warm the Safe Browsing connection so the first real check isn't the slow one.
    warmup = asyncio.create_task(sb.lookup("https://example.com/")) if sb.enabled else None
    try:
        yield
    finally:
        if warmup is not None and not warmup.done():
            warmup.cancel()
        await http.aclose()
        db.close()


app = FastAPI(title="Link & APK Guard", version="0.1.0", lifespan=lifespan)


def admit(rule: str):
    """Route dependency: login plus the rate limits of `rule` (access.RULES)."""
    async def check_access(request: Request) -> None:
        request.app.state.access.admit(request, rule)

    return Depends(check_access)


@app.get("/health")
async def health(request: Request) -> dict:
    return {
        "status": "ok",
        "login": request.app.state.access.enabled,
        "sees_caller_address": request.app.state.access.sees_address(request),
        "safe_browsing": request.app.state.safe_browsing_enabled,
        "ml_model": request.app.state.model_loaded,
        "deep_scan": request.app.state.urlscan_enabled,
        "virustotal": request.app.state.virustotal_enabled,
    }


@app.post("/v1/register", dependencies=[admit("register")])
async def register(request: Request) -> dict:
    """Sign up one app install. The token holds a random id, nothing about the phone or its user."""
    return {"token": request.app.state.access.new_token()}


@app.post("/v1/check", response_model=CheckResult, dependencies=[admit("check"), admit("check_day")])
async def check(body: CheckRequest, request: Request) -> CheckResult:
    try:
        return await request.app.state.checker.check(body.url)
    except UrlRejected as e:
        raise HTTPException(status_code=422, detail={"code": e.code, "message": e.message}) from e


@app.post("/v1/deep-scan", response_model=DeepScanStatus, status_code=202, dependencies=[admit("deep_scan")])
async def deep_scan_start(body: CheckRequest, request: Request) -> DeepScanStatus:
    """Start a sandbox scan (layer 3). Poll GET /v1/deep-scan/{scan_id} for the result."""
    try:
        return await request.app.state.deep.start(body.url)
    except UrlRejected as e:
        raise HTTPException(status_code=422, detail={"code": e.code, "message": e.message}) from e


@app.get("/v1/deep-scan/{scan_id}", response_model=DeepScanStatus, dependencies=[admit("read")])
async def deep_scan_status(scan_id: str, request: Request) -> DeepScanStatus:
    s = await request.app.state.deep.status(scan_id[:64])
    if s is None:
        raise HTTPException(status_code=404, detail={"code": "not_found", "message": "No such scan."})
    return s


@app.get("/v1/deep-scan/{scan_id}/screenshot", dependencies=[admit("screenshot")])
async def deep_scan_screenshot(scan_id: str, request: Request) -> Response:
    """The sandbox's screenshot of the page, proxied so the phone only talks to us."""
    png = await request.app.state.deep.screenshot(scan_id[:64])
    if png is None:
        raise HTTPException(status_code=404, detail={"code": "no_screenshot", "message": "No screenshot."})
    return Response(content=png, media_type="image/png",
                    headers={"Cache-Control": "private, max-age=86400", "X-Content-Type-Options": "nosniff"})


@app.post("/v1/apk/check", response_model=ApkVerdict, dependencies=[admit("apk")])
async def apk_check(body: ApkReport, request: Request) -> ApkVerdict:
    """Verdict for an APK the user is about to install. Takes the hash and metadata
    the phone read from the file; the APK itself is never uploaded."""
    return await request.app.state.apk.check(body)


@app.get("/v1/blocklist", dependencies=[admit("read")])
async def blocklist(request: Request, since: float = 0.0) -> dict:
    """Hosts added since `since` (unix time). The phone pulls this daily."""
    items = request.app.state.checker.db.blocklist_since(since)
    return {"generated_at": time.time(), "hosts": items}
