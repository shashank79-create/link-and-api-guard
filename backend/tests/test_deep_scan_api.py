"""Deep-scan API flow with urlscan.io mocked by respx. No real network calls."""

import httpx
import pytest
import respx
from fastapi.testclient import TestClient

from app.checker import Checker
from app.config import Settings, get_settings
from app.deep_scanner import DeepScanner
from app.services.urlscan import API, DOM, SCREENSHOT, UrlscanClient
from app.threat_db import ThreatDB

UUID = "0e5b7ab5-1234-4cde-9f00-aabbccddeeff"
PHISH_HTML = (
    "<html><head><title>SBI Net Banking</title></head><body>"
    "<form action='https://grab.example.top/p'><input type='password' name='p'><input name='otp'></form></body></html>"
)


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("DATABASE_PATH", str(tmp_path / "t.db"))
    get_settings.cache_clear()
    from app.main import app

    async def no_sb(_):
        return []

    async def old(_):
        return 4000

    with respx.mock(assert_all_called=False) as mock, TestClient(app) as client:
        settings = Settings(database_path=tmp_path / "t2.db", urlscan_api_key="test-key",
                            deep_scan_first_poll_s=0, deep_scan_poll_interval_s=0)
        db = ThreatDB(settings.database_path)
        checker = Checker(settings, db, no_sb, old)
        http = httpx.AsyncClient()
        app.state.checker = checker
        app.state.deep = DeepScanner(settings, db, checker, UrlscanClient(http, "test-key"))
        yield client, mock, app.state.deep
    get_settings.cache_clear()


def mock_scan(mock, result_json=None, dom=PHISH_HTML, pending_first=False):
    submit = mock.post(f"{API}/scan/").mock(return_value=httpx.Response(200, json={"uuid": UUID}))
    responses = [httpx.Response(404)] if pending_first else []
    responses.append(httpx.Response(200, json=result_json))
    res = mock.get(f"{API}/result/{UUID}/").mock(side_effect=responses)
    mock.get(DOM.format(uuid=UUID)).mock(return_value=httpx.Response(200, text=dom))
    mock.get(SCREENSHOT.format(uuid=UUID)).mock(
        return_value=httpx.Response(200, content=b"\x89PNG fake", headers={"content-type": "image/png"}))
    return submit, res


def urlscan_result(url, malicious=False):
    return {"task": {"url": url}, "page": {"url": url}, "verdicts": {"overall": {"malicious": malicious, "score": 0}},
            "data": {"requests": []}, "lists": {"urls": []}}


def test_full_flow_pending_then_done(env):
    client, mock, _ = env
    url = "https://sbi-netbanking-help.example.in/login"
    submit, res = mock_scan(mock, urlscan_result(url), pending_first=True)

    r = client.post("/v1/deep-scan", json={"url": url})
    assert r.status_code == 202
    s = r.json()
    assert s["status"] == "pending" and s["scan_id"] and "uuid" not in str(s)
    body = submit.calls[0].request.content
    assert b'"visibility":"unlisted"' in body.replace(b" ", b"")

    s = client.get(f"/v1/deep-scan/{s['scan_id']}").json()
    assert s["status"] == "pending"
    s = client.get(f"/v1/deep-scan/{s['scan_id']}").json()
    assert s["status"] == "done" and s["verdict"] == "dangerous"
    assert any("SBI" in r for r in s["reasons"])
    assert s["page_title"] == "SBI Net Banking"
    # Unlisted scans are owner-only: reading the result without the key gets a 403.
    assert all(c.request.headers.get("API-Key") == "test-key" for c in res.calls)

    shot = client.get(s["screenshot_url"])
    assert shot.status_code == 200 and shot.headers["content-type"] == "image/png"

    # The sandbox verdict is now the cached verdict for this link.
    c = client.post("/v1/check", json={"url": url}).json()
    assert c["layer"] == 1 and c["cached"] and c["verdict"] == "dangerous"


def test_same_link_reuses_scan(env):
    client, mock, _ = env
    url = "https://unknown-shop.example.in/offer"
    submit, _ = mock_scan(mock, urlscan_result(url), dom="<html></html>")
    a = client.post("/v1/deep-scan", json={"url": url}).json()
    b = client.post("/v1/deep-scan", json={"url": url}).json()
    assert a["scan_id"] == b["scan_id"] and submit.call_count == 1


def test_urlscan_malicious_blocks_host_for_everyone(env):
    client, mock, _ = env
    url = "https://prize-claim.example.org/win"
    mock_scan(mock, urlscan_result(url, malicious=True), dom="<html></html>")
    s = client.post("/v1/deep-scan", json={"url": url}).json()
    s = client.get(f"/v1/deep-scan/{s['scan_id']}").json()
    assert s["verdict"] == "dangerous"
    hosts = [h["host"] for h in client.get("/v1/blocklist").json()["hosts"]]
    assert hosts == ["prize-claim.example.org"]
    other = client.post("/v1/check", json={"url": "https://prize-claim.example.org/other"}).json()
    assert other["verdict"] == "dangerous" and other["layer"] == 1


def test_free_hosting_not_blocked_at_host_level(env):
    client, mock, _ = env
    url = "https://sites.google.com/view/fake-sbi"
    mock_scan(mock, urlscan_result(url, malicious=True), dom="<html></html>")
    s = client.post("/v1/deep-scan", json={"url": url}).json()
    client.get(f"/v1/deep-scan/{s['scan_id']}")
    assert client.get("/v1/blocklist").json()["hosts"] == []


def test_token_link_never_sent(env):
    client, mock, _ = env
    submit, _ = mock_scan(mock, {})
    r = client.post("/v1/deep-scan", json={"url": "https://shop.example.in/reset?token=abc123"})
    assert r.status_code == 422 and r.json()["detail"]["code"] == "token_link"
    assert submit.call_count == 0


def test_private_address_never_sent(env):
    client, mock, _ = env
    submit, _ = mock_scan(mock, {})
    r = client.post("/v1/deep-scan", json={"url": "http://192.168.1.1/admin"})
    assert r.status_code == 422 and submit.call_count == 0


def test_trusted_site_needs_no_scan(env):
    client, mock, _ = env
    submit, _ = mock_scan(mock, {})
    s = client.post("/v1/deep-scan", json={"url": "https://en.wikipedia.org/wiki/India"}).json()
    assert s["status"] == "done" and s["verdict"] == "safe" and s["scan_id"] is None
    assert submit.call_count == 0


@pytest.mark.parametrize("status,code", [(429, "rate_limited"), (400, "refused"), (401, "not_configured"), (500, "unavailable")])
def test_submit_errors_reported(env, status, code):
    client, mock, _ = env
    mock.post(f"{API}/scan/").mock(return_value=httpx.Response(status, json={"message": "nope"}))
    s = client.post("/v1/deep-scan", json={"url": "https://odd-site.example.net/"}).json()
    assert s["status"] == "failed" and s["error_code"] == code


def test_missing_api_key(env):
    client, mock, deep = env
    deep.urlscan = UrlscanClient(httpx.AsyncClient(), "")
    s = client.post("/v1/deep-scan", json={"url": "https://odd-site.example.net/"}).json()
    assert s["error_code"] == "not_configured"


def test_timeout(env):
    client, mock, deep = env
    mock.post(f"{API}/scan/").mock(return_value=httpx.Response(200, json={"uuid": UUID}))
    mock.get(f"{API}/result/{UUID}/").mock(return_value=httpx.Response(404))
    s = client.post("/v1/deep-scan", json={"url": "https://slow-site.example.net/"}).json()
    deep.settings.deep_scan_timeout_s = 0
    s = client.get(f"/v1/deep-scan/{s['scan_id']}").json()
    assert s["status"] == "failed" and s["error_code"] == "timeout"


def test_bad_uuid_from_urlscan_rejected(env):
    client, mock, _ = env
    mock.post(f"{API}/scan/").mock(return_value=httpx.Response(200, json={"uuid": "../../etc"}))
    s = client.post("/v1/deep-scan", json={"url": "https://odd-site.example.net/"}).json()
    assert s["status"] == "failed" and s["error_code"] == "bad_uuid"


def test_unknown_scan_404(env):
    client, _, _ = env
    assert client.get("/v1/deep-scan/nope").status_code == 404
    assert client.get("/v1/deep-scan/nope/screenshot").status_code == 404
