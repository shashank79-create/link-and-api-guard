"""Login and rate limits. No network calls."""

import httpx
import pytest
import respx
from fastapi.testclient import TestClient
from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware

from app import access
from app.access import Access, RateLimiter
from app.config import get_settings
from app.services.safe_browsing import ENDPOINT as SAFE_BROWSING, SafeBrowsingClient
from app.services.urlscan import API, UrlscanClient, UrlscanError
from app.services.virustotal import ENDPOINT, VirusTotalClient

SECRET = "test-secret-" + "x" * 32
SAFE = {"url": "https://en.wikipedia.org/wiki/India"}  # allowlisted: no outside lookups


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("DATABASE_PATH", str(tmp_path / "t.db"))
    monkeypatch.setenv("AUTH_SECRET", SECRET)
    monkeypatch.setenv("CLIENT_IP_HEADER", "CF-Connecting-IP")
    get_settings.cache_clear()
    from app.main import app

    with TestClient(app) as c:
        yield c
    get_settings.cache_clear()


def sign_up(client, ip="203.0.113.1"):
    r = client.post("/v1/register", headers={"CF-Connecting-IP": ip})
    assert r.status_code == 200
    return {"Authorization": f"Bearer {r.json()['token']}", "CF-Connecting-IP": ip}


def test_every_v1_route_needs_a_login(client):
    # Walks the real routes, so a new endpoint without a login fails here.
    routes = [(m, r.path) for r in client.app.routes if r.path.startswith("/v1/") for m in r.methods]
    assert len(routes) >= 7
    for method, path in routes:
        if path == "/v1/register":
            continue
        r = client.request(method, path.replace("{scan_id}", "abc"), json=SAFE if method == "POST" else None)
        assert r.status_code == 401 and r.json()["detail"]["code"] == "login_required", path


def test_health_stays_open_and_reports_login(client):
    r = client.get("/health")
    assert r.status_code == 200 and r.json()["login"] is True


def test_health_tells_whether_callers_get_their_own_limit(client):
    r = client.get("/health", headers={"CF-Connecting-IP": "203.0.113.1"})
    assert r.json()["sees_caller_address"] is True and "203.0.113" not in r.text
    assert client.get("/health").json()["sees_caller_address"] is False
    # Found on the live server: it said yes before the header was configured, seeing only Render's proxy.
    client.app.state.access = Access(SECRET)
    assert client.get("/health", headers={"CF-Connecting-IP": "203.0.113.1"}).json()["sees_caller_address"] is False


def test_login_works(client):
    assert client.post("/v1/check", json=SAFE, headers=sign_up(client)).json()["verdict"] == "safe"


def test_forged_tokens_are_refused(client):
    good = sign_up(client)["Authorization"].removeprefix("Bearer ")
    install_id, signature = good.split(".")
    other = Access("another-secret-" + "y" * 32).new_token()
    for bad in ("", "x", ".", f"{install_id}.", f"other.{signature}", f"{install_id}.{signature}x", other):
        r = client.post("/v1/check", json=SAFE, headers={"Authorization": f"Bearer {bad}"})
        assert r.status_code == 401, bad
    r = client.post("/v1/check", json=SAFE, headers={"Authorization": b"Bearer \xff.\xff"})
    assert r.status_code == 401


def test_login_survives_a_server_restart():
    # Render's free disk is wiped when the server sleeps, so nothing may depend on stored accounts.
    token = Access(SECRET).new_token()
    install_id, signature = token.split(".")
    assert Access(SECRET)._sign(install_id) == signature


def test_install_limit_is_per_install(client, monkeypatch):
    monkeypatch.setitem(access.RULES, "check", (2, 100, 60))
    first, second = sign_up(client), sign_up(client)  # same address, like two phones on one mobile network
    assert [client.post("/v1/check", json=SAFE, headers=first).status_code for _ in range(3)] == [200, 200, 429]
    assert client.post("/v1/check", json=SAFE, headers=second).status_code == 200


def test_daily_check_limit(client, monkeypatch):
    # 60 a minute alone would allow 86,400 a day, enough to use up Safe Browsing for everyone.
    monkeypatch.setitem(access.RULES, "check_day", (2, 100, 86400))
    login = sign_up(client)
    answers = [client.post("/v1/check", json=SAFE, headers=login) for _ in range(3)]
    assert [r.status_code for r in answers] == [200, 200, 429]
    assert "24 hours" in answers[2].json()["detail"]["message"] or "25 hours" in answers[2].json()["detail"]["message"]


def test_no_single_address_can_use_up_a_shared_budget():
    s = get_settings()
    assert access.RULES["check_day"][1] < s.safe_browsing_daily_budget
    assert access.RULES["deep_scan"][1] < s.urlscan_hourly_budget


def test_address_limit_holds_across_new_sign_ups(client, monkeypatch):
    monkeypatch.setitem(access.RULES, "check", (100, 2, 60))
    codes = [client.post("/v1/check", json=SAFE, headers=sign_up(client)).status_code for _ in range(3)]
    assert codes == [200, 200, 429]
    assert client.post("/v1/check", json=SAFE, headers=sign_up(client, "203.0.113.2")).status_code == 200


def test_sign_ups_are_limited_and_say_when_to_retry(client):
    for _ in range(access.RULES["register"][1]):
        sign_up(client)
    r = client.post("/v1/register", headers={"CF-Connecting-IP": "203.0.113.1"})
    assert r.status_code == 429 and 0 < int(r.headers["Retry-After"]) <= 3601
    assert r.json()["detail"]["code"] == "too_many_requests" and "minutes" in r.json()["detail"]["message"]


def test_ipv6_addresses_in_one_64_count_together(client, monkeypatch):
    monkeypatch.setitem(access.RULES, "register", (None, 1, 60))
    codes = [client.post("/v1/register", headers={"CF-Connecting-IP": ip}).status_code
             for ip in ("2001:db8:0:1::1", "2001:db8:0:1::2", "2001:db8:0:2::1",
                        "::ffff:203.0.113.7", "::ffff:203.0.113.8", "203.0.113.7")]
    assert codes == [200, 429, 200, 200, 200, 429]


def test_address_header_is_ignored_unless_configured(client, monkeypatch):
    monkeypatch.setitem(access.RULES, "register", (None, 1, 60))
    client.app.state.access = Access(SECRET)
    codes = [client.post("/v1/register", headers={"CF-Connecting-IP": ip}).status_code for ip in ("1.1.1.1", "2.2.2.2")]
    assert codes == [200, 429]


def test_missing_address_header_does_not_fall_back_to_a_fakeable_address(client, monkeypatch):
    # Found by attacking the running server: uvicorn fills request.client from X-Forwarded-For
    # (on Render, from anyone), so a new fake address each time dodged the sign-up limit.
    monkeypatch.setitem(access.RULES, "register", (None, 1, 60))
    like_render = TestClient(ProxyHeadersMiddleware(client.app, trusted_hosts="*"))
    codes = [like_render.post("/v1/register", headers={"X-Forwarded-For": ip}).status_code
             for ip in ("9.9.9.1", "9.9.9.2")]
    assert codes == [200, 429]


def test_one_scan_polled_to_its_timeout_stays_under_the_limit():
    s = get_settings()
    per_install, _, window_s = access.RULES["read"]
    assert window_s / s.deep_scan_poll_interval_s < per_install


def test_weak_secret_is_refused():
    with pytest.raises(ValueError):
        Access("short")


def test_window_resets_and_memory_is_bounded(monkeypatch):
    now = [0.0]
    monkeypatch.setattr(access.time, "monotonic", lambda: now[0])
    limiter = RateLimiter(max_keys=3)
    assert limiter.hit("a", 1, 60) is None
    assert limiter.hit("a", 1, 60) == 61
    now[0] = 60
    assert limiter.hit("a", 1, 60) is None
    for key in "bcdef":
        limiter.hit(key, 1, 60)
    assert len(limiter._hits) == 3


async def _spend(call, n):
    return [await call() for _ in range(n)]


@pytest.mark.asyncio
async def test_server_wide_budgets_stop_outside_calls():
    with respx.mock(assert_all_called=False) as mock:
        scans = mock.post(f"{API}/scan/").mock(return_value=httpx.Response(200, json={
            "uuid": "0e5b7ab5-1234-4cde-9f00-aabbccddeeff"}))
        lookups = mock.get(ENDPOINT.format(sha256="a" * 64)).mock(return_value=httpx.Response(404))
        async with httpx.AsyncClient() as http:
            urlscan = UrlscanClient(http, "key", hourly_budget=2)
            await _spend(lambda: urlscan.submit("https://example.com/"), 2)
            with pytest.raises(UrlscanError) as e:
                await urlscan.submit("https://example.com/")
            assert e.value.code == "rate_limited" and scans.call_count == 2

            google = mock.post(SAFE_BROWSING).mock(return_value=httpx.Response(200, json={}))
            sb = SafeBrowsingClient(http, "key", 1.0, daily_budget=2)
            assert await _spend(lambda: sb.lookup("https://example.com/"), 3) == [[], [], None]
            assert google.call_count == 2

            vt = VirusTotalClient(http, "key", daily_budget=2)
            results = await _spend(lambda: vt.lookup("a" * 64), 3)
            assert results[2] is None and results[1] is not None and lookups.call_count == 2
