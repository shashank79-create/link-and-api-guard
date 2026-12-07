"""API tests. Outside lookups are replaced by fakes: no network calls."""

import pytest
from fastapi.testclient import TestClient

from app.checker import Checker
from app.config import Settings, get_settings
from app.threat_db import ThreatDB


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("DATABASE_PATH", str(tmp_path / "test.db"))
    monkeypatch.setenv("GOOGLE_SAFE_BROWSING_API_KEY", "")
    get_settings.cache_clear()
    from app.main import app

    calls = {"sb": [], "age": []}
    flagged = {"https://evil-scam.example.net/pay"}

    async def fake_sb(url):
        calls["sb"].append(url)
        return ["SOCIAL_ENGINEERING"] if url in flagged else []

    async def fake_age(domain):
        calls["age"].append(domain)
        return 4000

    with TestClient(app) as c:
        settings = Settings(database_path=tmp_path / "test2.db")
        app.state.checker = Checker(settings, ThreatDB(settings.database_path), fake_sb, fake_age)
        c.calls = calls
        yield c
    get_settings.cache_clear()


def test_health(client):
    assert client.get("/health").json()["status"] == "ok"


def test_shared_host_shows_the_site_not_the_host(client):
    r = client.post("/v1/check", json={"url": "http://testsafebrowsing.appspot.com/s/phishing.html"}).json()
    assert r["domain"] == "testsafebrowsing.appspot.com"
    # Domain age still asks about the registrable domain.
    assert client.calls["age"] == ["appspot.com"]
    r = client.post("/v1/check", json={"url": "https://www.sbi.co.in/"}).json()
    assert r["domain"] == "sbi.co.in"


def test_allowlisted_site_skips_outside_lookups(client):
    r = client.post("/v1/check", json={"url": "https://en.wikipedia.org/wiki/India"}).json()
    assert r["verdict"] == "safe" and r["layer"] == 0
    assert client.calls["sb"] == [] and client.calls["age"] == []


def test_fast_check_then_cache(client):
    body = {"url": "https://www.example-bakery.in/menu"}
    first = client.post("/v1/check", json=body).json()
    assert first["layer"] == 2 and first["verdict"] == "safe" and not first["cached"]
    second = client.post("/v1/check", json=body).json()
    assert second["layer"] == 1 and second["cached"]
    assert len(client.calls["sb"]) == 1


def test_safe_browsing_hit_blocks_whole_host(client):
    r = client.post("/v1/check", json={"url": "https://evil-scam.example.net/pay"}).json()
    assert r["verdict"] == "dangerous" and r["layer"] == 2
    other = client.post("/v1/check", json={"url": "https://evil-scam.example.net/other"}).json()
    assert other["verdict"] == "dangerous" and other["layer"] == 1
    hosts = client.get("/v1/blocklist").json()["hosts"]
    assert [h["host"] for h in hosts] == ["evil-scam.example.net"]


def test_private_address_rejected(client):
    r = client.post("/v1/check", json={"url": "http://169.254.169.254/latest/meta-data/"})
    assert r.status_code == 422
    assert r.json()["detail"]["code"] == "private_address"
    assert client.calls["sb"] == []


def test_token_link_query_not_sent_out(client):
    r = client.post("/v1/check", json={"url": "https://shop.example-store.in/reset?token=s3cr3t"}).json()
    assert r["deep_scan_allowed"] is False
    assert all("s3cr3t" not in u for u in client.calls["sb"])


def test_shortener_needs_deep_scan(client):
    r = client.post("/v1/check", json={"url": "https://bit.ly/3abcXYZ"}).json()
    assert r["needs_deep_scan"] is True
    assert "Shortened link" in r["reasons"][0]


def test_free_hosting_page_always_gets_a_sandbox_scan(client):
    # 71% of fresh phishing in the evaluation was on free hosting, mostly scored just under Suspicious.
    r = client.post("/v1/check", json={"url": "https://trezos-uite-apps.pages.dev/"}).json()
    assert r["verdict"] != "dangerous" and r["needs_deep_scan"] is True


def test_global_brand_in_address_is_flagged(client):
    r = client.post("/v1/check", json={"url": "https://instagramloginsignup.vercel.app/"}).json()
    assert r["verdict"] != "safe" and any("Instagram" in x for x in r["reasons"])


def test_verdict_without_safe_browsing_is_cached_briefly(client):
    # Live test finding: a cold connection made Safe Browsing miss its deadline,
    # and the resulting "safe" was cached for 24 h. Now it is kept 5 minutes.
    import time

    async def down(_):
        return None

    checker = client.app.state.checker
    checker.safe_browsing = down
    r = client.post("/v1/check", json={"url": "https://quiet-site.example.org/"}).json()
    assert "safe_browsing" in r["checks_unavailable"]
    row = checker.db._conn.execute(
        "SELECT expires_at - created_at FROM verdicts WHERE url_hash=?", (r["url_hash"],)
    ).fetchone()
    assert row[0] <= checker.settings.ttl_incomplete_s + 1
    assert time.time() < checker.db._conn.execute(
        "SELECT expires_at FROM verdicts WHERE url_hash=?", (r["url_hash"],)).fetchone()[0]


def test_late_domain_age_finishes_in_background(client):
    import asyncio

    finished = []

    async def slow_age(domain):
        await asyncio.sleep(0.4)
        finished.append(domain)
        return 4000

    checker = client.app.state.checker
    checker.domain_age = slow_age
    checker.settings.fast_check_budget_s = 0.1
    r = client.post("/v1/check", json={"url": "https://slow-rdap.example.org/"}).json()
    assert "domain_age" in r["checks_unavailable"]
    client.post("/v1/check", json={"url": "https://other.example.net/"})  # keeps the loop busy a moment
    import time
    time.sleep(0.6)
    client.get("/health")
    assert "example.org" in finished  # looked up by registered domain, finished after the response


def test_cached_short_link_still_needs_deep_scan(client):
    # Regression: the cached "safe" verdict of a short link came back with
    # needs_deep_scan=false, so the app opened it without the sandbox.
    body = {"url": "https://bit.ly/3abcXYZ"}
    first = client.post("/v1/check", json=body).json()
    second = client.post("/v1/check", json=body).json()
    assert second["cached"] is True
    assert first["needs_deep_scan"] is True and second["needs_deep_scan"] is True
    assert "Shortened link" in second["reasons"][0]


def test_slow_lookup_does_not_exceed_budget(client):
    import asyncio

    async def slow(_):
        await asyncio.sleep(5)
        return 9999

    checker = client.app.state.checker
    checker.domain_age = slow
    checker.settings.fast_check_budget_s = 0.2
    r = client.post("/v1/check", json={"url": "https://slow-registry.example.org/"}).json()
    assert r["elapsed_ms"] < 1000
    assert "domain_age" in r["checks_unavailable"]


def test_unavailable_checks_reported(client):
    async def down(_):
        return None

    client.app.state.checker.safe_browsing = down
    r = client.post("/v1/check", json={"url": "https://another-site.example.org/"}).json()
    assert "safe_browsing" in r["checks_unavailable"]
