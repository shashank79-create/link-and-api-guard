"""APK check tests. Reports are synthetic metadata; no APK files are involved.
VirusTotal is mocked with respx: no real network calls."""

import httpx
import pytest
import respx
from fastapi.testclient import TestClient

from app.apk import ApkChecker, ApkReport, score_apk
from app.config import get_settings
from app.services.virustotal import ENDPOINT, VirusTotalClient, VtReport
from app.threat_db import ThreatDB

P = "android.permission."
H1 = "a" * 64
CERT_A, CERT_B = "1" * 64, "2" * 64


def report(**kw):
    base = dict(sha256=H1, package_name="com.example.app", label="Example", cert_sha256=[CERT_A],
                cert_subjects=["CN=Example Ltd"])
    base.update(kw)
    return ApkReport(**base)


def test_fake_challan_otp_stealer_is_dangerous():
    r = report(package_name="com.echallan.pay", label="RTO e-Challan",
               permissions=[P + "RECEIVE_SMS", P + "READ_SMS", P + "INTERNET"], has_accessibility_service=True)
    v = score_apk(r, VtReport(found=False))
    assert v.verdict == "dangerous"
    assert "steal bank OTPs" in v.reasons[0]
    assert "Read incoming SMS, including bank OTPs" in v.can_do
    assert "Control your screen and read everything on it" in v.can_do


def test_fake_bank_app_flagged_but_official_package_not():
    fake = score_apk(report(package_name="com.yono.update", label="YONO SBI KYC Update"), None)
    assert any("not the official SBI (YONO) app" in r for r in fake.reasons)
    assert fake.verdict != "safe"
    real = score_apk(report(package_name="com.sbi.lotusintouch", label="YONO SBI"), None)
    assert not any("official" in r for r in real.reasons)


def test_wedding_invitation_apk_with_sms():
    r = report(package_name="com.invite.card", label="Wedding Invitation",
               permissions=[P + "SEND_SMS", P + "READ_CONTACTS"])
    v = score_apk(r, VtReport(found=False))
    assert v.verdict in ("suspicious", "dangerous")
    assert any("scam lure" in x for x in v.reasons)


def test_ordinary_app_is_safe():
    v = score_apk(report(permissions=[P + "INTERNET", P + "CAMERA"]),
                  VtReport(found=True, harmless=0, undetected=70))
    assert v.verdict == "safe"
    assert v.can_do == []
    assert "None of 70" in v.reasons[-1]


def test_clean_known_app_with_common_permissions_is_safe():
    # Real Chrome on a phone: these three permissions scored exactly 30 (Suspicious).
    perms = [P + "REQUEST_INSTALL_PACKAGES", P + "READ_CONTACTS", P + "QUERY_ALL_PACKAGES"]
    v = score_apk(report(package_name="com.android.chrome", label="Chrome", permissions=perms),
                  VtReport(found=True, undetected=64))
    assert v.verdict == "safe"
    assert "Install other apps" in v.can_do  # still shown to the user
    assert "None of 64" in v.reasons[-1]
    # Same permissions on a file VirusTotal has never seen still count in full.
    assert score_apk(report(permissions=perms), VtReport(found=False)).verdict == "suspicious"


@pytest.mark.parametrize("kw", [
    # Real Play Store apps the evaluation rated Suspicious 32-62 on permissions alone.
    dict(package_name="com.flipkart.android", label="Flipkart",
         permissions=[P + "READ_SMS", P + "RECEIVE_SMS", P + "CALL_PHONE", P + "READ_CONTACTS", P + "SYSTEM_ALERT_WINDOW"]),
    dict(package_name="com.duolingo", label="Duolingo", has_accessibility_service=True, permissions=[P + "READ_CONTACTS"]),
    dict(package_name="ai.perplexity.app.android", label="Perplexity", has_notification_listener=True,
         permissions=[P + "READ_CONTACTS", P + "CALL_PHONE", P + "QUERY_ALL_PACKAGES", P + "SYSTEM_ALERT_WINDOW"]),
    dict(package_name="com.azure.authenticator", label="Authenticator", has_device_admin=True),
    dict(package_name="com.amazon.avod.thirdpartyclient", label="Amazon Prime Video"),
])
def test_clean_known_real_apps_are_safe(kw):
    v = score_apk(report(**kw), VtReport(found=True, undetected=60))
    assert v.verdict == "safe", v.reasons


def test_clean_virustotal_does_not_hide_scam_patterns():
    r = report(package_name="com.echallan.pay", label="RTO e-Challan",
               permissions=[P + "RECEIVE_SMS", P + "READ_SMS"], has_accessibility_service=True)
    assert score_apk(r, VtReport(found=True, undetected=64)).verdict == "dangerous"


def test_virustotal_malicious_wins():
    v = score_apk(report(), VtReport(found=True, malicious=25, undetected=45, threat_label="trojan.smsthief"))
    assert v.verdict == "dangerous" and v.score == 100
    assert "25 of 70" in v.reasons[0] and "smsthief" in v.reasons[0]


def test_signature_mismatch_with_installed_app():
    v = score_apk(report(package_name="com.whatsapp", label="WhatsApp", installed_cert_sha256=[CERT_B]), None)
    assert any("signed by someone else" in r for r in v.reasons)
    same = score_apk(report(package_name="com.whatsapp", label="WhatsApp", installed_cert_sha256=[CERT_A]), None)
    assert not any("signed by someone else" in r for r in same.reasons)


def test_debug_key_and_missing_signature():
    v = score_apk(report(cert_subjects=["CN=Android Debug,O=Android,C=US"]), None)
    assert any("test key" in r for r in v.reasons)
    v = score_apk(report(cert_sha256=[]), None)
    assert any("signature could not be read" in r for r in v.reasons)


def test_report_validation_rejects_junk():
    with pytest.raises(ValueError):
        report(sha256="not-a-hash")
    with pytest.raises(ValueError):
        report(package_name="com.evil;rm -rf /")
    r = report(cert_sha256=["zz", CERT_A.upper()], permissions=["x" * 500, P + "READ_SMS", P + "READ_SMS"])
    assert r.cert_sha256 == [CERT_A] and r.permissions == [P + "READ_SMS"]


# --- API + VirusTotal ------------------------------------------------------

@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("DATABASE_PATH", str(tmp_path / "t.db"))
    get_settings.cache_clear()
    from app.main import app

    with respx.mock(assert_all_called=False) as mock, TestClient(app) as c:
        db = ThreatDB(tmp_path / "t2.db")
        app.state.apk = ApkChecker(db, VirusTotalClient(httpx.AsyncClient(), "test-key"))
        c.mock = mock
        yield c
    get_settings.cache_clear()


def body(**kw):
    return report(**kw).model_dump()


def vt_json(malicious, undetected=60, label=None):
    attrs = {"last_analysis_stats": {"malicious": malicious, "suspicious": 0, "harmless": 0, "undetected": undetected}}
    if label:
        attrs["popular_threat_classification"] = {"suggested_threat_label": label}
    return {"data": {"attributes": attrs}}


def test_api_vt_malicious_and_cached(client):
    route = client.mock.get(ENDPOINT.format(sha256=H1)).mock(
        return_value=httpx.Response(200, json=vt_json(12, label="banker.android")))
    r = client.post("/v1/apk/check", json=body()).json()
    assert r["verdict"] == "dangerous" and r["virustotal"]["malicious"] == 12
    assert route.calls[0].request.headers["x-apikey"] == "test-key"
    client.post("/v1/apk/check", json=body())
    assert route.call_count == 1  # second lookup served from cache


def test_api_vt_not_found(client):
    client.mock.get(ENDPOINT.format(sha256=H1)).mock(return_value=httpx.Response(404))
    r = client.post("/v1/apk/check", json=body()).json()
    assert r["virustotal"]["found"] is False
    assert r["checks_unavailable"] == []


def test_api_vt_rate_limited_is_reported_not_fatal(client):
    client.mock.get(ENDPOINT.format(sha256=H1)).mock(return_value=httpx.Response(429))
    r = client.post("/v1/apk/check", json=body()).json()
    assert r["virustotal"] is None and r["checks_unavailable"] == ["virustotal"]
    assert r["verdict"] == "safe"


def test_api_without_vt_key(client):
    client.app.state.apk.vt = VirusTotalClient(httpx.AsyncClient(), "")
    r = client.post("/v1/apk/check", json=body(permissions=[P + "READ_SMS"])).json()
    assert r["checks_unavailable"] == ["virustotal"]
    assert any("SMS" in x for x in r["reasons"])


def test_api_rejects_bad_report(client):
    assert client.post("/v1/apk/check", json={"sha256": "x", "package_name": "a"}).status_code == 422
    assert client.post("/v1/apk/check", json=body() | {"permissions": ["p"] * 2000}).status_code == 422


def test_generic_words_are_not_lures():
    # Regression: "Link & APK Guard" itself was flagged because of the word "APK".
    v = score_apk(report(package_name="com.linkapkguard", label="Link & APK Guard"), None)
    assert not any("scam lure" in r for r in v.reasons)
    v = score_apk(report(package_name="com.acme.helpdesk", label="Customer Support"), None)
    assert v.verdict == "safe"
