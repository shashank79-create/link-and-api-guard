import pytest

from app.features import extract_features
from app.rules import is_allowlisted
from app.scoring import score
from app.url_guard import normalize


def run(url, age=3000, sb=None):
    u = normalize(url)
    f = extract_features(u)
    return u, f, score(u, f, domain_age_days=age, safe_browsing_threats=sb)


@pytest.mark.parametrize(
    "url,age,expected",
    [
        ("http://sbi-kyc-update.xyz/login", 5, "dangerous"),
        ("https://hdfcbsnk.com/", 3000, "suspicious"),        # lookalike only
        ("https://hdfcbsnk.com/", 10, "dangerous"),           # lookalike + brand-new
        ("https://parivahan-echallan.in/pay", 3000, "dangerous"),
        ("https://cdn.files-share.net/wedding_invitation.apk", 3000, "suspicious"),
        ("https://sites.google.com/view/sbi-kyc", 3000, "suspicious"),
        ("http://8.8.8.8/login", None, "suspicious"),
        ("https://www.example-bakery.in/menu", 3000, "safe"),
        ("https://www.python.org/downloads/", 6000, "safe"),
        ("https://news.ycombinator.com/", 6000, "safe"),
    ],
)
def test_verdicts(url, age, expected):
    _, _, r = run(url, age)
    assert r.verdict == expected, (r.score, r.reasons)
    assert 1 <= len(r.reasons) <= 3


def test_safe_browsing_match_is_always_dangerous():
    _, _, r = run("https://www.example-bakery.in/", sb=["SOCIAL_ENGINEERING"])
    assert r.verdict == "dangerous" and r.score == 100
    assert "Safe Browsing" in r.reasons[0]


def test_brand_reason_names_the_official_site():
    _, _, r = run("http://sbi-kyc-update.xyz/login", 5)
    assert any("sbi.co.in" in reason for reason in r.reasons)


@pytest.mark.parametrize(
    "url",
    ["https://en.wikipedia.org/wiki/Phishing", "https://www.onlinesbi.sbi/", "https://parivahan.gov.in/", "https://www.hdfcbank.com/"],
)
def test_allowlisted(url):
    u = normalize(url)
    assert is_allowlisted(u, extract_features(u))


@pytest.mark.parametrize(
    "url",
    ["https://sites.google.com/view/x", "https://docs.google.com/forms/d/x", "https://evil.github.io/", "http://142.250.0.1/"],
)
def test_not_allowlisted(url):
    u = normalize(url)
    assert not is_allowlisted(u, extract_features(u))


def test_official_brand_site_not_flagged_as_impersonation():
    _, _, r = run("https://www.amazon.in/gp/your-account/order-history", 9000)
    assert "brand_in_host" not in r.signals and "lookalike_domain" not in r.signals


class FakeModel:
    def __init__(self, p):
        self.p = p

    def predict_proba(self, u, f):
        return self.p


def test_model_alone_cannot_block():
    # Model is sure but no rule agrees: escalate to the deep scan, don't block.
    u = normalize("https://www.example-bakery.in/menu")
    f = extract_features(u)
    r = score(u, f, domain_age_days=3000, safe_browsing_threats=None, model=FakeModel(0.95))
    assert r.verdict == "suspicious"


def test_model_and_rules_agreeing_block():
    u = normalize("https://cdn.files-share.net/wedding_invitation.apk")
    f = extract_features(u)
    r = score(u, f, domain_age_days=3000, safe_browsing_threats=None, model=FakeModel(0.95))
    assert r.verdict == "dangerous"
