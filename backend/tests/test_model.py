import pytest

from app.config import Settings
from app.features import DOMAIN_FEATURE_NAMES, domain_features, extract_features
from app.model import DomainModel, load_model
from app.scoring import score
from app.url_guard import normalize


def test_domain_features_ignore_subdomain_path_and_scheme():
    base = domain_features("python.org")
    for host in ("docs.python.org", "www.python.org", "a.b.c.python.org"):
        assert domain_features(host) == base
    assert tuple(base) == DOMAIN_FEATURE_NAMES


def test_feature_mismatch_rejected():
    with pytest.raises(ValueError):
        DomainModel({"feature_names": ["something_else"]})


def test_missing_model_file_means_rules_only(tmp_path):
    assert load_model(tmp_path / "nope.joblib") is None


MODEL = load_model(Settings().model_path)
needs_model = pytest.mark.skipif(MODEL is None, reason="train with ml/train_url_model.py first")


def p(url):
    u = normalize(url)
    return MODEL.predict_proba(u, extract_features(u))


@needs_model
@pytest.mark.parametrize("url", [
    "https://www.wikipedia.org/", "https://docs.python.org/3/", "https://www.irctc.co.in/nget/train-search",
    "https://www.amazon.in/", "https://news.ycombinator.com/item?id=1", "https://www.iitm.ac.in/",
    # Indian sites off the allowlist: an earlier model learned ".in = phishing".
    "https://groww.in/", "https://www.bescom.co.in/", "https://zerodha.com/", "https://www.redbus.in/",
])
def test_real_sites_not_flagged(url):
    assert p(url) < 0.43


@needs_model
@pytest.mark.parametrize("url", ["http://sbi-kyc-update.xyz/", "https://hdfc-secure-login.top/", "http://a8x2kq9z.bond/"])
def test_obvious_scam_domains_flagged(url):
    assert p(url) >= 0.8


@needs_model
def test_same_domain_same_score_regardless_of_path():
    assert p("https://python.org/") == p("http://docs.python.org/3/library/index.html?x=1")


@needs_model
@pytest.mark.parametrize("url", [
    "https://www.example-bakery.in/menu", "https://www.python.org/downloads/",
    "https://news.ycombinator.com/", "https://timesofindia.indiatimes.com/india",
])
def test_model_does_not_turn_clean_sites_suspicious(url):
    u = normalize(url)
    f = extract_features(u)
    assert score(u, f, domain_age_days=3000, safe_browsing_threats=None, model=MODEL).verdict == "safe"
