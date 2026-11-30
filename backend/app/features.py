"""URL feature extraction (string-only; never fetches anything).

Shared by the backend scorer and, later, by ml/ training scripts so the model
sees exactly the same features at train and serve time.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import asdict, dataclass
from functools import lru_cache

import tldextract

from .url_guard import NormalizedUrl

# Offline: use the Public Suffix List snapshot bundled with tldextract.
_extract = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

SUSPICIOUS_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "zip", "mov", "click", "link",
    "icu", "buzz", "sbs", "cfd", "cyou", "rest", "lol", "quest", "monster",
    "bond", "work", "support", "fit", "loan", "win", "bid", "kim", "country",
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "cutt.ly", "is.gd", "rb.gy", "shorturl.at",
    "tiny.cc", "ow.ly", "goo.gl", "t.ly", "rebrand.ly", "s.id", "v.gd",
    "shorturl.asia", "short.gy", "bitly.com", "tinyurl.is", "urlz.fr",
}

# Hosting where anyone can publish a page under a trusted-looking domain.
FREE_HOSTING_SUFFIXES = (
    "sites.google.com", "docs.google.com", "forms.gle", "firebaseapp.com",
    "web.app", "github.io", "netlify.app", "vercel.app", "pages.dev",
    "blogspot.com", "weebly.com", "wixsite.com", "000webhostapp.com",
    "ngrok.io", "ngrok-free.app", "glitch.me", "repl.co", "herokuapp.com",
    "azurewebsites.net", "storage.googleapis.com", "r2.dev", "workers.dev",
    "square.site", "godaddysites.com", "webflow.io", "framer.website",
)

PHISHING_KEYWORDS = (
    "login", "signin", "verify", "verification", "update", "kyc", "secure",
    "account", "bank", "banking", "challan", "rto", "bill", "reward", "free",
    "gift", "otp", "pan", "aadhaar", "aadhar", "refund", "electricity",
    "suspend", "blocked", "unlock", "wallet", "claim", "prize", "lottery",
    "invitation", "invite", "apk", "customer", "support", "helpdesk",
)

_TOKEN_SPLIT = re.compile(r"[^a-z0-9]+")


@dataclass(frozen=True)
class DomainParts:
    subdomain: str
    domain: str  # registrable label, e.g. "sbi" in sbi.co.in
    suffix: str  # public suffix, e.g. "co.in"

    @property
    def registered(self) -> str:
        return f"{self.domain}.{self.suffix}" if self.suffix else self.domain


@lru_cache(maxsize=4096)
def split_domain(host: str) -> DomainParts:
    r = _extract(host)
    return DomainParts(r.subdomain, r.domain, r.suffix)


def tokens(text: str) -> list[str]:
    return [t for t in _TOKEN_SPLIT.split(text.lower()) if t]


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def host_matches(host: str, suffixes) -> bool:
    return any(host == s or host.endswith("." + s) for s in suffixes)


@dataclass(frozen=True)
class UrlFeatures:
    url_length: int
    host_length: int
    path_length: int
    query_length: int
    num_dots_host: int
    num_subdomains: int
    num_hyphens_host: int
    num_digits_host: int
    host_entropy: float
    has_ip_host: bool
    has_at_symbol: bool
    has_double_slash_in_path: bool
    has_port: bool
    is_https: bool
    is_punycode: bool
    suspicious_tld: bool
    is_shortener: bool
    is_free_hosting: bool
    is_apk_download: bool
    keyword_hits: tuple[str, ...]
    registered_domain: str
    tld: str

    def as_dict(self) -> dict:
        d = asdict(self)
        d["keyword_hits"] = list(self.keyword_hits)
        return d

    def numeric_vector(self) -> dict[str, float]:
        """Flat numeric features for the ML model (strings dropped)."""
        return {
            k: float(len(v) if isinstance(v, tuple) else v)
            for k, v in asdict(self).items()
            if k not in ("registered_domain", "tld")
        }


def extract_features(u: NormalizedUrl) -> UrlFeatures:
    parts = split_domain(u.host)
    sub_labels = [s for s in parts.subdomain.split(".") if s] if not u.is_ip_host else []
    url_tokens = set(tokens(u.host) + tokens(u.path) + tokens(u.query))
    keyword_hits = tuple(sorted(k for k in PHISHING_KEYWORDS if k in url_tokens))

    return UrlFeatures(
        url_length=len(u.url),
        host_length=len(u.host),
        path_length=len(u.path),
        query_length=len(u.query),
        num_dots_host=u.host.count("."),
        num_subdomains=len(sub_labels),
        num_hyphens_host=u.host.count("-"),
        num_digits_host=sum(c.isdigit() for c in u.host),
        host_entropy=round(shannon_entropy(parts.domain or u.host), 3),
        has_ip_host=u.is_ip_host,
        has_at_symbol="@" in u.url.split("?", 1)[0],
        has_double_slash_in_path="//" in u.path,
        has_port=u.port is not None,
        is_https=u.scheme == "https",
        is_punycode="xn--" in u.host,
        suspicious_tld=(parts.suffix.rsplit(".", 1)[-1] in SUSPICIOUS_TLDS) if parts.suffix else False,
        is_shortener=host_matches(u.host, URL_SHORTENERS),
        is_free_hosting=host_matches(u.host, FREE_HOSTING_SUFFIXES),
        is_apk_download=u.path.lower().endswith(".apk"),
        keyword_hits=keyword_hits,
        registered_domain=parts.registered if not u.is_ip_host else u.host,
        tld=parts.suffix,
    )
