"""Allowlist, brand-impersonation and India-specific rules."""

from __future__ import annotations

from dataclasses import dataclass

from .features import UrlFeatures, host_matches, split_domain, tokens
from .url_guard import NormalizedUrl

# Brand -> (keywords that name it, official registered domains).
BRANDS: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
    "SBI": (("sbi", "onlinesbi", "yonosbi", "yono"), ("sbi.co.in", "onlinesbi.sbi", "sbi.bank.in", "sbicard.com", "sbilife.co.in")),
    "HDFC Bank": (("hdfc", "hdfcbank"), ("hdfcbank.com", "hdfc.com", "hdfcbank.bank.in")),
    "ICICI Bank": (("icici", "icicibank"), ("icicibank.com", "icicidirect.com", "icicibank.bank.in")),
    "Axis Bank": (("axisbank",), ("axisbank.com", "axis.bank.in")),
    "Kotak": (("kotak",), ("kotak.com", "kotakbank.com")),
    "Punjab National Bank": (("pnb", "pnbindia"), ("pnbindia.in", "pnb.bank.in")),
    "Bank of Baroda": (("bankofbaroda", "bobibanking"),("bankofbaroda.in", "bankofbaroda.com")),
    "Paytm": (("paytm",), ("paytm.com", "paytm.in", "paytmbank.com")),
    "PhonePe": (("phonepe",), ("phonepe.com",)),
    "Google Pay": (("gpay", "googlepay"), ("google.com", "pay.google.com")),
    "UPI / NPCI": (("upi", "npci", "bhim"), ("npci.org.in", "bhimupi.org.in")),
    "Aadhaar / UIDAI": (("aadhaar", "aadhar", "uidai"), ("uidai.gov.in",)),
    "Income Tax": (("incometax", "itr"), ("incometax.gov.in",)),
    "Parivahan / RTO": (("parivahan", "echallan", "rto", "vahan", "sarathi"), ("parivahan.gov.in",)),
    "India Post": (("indiapost",), ("indiapost.gov.in",)),
    "EPFO": (("epfo", "uan"), ("epfindia.gov.in",)),
    "Amazon": (("amazon",), ("amazon.in", "amazon.com")),
    "Flipkart": (("flipkart",), ("flipkart.com",)),
    "WhatsApp": (("whatsapp",), ("whatsapp.com", "whatsapp.net")),
    "Electricity board": (("bescom", "tneb", "mseb", "mahadiscom", "tsspdcl", "apspdcl", "bses", "tatapower"),
                          ("bescom.co.in", "tnebltd.gov.in", "mahadiscom.in", "tssouthernpower.com", "apspdcl.in", "bsesdelhi.com", "tatapower.com")),
    # Global brands phishing targets most. Left out: brands whose real domain is a letter or
    # two from a common word (binance~finance, telegram~telegraph, icloud~cloud, xfinity~infinity),
    # which would make lookalike_domain flag real sites.
    "Instagram": (("instagram",), ("instagram.com",)),
    "Facebook": (("facebook",), ("facebook.com", "fb.com")),
    "Netflix": (("netflix",), ("netflix.com",)),
    "PayPal": (("paypal",), ("paypal.com", "paypal.me")),
    "Microsoft": (("microsoft", "office365", "sharepoint"), ("microsoft.com", "microsoftonline.com", "office365.com", "sharepoint.com")),
    "Coinbase": (("coinbase",), ("coinbase.com",)),
    "MetaMask": (("metamask",), ("metamask.io",)),
    "Trezor": (("trezor",), ("trezor.io",)),
    "DHL": (("dhl",), ("dhl.com",)),
    "FedEx": (("fedex",), ("fedex.com",)),
    "USPS": (("usps",), ("usps.com",)),
    "Steam": (("steamcommunity", "steampowered"), ("steamcommunity.com", "steampowered.com")),
    "Roblox": (("roblox",), ("roblox.com",)),
    "DocuSign": (("docusign",), ("docusign.com", "docusign.net")),
}

# Words that point to a government service; on a non-government domain they are a red flag.
GOVERNMENT_WORDS = {
    "challan", "echallan", "yojana", "pmkisan", "kisan", "govt", "government",
    "subsidy", "rationcard", "pmay", "ayushman",
}
GOVERNMENT_SUFFIXES = ("gov.in", "nic.in")

# Layer 0: well-known domains that open straight away. Kept small here; the full
# Tranco-based list lives on the phone. Free-hosting subdomains are excluded
# because anyone can publish a page there.
ALLOWLIST_DOMAINS = {
    "google.com", "google.co.in", "youtube.com", "wikipedia.org", "github.com",
    "microsoft.com", "apple.com", "linkedin.com", "twitter.com", "x.com",
    "instagram.com", "facebook.com", "whatsapp.com", "irctc.co.in",
    "zomato.com", "swiggy.com", "stackoverflow.com", "reddit.com",
}
for _kw, _official in BRANDS.values():
    ALLOWLIST_DOMAINS.update(_official)

ALLOWLIST_EXCLUDED_HOSTS = (
    "sites.google.com", "docs.google.com", "drive.google.com",
    "storage.googleapis.com", "script.google.com", "translate.goog",
)

_HOMOGLYPHS = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b", "@": "a"})


def is_official(registered: str, host: str, official: tuple[str, ...]) -> bool:
    return registered in official or host_matches(host, official)


def is_government(host: str) -> bool:
    return host_matches(host, GOVERNMENT_SUFFIXES)


def is_allowlisted(u: NormalizedUrl, f: UrlFeatures) -> bool:
    if u.is_ip_host or f.is_free_hosting:
        return False
    if host_matches(u.host, ALLOWLIST_EXCLUDED_HOSTS):
        return False
    return f.registered_domain in ALLOWLIST_DOMAINS or is_government(u.host)


def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _skeleton(label: str) -> str:
    return label.lower().translate(_HOMOGLYPHS).replace("rn", "m").replace("vv", "w").replace("-", "")


@dataclass(frozen=True)
class RuleHit:
    code: str
    weight: int
    reason: str


def brand_impersonation(u: NormalizedUrl, f: UrlFeatures) -> list[RuleHit]:
    hits: list[RuleHit] = []
    url_tokens = set(tokens(u.host) + tokens(u.path) + tokens(u.query))
    host_tokens = set(tokens(u.host))
    for brand, (keywords, official) in BRANDS.items():
        if is_official(f.registered_domain, u.host, official):
            continue
        in_host = any(k in host_tokens or any(k in t and len(k) >= 5 for t in host_tokens) for k in keywords)
        in_rest = any(k in url_tokens for k in keywords)
        if in_host:
            hits.append(RuleHit(
                "brand_in_host", 45,
                f"Uses the name {brand} in its address, but it is not {brand}'s official site ({official[0]}).",
            ))
        elif in_rest:
            hits.append(RuleHit(
                "brand_in_path", 25,
                f"Mentions {brand} in the link, but the site is not {brand}'s official site ({official[0]}).",
            ))
    return hits


def lookalike_domain(u: NormalizedUrl, f: UrlFeatures) -> RuleHit | None:
    if u.is_ip_host:
        return None
    label = split_domain(u.host).domain
    if len(label) < 4:
        return None
    sk = _skeleton(label)
    for brand, (_kw, official) in BRANDS.items():
        if is_official(f.registered_domain, u.host, official):
            return None
        for off in official:
            off_label = split_domain(off).domain
            if len(off_label) < 4 or off_label == label:
                continue
            d = levenshtein(sk, _skeleton(off_label))
            if d == 0 or (d <= 2 and len(off_label) >= 6) or (d == 1 and len(off_label) >= 4):
                return RuleHit(
                    "lookalike_domain", 50,
                    f"The address '{f.registered_domain}' imitates {off}, {brand}'s real site, with a slightly different spelling.",
                )
    for allowed in ALLOWLIST_DOMAINS:
        off_label = split_domain(allowed).domain
        if len(off_label) < 6 or off_label == label:
            continue
        d = levenshtein(sk, _skeleton(off_label))
        if d == 0 or d == 1:
            return RuleHit(
                "lookalike_domain", 45,
                f"The address '{f.registered_domain}' imitates the well-known site {allowed}.",
            )
    return None


def government_lure(u: NormalizedUrl, f: UrlFeatures) -> RuleHit | None:
    if is_government(u.host):
        return None
    words = set(tokens(u.host) + tokens(u.path) + tokens(u.query)) & GOVERNMENT_WORDS
    if not words:
        return None
    w = sorted(words)[0]
    return RuleHit(
        "government_lure", 35,
        f"Talks about a government service ('{w}') but is not on an official .gov.in site.",
    )
