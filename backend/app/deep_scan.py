"""Turn a urlscan.io result (+ the page HTML it captured) into a verdict.

The HTML is attacker-controlled. It is parsed with the stdlib HTMLParser as
plain text: nothing is executed, rendered or fetched from it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

from .features import extract_features, registered_domain_of, site_of, tokens
from .rules import (
    BRANDS,
    GOVERNMENT_WORDS,
    RuleHit,
    brand_impersonation,
    government_lure,
    is_allowlisted,
    is_government,
    is_official,
    lookalike_domain,
)
from .scoring import Verdict, verdict_for
from .url_guard import UrlRejected, normalize

APK_MIME = "application/vnd.android.package-archive"
SENSITIVE_FIELDS = {
    "otp": "a one-time password (OTP)",
    "mpin": "your MPIN",
    "upipin": "your UPI PIN",
    "pin": "a PIN",
    "cvv": "your card CVV",
    "cvc": "your card CVV",
    "cardnumber": "your card number",
    "ccnumber": "your card number",
    "expiry": "your card details",
    "aadhaar": "your Aadhaar number",
    "aadhar": "your Aadhaar number",
    "pan": "your PAN number",
    "dob": "your date of birth",
    "netbanking": "your net-banking login",
}
_FIELD_ATTRS = ("name", "id", "placeholder", "autocomplete", "aria-label")
_SKIP_TEXT_TAGS = {"script", "style", "noscript", "template", "svg"}
_MAX_TEXT = 200_000


class _PageParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.title = ""
        self._in_title = False
        self._title_done = False
        self._skip = 0
        self._text: list[str] = []
        self._text_len = 0
        self.password_fields = 0
        self.sensitive: set[str] = set()
        self.form_actions: list[str] = []
        self.hidden_iframes = 0

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag in _SKIP_TEXT_TAGS:
            self._skip += 1
        elif tag == "title" and not self._skip and not self._title_done:
            # Only the page's first <title>: SVG icons carry their own ("Search Icon").
            self._in_title = True
        elif tag == "input":
            if a.get("type", "").lower() == "password":
                self.password_fields += 1
            raw = " ".join(a.get(k, "") for k in _FIELD_ATTRS)
            blob = re.sub(r"([a-z])([A-Z])", r"\1 \2", raw).lower()  # otpCode -> otp code
            squashed = re.sub(r"[^a-z]", "", blob)
            for key, label in SENSITIVE_FIELDS.items():
                if key in tokens(blob) or (len(key) >= 4 and key in squashed):
                    self.sensitive.add(label)
        elif tag == "form":
            self.form_actions.append(a.get("action", ""))
        elif tag == "iframe":
            style = a.get("style", "").replace(" ", "").lower()
            if (
                a.get("width") in ("0", "1")
                or a.get("height") in ("0", "1")
                or "display:none" in style
                or "visibility:hidden" in style
                or "hidden" in a
            ):
                self.hidden_iframes += 1

    def handle_endtag(self, tag):
        if tag in _SKIP_TEXT_TAGS and self._skip:
            self._skip -= 1
        elif tag == "title" and self._in_title:
            self._in_title = False
            self._title_done = True

    def handle_data(self, data):
        if self._in_title and len(self.title) < 300:
            self.title += data
        elif not self._skip and self._text_len < _MAX_TEXT:
            self._text.append(data)
            self._text_len += len(data)

    @property
    def text(self) -> str:
        return " ".join(self._text)


@dataclass
class PageFacts:
    title: str = ""
    text_tokens: set[str] = field(default_factory=set)
    title_tokens: set[str] = field(default_factory=set)
    password_fields: int = 0
    sensitive: set[str] = field(default_factory=set)
    external_form_domains: set[str] = field(default_factory=set)
    hidden_iframes: int = 0


def parse_page(dom: str | None, page_url: str) -> PageFacts:
    if not dom:
        return PageFacts()
    p = _PageParser()
    try:
        p.feed(dom)
        p.close()
    except Exception:  # malformed HTML must never break a verdict
        pass
    page_domain = registered_domain_of(urlsplit(page_url).hostname or "")
    external = set()
    for action in p.form_actions:
        target = urlsplit(urljoin(page_url, action)).hostname if action else None
        if target and registered_domain_of(target) != page_domain:
            external.add(registered_domain_of(target))
    title = re.sub(r"\s+", " ", p.title).strip()
    return PageFacts(
        title=title,
        text_tokens=set(tokens(p.text)),
        title_tokens=set(tokens(title)),
        password_fields=p.password_fields,
        sensitive=p.sensitive,
        external_form_domains=external,
        hidden_iframes=p.hidden_iframes,
    )


def clean_title(title: str) -> str:
    """Page titles are attacker text: strip control chars and cap length for display."""
    t = "".join(c for c in title if c.isprintable())
    return t[:120]


@dataclass
class DeepResult:
    verdict: Verdict
    score: int
    reasons: list[str]
    signals: list[str]
    final_domain: str
    redirected: bool
    page_title: str
    malicious_by_urlscan: bool


def _brands(verdicts: dict) -> list[str]:
    out = []
    for section in ("overall", "urlscan", "community"):
        for b in (verdicts.get(section) or {}).get("brands") or []:
            name = b.get("name") or b.get("key") if isinstance(b, dict) else str(b)
            if name and name not in out:
                out.append(str(name))
    return out


def _requested_apk(result: dict) -> bool:
    for item in (result.get("data") or {}).get("requests") or []:
        resp = ((item or {}).get("response") or {}).get("response") or {}
        req = ((item or {}).get("request") or {}).get("request") or {}
        url = (resp.get("url") or req.get("url") or "").lower()
        if resp.get("mimeType", "").lower() == APK_MIME or urlsplit(url).path.endswith(".apk"):
            return True
    for url in (result.get("lists") or {}).get("urls") or []:
        if urlsplit(str(url).lower()).path.endswith(".apk"):
            return True
    return False


_BOT_CHECK_TITLES = ("just a moment", "verify you are human", "attention required", "access denied",
                     "captcha", "are you a robot", "security check", "ddos protection")


def page_was_hidden(page: dict, dom: str | None, title: str) -> bool:
    """True when the sandbox did not get to see the real page: an HTTP error (taken down,
    suspended, blocked), a bot check or CAPTCHA wall, or no page at all."""
    try:
        status = int(str(page.get("status") or "0")[:3])
    except ValueError:
        status = 0
    t = title.lower()
    return status >= 400 or not dom or len(dom) < 200 or any(b in t for b in _BOT_CHECK_TITLES)


def analyze(result: dict, dom: str | None, fast_score: int, fast_reasons: list[str]) -> DeepResult:
    task_url = (result.get("task") or {}).get("url", "")
    page = result.get("page") or {}
    page_url = page.get("url") or task_url
    start_domain = site_of(urlsplit(task_url).hostname or "")
    final_host = (urlsplit(page_url).hostname or page.get("domain") or "").lower()
    final_domain = site_of(final_host) if final_host else start_domain
    redirected = bool(final_domain and start_domain and final_domain != start_domain)

    verdicts = result.get("verdicts") or {}
    overall = verdicts.get("overall") or {}
    brands = _brands(verdicts)
    facts = parse_page(dom, page_url)
    title = clean_title(facts.title or page.get("title") or "")

    if overall.get("malicious"):
        target = f" It imitates {', '.join(brands[:2])}." if brands else ""
        return DeepResult(
            verdict="dangerous", score=100,
            reasons=[f"urlscan.io's sandbox visit marks this page as malicious.{target}"],
            signals=["urlscan_malicious"], final_domain=final_domain, redirected=redirected,
            page_title=title, malicious_by_urlscan=True,
        )

    try:
        from_shortener = extract_features(normalize(task_url)).is_shortener
    except UrlRejected:
        from_shortener = False

    final_norm = None
    final_allowlisted = False
    try:
        final_norm = normalize(page_url)
        final_feats = extract_features(final_norm)
        final_allowlisted = is_allowlisted(final_norm, final_feats)
    except UrlRejected:
        final_feats = None

    hits: list[RuleHit] = []
    if (overall.get("score") or 0) > 0:
        hits.append(RuleHit("urlscan_suspicious", 15, "urlscan.io's sandbox found suspicious behaviour on the page."))

    if redirected and not final_allowlisted:
        # Redirecting is a shortener's job; the destination is judged by the checks below.
        if not from_shortener:
            hits.append(RuleHit("redirect_other_site", 15, f"Sends you on to a different website: {final_domain}."))
        if final_norm is not None and final_feats is not None:
            hits += brand_impersonation(final_norm, final_feats)
            if (h := lookalike_domain(final_norm, final_feats)) is not None:
                hits.append(h)
            if (h := government_lure(final_norm, final_feats)) is not None:
                hits.append(h)

    if not final_allowlisted:
        asks_secrets = facts.password_fields > 0 or bool(facts.sensitive)
        if facts.password_fields:
            hits.append(RuleHit("password_field", 20, "The page asks for a password."))
        if facts.sensitive:
            what = ", ".join(sorted(facts.sensitive)[:2])
            hits.append(RuleHit("sensitive_field", 25, f"The page asks for {what}."))
        if facts.external_form_domains and asks_secrets:
            d = sorted(facts.external_form_domains)[0]
            hits.append(RuleHit("external_form", 20, f"What you type is sent to a different website ({d})."))
        if facts.hidden_iframes and asks_secrets:  # alone it's just analytics/ads, on most big sites
            hits.append(RuleHit("hidden_iframe", 10, "The page hides invisible frames that load other content."))

        for brand, (keywords, official) in BRANDS.items():
            if is_official(final_domain, final_host, official):
                continue
            in_title = any(k in facts.title_tokens for k in keywords)
            in_text = any(k in facts.text_tokens for k in keywords if len(k) >= 4)
            if (in_title or in_text) and asks_secrets:
                hits.append(RuleHit("brand_page_asks_secrets", 45,
                                    f"Pretends to be {brand} and asks for your details, but it is not {official[0]}."))
                break
            if in_title:
                hits.append(RuleHit("brand_in_title", 30,
                                    f"The page calls itself {brand}, but the site is not {official[0]}."))
                break

        if not is_government(final_host):
            gov = (facts.title_tokens | facts.text_tokens) & GOVERNMENT_WORDS
            if gov and asks_secrets:
                hits.append(RuleHit("gov_page_asks_payment", 40,
                                    f"Asks for payment or personal details for a government service ('{sorted(gov)[0]}') on a non-government site."))
            elif gov & facts.title_tokens:
                hits.append(RuleHit("gov_title", 20,
                                    f"The page claims to be a government service ('{sorted(gov)[0]}') but is not a .gov.in site."))

    if _requested_apk(result):
        hits.append(RuleHit("apk_download", 35, "The page tries to download an app file (.apk) outside the Play Store."))

    deep = sum(h.weight for h in hits)
    # The sandbox saw the real page, so its findings count fully; the fast-check
    # score (from the link text alone) counts half.
    total = max(0, min(100, deep + fast_score // 2))
    # An error, bot check or empty page is not evidence of safety: keep the link-based warning,
    # but only when the link had a real warning sign. Big real sites (ajio.com, 1mg.com) also
    # block scanners, and their fast-check score came from the ML model alone.
    link_warned = any(not r.startswith(("No warning signs", "The website has existed")) for r in fast_reasons)
    hidden = page_was_hidden(page, dom, title) and link_warned
    if hidden:
        total = max(total, min(100, fast_score))
    hits.sort(key=lambda h: h.weight, reverse=True)
    reasons = [h.reason for h in hits[:3]]
    for r in fast_reasons:
        if len(reasons) >= 3:
            break
        if r not in reasons and not r.startswith("No warning signs"):
            reasons.append(r)
    if hidden:
        reasons.append("The sandbox could not see the real page (error, bot check or empty page), so this is judged from the link.")
    elif not reasons:
        reasons = ["The sandbox visit found no login forms, app downloads or brand impersonation."]
    return DeepResult(
        verdict=verdict_for(total), score=total, reasons=reasons, signals=[h.code for h in hits],
        final_domain=final_domain, redirected=redirected, page_title=title, malicious_by_urlscan=False,
    )
