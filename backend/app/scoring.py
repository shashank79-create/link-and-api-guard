"""Turn features, rule hits and outside lookups into a 0-100 risk score."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal, Protocol

from .features import UrlFeatures
from .rules import RuleHit, brand_impersonation, government_lure, lookalike_domain
from .url_guard import NormalizedUrl

Verdict = Literal["safe", "suspicious", "dangerous"]

SAFE_BELOW = 30
DANGEROUS_ABOVE = 70


def verdict_for(score: int) -> Verdict:
    if score < SAFE_BELOW:
        return "safe"
    if score > DANGEROUS_ABOVE:
        return "dangerous"
    return "suspicious"


class UrlModel(Protocol):
    """Optional ML model. Returns P(phishing) in [0, 1]."""

    def predict_proba(self, u: NormalizedUrl, features: UrlFeatures) -> float: ...


@dataclass
class ScoreResult:
    score: int
    verdict: Verdict
    reasons: list[str]
    signals: list[str] = field(default_factory=list)  # machine-readable codes


def heuristic_hits(u: NormalizedUrl, f: UrlFeatures, domain_age_days: int | None) -> list[RuleHit]:
    hits: list[RuleHit] = []
    hits += brand_impersonation(u, f)
    if (h := lookalike_domain(u, f)) is not None:
        hits.append(h)
    if (h := government_lure(u, f)) is not None:
        hits.append(h)

    if f.has_ip_host:
        hits.append(RuleHit("ip_host", 35, "Uses a bare number (IP address) instead of a website name."))
    if f.has_at_symbol:
        hits.append(RuleHit("at_symbol", 30, "Contains an '@' that hides the real website the link goes to."))
    if f.is_punycode:
        hits.append(RuleHit("punycode", 25, "Uses look-alike foreign letters in the website name."))
    if f.is_apk_download:
        hits.append(RuleHit("apk_download", 25, "Downloads an app file (.apk) from outside the Play Store."))
    if f.suspicious_tld:
        hits.append(RuleHit("suspicious_tld", 20, f"Ends in '.{f.tld}', a cheap web ending that scammers use often."))
    if f.is_free_hosting:
        hits.append(RuleHit("free_hosting", 15, "Hosted on a free website builder where anyone can publish a page."))
    if f.has_double_slash_in_path:
        hits.append(RuleHit("double_slash", 10, "Has an unusual '//' inside the address, often used to hide redirects."))
    if f.num_subdomains >= 4:
        hits.append(RuleHit("many_subdomains", 10, "Has an unusually long chain of sub-names before the real website."))
    if f.num_hyphens_host >= 3:
        hits.append(RuleHit("many_hyphens", 10, "Website name is stitched together with many hyphens."))
    if not f.is_https:
        hits.append(RuleHit("no_https", 10, "Does not use a secure (https) connection."))
    if f.has_port:
        hits.append(RuleHit("odd_port", 10, "Uses an unusual network port."))
    if f.url_length > 120:
        hits.append(RuleHit("long_url", 5, "The link is unusually long."))
    if f.keyword_hits:
        w = min(8 * len(f.keyword_hits), 24)
        words = ", ".join(f"'{k}'" for k in f.keyword_hits[:3])
        hits.append(RuleHit("scam_keywords", w, f"Uses words common in scam links: {words}."))

    if domain_age_days is not None:
        if domain_age_days < 30:
            hits.append(RuleHit("new_domain", 30, f"The website was registered only {domain_age_days} days ago."))
        elif domain_age_days < 180:
            hits.append(RuleHit("young_domain", 15, f"The website is less than 6 months old ({domain_age_days} days)."))
    return hits


def score(
    u: NormalizedUrl,
    f: UrlFeatures,
    *,
    domain_age_days: int | None,
    safe_browsing_threats: list[str] | None,
    model: UrlModel | None = None,
) -> ScoreResult:
    if safe_browsing_threats:
        kinds = ", ".join(sorted({t.replace("_", " ").lower() for t in safe_browsing_threats}))
        return ScoreResult(
            score=100,
            verdict="dangerous",
            reasons=[f"Google Safe Browsing lists this link as dangerous ({kinds})."],
            signals=["safe_browsing_match"],
        )

    hits = heuristic_hits(u, f, domain_age_days)
    rule_score = min(sum(h.weight for h in hits), 100)

    if model is not None:
        p = max(0.0, min(1.0, model.predict_proba(u, f)))
        # Rules catch India-specific lures the model never saw; the model catches
        # generic patterns. Take the stronger signal, averaged with the other.
        total = round(max(rule_score, 100 * p) * 0.7 + min(rule_score, 100 * p) * 0.3)
        if p >= 0.8:
            hits.append(RuleHit("ml_high", int(100 * p), "The website name looks like the throwaway names scam sites use."))
    else:
        total = rule_score

    total = max(0, min(100, int(total)))
    hits.sort(key=lambda h: h.weight, reverse=True)
    reasons = [h.reason for h in hits[:3]]
    if not reasons:
        reasons = ["No warning signs found in the link."]
        if domain_age_days is not None and domain_age_days >= 365:
            reasons.append(f"The website has existed for {domain_age_days // 365}+ years.")
    return ScoreResult(score=total, verdict=verdict_for(total), reasons=reasons, signals=[h.code for h in hits])
