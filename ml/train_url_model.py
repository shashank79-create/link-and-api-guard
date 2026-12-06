"""Train the registered-domain phishing model.

Usage (from repo root, using the backend venv):
    backend\\.venv\\Scripts\\python ml\\train_url_model.py

Reads ml/data/raw/PhiUSIIL_Phishing_URL_Dataset.csv (UCI, CC BY 4.0).
The URLs are only parsed as text; nothing is fetched.

Model: logistic regression on character 2-5-grams of the domain's name part
("groww" in groww.in) plus the hand-made domain features. The old
hand-made-features-only gradient boosting model is trained too, as a baseline.

Writes ml/models/url_domain_model.joblib and url_domain_model.metrics.json.
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
import time
from collections import defaultdict
from pathlib import Path
from urllib.parse import urlsplit

import joblib
import numpy as np
from scipy.sparse import csr_matrix, hstack
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import f1_score, precision_score, recall_score, roc_auc_score
from sklearn.model_selection import GroupShuffleSplit
from sklearn.preprocessing import StandardScaler

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "backend"))

from app.features import DOMAIN_FEATURE_NAMES, domain_features, domain_label, registered_domain_of  # noqa: E402

DEFAULT_CSV = ROOT / "ml" / "data" / "raw" / "PhiUSIIL_Phishing_URL_Dataset.csv"
MODEL_DIR = ROOT / "ml" / "models"
SEED = 42

# The backend's blend (scoring.score) reads the score on a fixed scale:
#   p >= 0.43 alone pushes a clean-looking link to Suspicious (score >= 30),
#   p >= 0.80 adds the "throwaway name" reason.
# Raw scores are calibrated on the validation set so these mean a fixed
# false-alarm rate on safe domains.
SUSPICIOUS_P, SUSPICIOUS_FPR = 0.43, 0.0275
HIGH_P, HIGH_FPR = 0.80, 0.001

SANITY_SAFE = [
    "en.wikipedia.org", "www.sbi.co.in", "www.onlinesbi.sbi", "www.amazon.in", "www.flipkart.com",
    "www.irctc.co.in", "parivahan.gov.in", "news.ycombinator.com", "docs.python.org", "mail.google.com",
    "www.bescom.co.in", "www.iitm.ac.in", "timesofindia.indiatimes.com", "www.zomato.com",
]
SANITY_PHISH = [
    "sbi-kyc-update.xyz", "hdfc-secure-login.top", "onlinesbi-verify.web.app", "parivahan-echallan.in",
    "secure-paytm-refund-claim.com", "login-amazon-in-account.icu", "a8x2kq9z.bond", "kyc-update-sbi.online",
]
# Real Indian sites that are not on the backend allowlist, so the model does judge them.
# The training data has few Indian sites; this catches models that learn ".in = phishing".
SANITY_INDIA = [
    "groww.in", "bescom.co.in", "licindia.in", "bsnl.co.in", "kseb.in", "airtel.in", "nykaa.com", "meesho.com",
    "policybazaar.com", "practo.com", "cred.club", "upstox.com", "angelone.in", "ndtv.com", "thehindu.com",
    "moneycontrol.com", "makemytrip.com", "redbus.in", "ixigo.com", "urbancompany.com", "lenskart.com",
    "bookmyshow.com", "justdial.com", "naukri.com", "shiksha.com", "byjus.com", "unacademy.com", "tatacliq.com",
    "croma.com", "dmart.in", "zerodha.com", "swiggy.com", "myntra.com", "bigbasket.com", "apollohospitals.com",
    "manipalhospitals.com", "nptel.ac.in", "rgukt.ac.in", "tnebnet.org", "mahadiscom.in",
]


def domain_of(url: str) -> str | None:
    try:
        h = urlsplit(url if "://" in url else "http://" + url).hostname
    except ValueError:
        return None
    return registered_domain_of(h) if h else None


def load(csv_path: Path):
    by_domain: dict[str, set[int]] = defaultdict(set)
    with open(csv_path, encoding="utf-8-sig", newline="") as f:
        for row in csv.DictReader(f):
            d = domain_of(row["URL"])
            if d:
                # PhiUSIIL: label 1 = legitimate, 0 = phishing. We predict phishing.
                by_domain[d].add(1 if row["label"] == "0" else 0)
    hosts, y = [], []
    conflicts = 0
    # One row per registered domain. Domains with both labels (shared hosting
    # platforms with phishing subdomains) are dropped; the free-hosting rule covers them.
    for h, labels in by_domain.items():
        if len(labels) > 1:
            conflicts += 1
            continue
        hosts.append(h)
        y.append(labels.pop())
    groups = list(hosts)
    return hosts, np.array(y), np.array(groups), conflicts


def featurize(hosts) -> np.ndarray:
    return np.array([[domain_features(h)[k] for k in DOMAIN_FEATURE_NAMES] for h in hosts], dtype=np.float32)


def metrics(y, p) -> dict:
    out = {"roc_auc": round(float(roc_auc_score(y, p)), 4)}
    for name, t in (("at_0.5", 0.5), ("at_suspicious", SUSPICIOUS_P), ("at_high", HIGH_P)):
        pred = p >= t
        neg = y == 0
        out[name] = {
            "threshold": t,
            "precision": round(float(precision_score(y, pred, zero_division=0)), 4),
            "recall": round(float(recall_score(y, pred)), 4),
            "f1": round(float(f1_score(y, pred)), 4),
            "false_positive_rate": round(float(pred[neg].mean()), 4),
        }
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--csv", type=Path, default=DEFAULT_CSV)
    args = ap.parse_args()

    t0 = time.time()
    hosts, y, groups, conflicts = load(args.csv)
    print(f"{len(hosts)} unique domains ({y.sum()} phishing, {(y == 0).sum()} safe); {conflicts} conflicting dropped")

    # Split by registered domain so no site appears in both train and test.
    gss = GroupShuffleSplit(n_splits=1, test_size=0.3, random_state=SEED)
    tr, rest = next(gss.split(hosts, y, groups))
    gss2 = GroupShuffleSplit(n_splits=1, test_size=0.5, random_state=SEED)
    va_rel, te_rel = next(gss2.split(rest, y[rest], groups[rest]))
    va, te = rest[va_rel], rest[te_rel]
    assert not set(groups[tr]) & set(groups[te])

    X = featurize(hosts)
    labels = np.array([domain_label(h) for h in hosts])
    print(f"features: {X.shape[1]} hand-made + character n-grams ({time.time() - t0:.0f}s)")

    # Baseline: the previous model (hand-made features only), for comparison.
    base = HistGradientBoostingClassifier(
        max_iter=400, learning_rate=0.08, max_leaf_nodes=31, l2_regularization=1.0, random_state=SEED
    ).fit(X[tr], y[tr])
    baseline = {"validation": metrics(y[va], base.predict_proba(X[va])[:, 1]),
                "test": metrics(y[te], base.predict_proba(X[te])[:, 1])}
    print(f"[baseline test] {json.dumps(baseline['test'])}")

    vec = TfidfVectorizer(analyzer="char_wb", ngram_range=(2, 5), min_df=5, sublinear_tf=True).fit(labels[tr])
    scaler = StandardScaler().fit(X[tr])

    def rows(idx_labels, idx_X):
        return hstack([vec.transform(idx_labels), csr_matrix(scaler.transform(idx_X))]).tocsr()

    clf = LogisticRegression(max_iter=3000, C=1.0).fit(rows(labels[tr], X[tr]), y[tr])

    def raw(hs):
        return clf.predict_proba(rows([domain_label(h) for h in hs], featurize(hs)))[:, 1]

    # Calibrate on validation: map the raw score at each false-alarm rate onto the backend's fixed scale.
    raw_va = clf.predict_proba(rows(labels[va], X[va]))[:, 1]
    neg_va = raw_va[y[va] == 0]
    t_s, t_h = float(np.quantile(neg_va, 1 - SUSPICIOUS_FPR)), float(np.quantile(neg_va, 1 - HIGH_FPR))
    assert 0 < t_s < t_h < 1, (t_s, t_h)
    calibration = {"raw": [0.0, t_s, t_h, 1.0], "p": [0.0, SUSPICIOUS_P, HIGH_P, 1.0]}

    def p(hs_or_raw):
        return np.interp(hs_or_raw, calibration["raw"], calibration["p"])

    results = {"validation": metrics(y[va], p(raw_va)),
               "test": metrics(y[te], p(clf.predict_proba(rows(labels[te], X[te]))[:, 1]))}
    print(f"[test] {json.dumps(results['test'], indent=1)}")

    sanity = {}
    for name, hs in (("safe", SANITY_SAFE), ("phishing", SANITY_PHISH), ("india_safe", SANITY_INDIA)):
        sanity[name] = {h: round(float(v), 3) for h, v in zip(hs, p(raw(hs)))}
    sanity["india_safe_flagged"] = sorted(h for h, v in sanity["india_safe"].items() if v >= SUSPICIOUS_P)
    print("[sanity]", json.dumps(sanity, indent=1))

    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    meta = {
        "model": "char_ngram_logistic_regression",
        "inputs": "character 2-5-grams of the domain name part (no suffix) + hand-made domain features",
        "feature_names": list(DOMAIN_FEATURE_NAMES),
        "scope": "registered domain only (no subdomain, path or scheme)",
        "trained_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "dataset": "UCI PhiUSIIL Phishing URL Dataset (id 967), CC BY 4.0",
        "n_domains": {"train": int(len(tr)), "val": int(len(va)), "test": int(len(te))},
        "split": "GroupShuffleSplit by registered domain, 70/15/15",
        "calibration": {**calibration, "suspicious_fpr": SUSPICIOUS_FPR, "high_fpr": HIGH_FPR},
        **results,
        "baseline_handcrafted_gradient_boosting": baseline,
        "sanity": sanity,
    }
    joblib.dump({"vectorizer": vec, "scaler": scaler, "model": clf, "calibration": calibration,
                 "feature_names": list(DOMAIN_FEATURE_NAMES), "meta": meta},
                MODEL_DIR / "url_domain_model.joblib")
    (MODEL_DIR / "url_domain_model.metrics.json").write_text(json.dumps(meta, indent=2))
    print(f"saved to {MODEL_DIR / 'url_domain_model.joblib'} ({time.time() - t0:.0f}s)")


if __name__ == "__main__":
    main()
