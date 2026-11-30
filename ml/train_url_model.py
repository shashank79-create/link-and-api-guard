"""Train the registered-domain phishing model.

Usage (from repo root, using the backend venv):
    backend\\.venv\\Scripts\\python ml\\train_url_model.py

Reads ml/data/raw/PhiUSIIL_Phishing_URL_Dataset.csv (UCI, CC BY 4.0).
The URLs are only parsed as text; nothing is fetched.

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
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import f1_score, precision_score, recall_score, roc_auc_score
from sklearn.model_selection import GroupShuffleSplit
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "backend"))

from app.features import DOMAIN_FEATURE_NAMES, domain_features, registered_domain_of  # noqa: E402

DEFAULT_CSV = ROOT / "ml" / "data" / "raw" / "PhiUSIIL_Phishing_URL_Dataset.csv"
MODEL_DIR = ROOT / "ml" / "models"
SEED = 42

# Probabilities that matter to the backend's blend (scoring.score):
#   p >= 0.43 alone pushes a clean-looking link to Suspicious (score >= 30),
#   p >= 0.80 adds the "model finds this typical of phishing" reason.
SUSPICIOUS_P = 0.43
HIGH_P = 0.80

SANITY_SAFE = [
    "en.wikipedia.org", "www.sbi.co.in", "www.onlinesbi.sbi", "www.amazon.in", "www.flipkart.com",
    "www.irctc.co.in", "parivahan.gov.in", "news.ycombinator.com", "docs.python.org", "mail.google.com",
    "www.bescom.co.in", "www.iitm.ac.in", "timesofindia.indiatimes.com", "www.zomato.com",
]
SANITY_PHISH = [
    "sbi-kyc-update.xyz", "hdfc-secure-login.top", "onlinesbi-verify.web.app", "parivahan-echallan.in",
    "secure-paytm-refund-claim.com", "login-amazon-in-account.icu", "a8x2kq9z.bond", "kyc-update-sbi.online",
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
    print(f"features: {X.shape[1]} ({time.time() - t0:.0f}s)")

    candidates = {
        "logistic_regression": make_pipeline(StandardScaler(), LogisticRegression(max_iter=2000, C=1.0)),
        "gradient_boosting": HistGradientBoostingClassifier(
            max_iter=400, learning_rate=0.08, max_leaf_nodes=31, l2_regularization=1.0, random_state=SEED
        ),
    }
    results = {}
    for name, m in candidates.items():
        m.fit(X[tr], y[tr])
        results[name] = metrics(y[va], m.predict_proba(X[va])[:, 1])
        print(f"[val] {name}: {json.dumps(results[name])}")

    best = max(results, key=lambda n: results[n]["roc_auc"])
    model = candidates[best]
    test = metrics(y[te], model.predict_proba(X[te])[:, 1])
    print(f"[test] {best}: {json.dumps(test, indent=1)}")

    sanity = {}
    for label, hs in (("safe", SANITY_SAFE), ("phishing", SANITY_PHISH)):
        p = model.predict_proba(featurize(hs))[:, 1]
        sanity[label] = {h: round(float(v), 3) for h, v in zip(hs, p)}
    print("[sanity]", json.dumps(sanity, indent=1))

    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    meta = {
        "model": best,
        "feature_names": list(DOMAIN_FEATURE_NAMES),
        "scope": "registered domain only (no subdomain, path or scheme)",
        "trained_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "dataset": "UCI PhiUSIIL Phishing URL Dataset (id 967), CC BY 4.0",
        "n_domains": {"train": int(len(tr)), "val": int(len(va)), "test": int(len(te))},
        "split": "GroupShuffleSplit by registered domain, 70/15/15",
        "validation": results,
        "test": test,
        "sanity": sanity,
    }
    joblib.dump({"model": model, "feature_names": list(DOMAIN_FEATURE_NAMES), "meta": meta},
                MODEL_DIR / "url_domain_model.joblib")
    (MODEL_DIR / "url_domain_model.metrics.json").write_text(json.dumps(meta, indent=2))
    print(f"saved {best} to {MODEL_DIR / 'url_domain_model.joblib'} ({time.time() - t0:.0f}s)")


if __name__ == "__main__":
    main()
