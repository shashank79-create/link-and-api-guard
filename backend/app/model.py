"""Load the registered-domain phishing model trained by ml/train_url_model.py."""

from __future__ import annotations

import logging
from pathlib import Path

import numpy as np

from .features import DOMAIN_FEATURE_NAMES, UrlFeatures, domain_features
from .url_guard import NormalizedUrl

log = logging.getLogger(__name__)


class DomainModel:
    """Wraps the trained classifier. Sees only the registered domain."""

    def __init__(self, clf, feature_names: list[str], meta: dict | None = None):
        if tuple(feature_names) != DOMAIN_FEATURE_NAMES:
            raise ValueError("Model was trained on different features; retrain with ml/train_url_model.py")
        self._clf = clf
        self.meta = meta or {}

    def predict_proba(self, u: NormalizedUrl, f: UrlFeatures) -> float:
        feats = domain_features(u.host)
        x = np.array([[feats[k] for k in DOMAIN_FEATURE_NAMES]], dtype=np.float32)
        return float(self._clf.predict_proba(x)[0, 1])


def load_model(path: Path) -> DomainModel | None:
    """Load the model file if present. Only load files this project produced:
    joblib files are pickles and run code when loaded."""
    if not path.is_file():
        log.warning("No ML model at %s; scoring with rules only", path)
        return None
    import joblib

    bundle = joblib.load(path)
    model = DomainModel(bundle["model"], bundle["feature_names"], bundle.get("meta"))
    log.info("Loaded ML model %s trained %s", model.meta.get("model"), model.meta.get("trained_at"))
    return model
