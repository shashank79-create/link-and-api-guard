"""Load the registered-domain phishing model trained by ml/train_url_model.py."""

from __future__ import annotations

import logging
from pathlib import Path

import numpy as np
from scipy.sparse import csr_matrix, hstack

from .features import DOMAIN_FEATURE_NAMES, UrlFeatures, domain_features, domain_label
from .url_guard import NormalizedUrl

log = logging.getLogger(__name__)


class DomainModel:
    """Wraps the trained classifier. Sees only the registered domain:
    character patterns of its name, plus the hand-made domain features."""

    def __init__(self, bundle: dict):
        if tuple(bundle.get("feature_names", ())) != DOMAIN_FEATURE_NAMES:
            raise ValueError("Model was trained on different features; retrain with ml/train_url_model.py")
        self._vec = bundle["vectorizer"]
        self._scaler = bundle["scaler"]
        self._clf = bundle["model"]
        # Maps raw scores onto the scale scoring.py expects (0.43 = Suspicious, 0.8 = high).
        self._cal_raw, self._cal_p = bundle["calibration"]["raw"], bundle["calibration"]["p"]
        self.meta = bundle.get("meta") or {}

    def predict_proba(self, u: NormalizedUrl, f: UrlFeatures) -> float:
        feats = domain_features(u.host)
        x = np.array([[feats[k] for k in DOMAIN_FEATURE_NAMES]], dtype=np.float32)
        row = hstack([self._vec.transform([domain_label(u.host)]), csr_matrix(self._scaler.transform(x))]).tocsr()
        raw = float(self._clf.predict_proba(row)[0, 1])
        return float(np.interp(raw, self._cal_raw, self._cal_p))


def load_model(path: Path) -> DomainModel | None:
    """Load the model file if present. Only load files this project produced:
    joblib files are pickles and run code when loaded."""
    if not path.is_file():
        log.warning("No ML model at %s; scoring with rules only", path)
        return None
    import joblib

    model = DomainModel(joblib.load(path))
    log.info("Loaded ML model %s trained %s", model.meta.get("model"), model.meta.get("trained_at"))
    return model
