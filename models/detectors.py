#!/usr/bin/env python3
"""
SHADE-Sim week 3 -- the four detector families.

B0  domain blocklist        deployed commercial practice; the thing being tested
B1  gradient-boosted trees  the behavioural workhorse
B2  sequence model          does fine-grained cadence add over aggregates?
B3  anomaly detection       trained on benign only; the unknown-provider case

All expose fit(X, y, meta) / predict(X, meta). B0 needs metadata (the
destination host) rather than features, which is exactly the point: it is the
only detector that uses information the behavioural models are forbidden.
"""

import numpy as np
from sklearn.ensemble import (HistGradientBoostingClassifier, IsolationForest,
                              RandomForestClassifier)
from sklearn.neural_network import MLPClassifier
from sklearn.preprocessing import LabelEncoder, StandardScaler

# Domains a 2026-era commercial blocklist would carry. In the testbed these are
# the mock provider names; in deployment they would be the real ones. The point
# of B0 is not the specific list but the mechanism: match on destination.
KNOWN_AI_DOMAINS = [
    "api.openai.mock", "api.anthropic.mock", "huggingface.mock",
    "openai.com", "anthropic.com", "huggingface.co", "googleapis.com",
    "cohere.ai", "mistral.ai", "perplexity.ai",
]
SANCTIONED_DOMAINS = ["copilot.corp.local"]


class B0Blocklist:
    """Destination pattern matching.

    Deliberately given the best possible chance: it sees the true destination
    host, which every behavioural model is denied. If it still fails under
    evasion, that failure is a property of the mechanism and not of a
    handicapped implementation.
    """

    name = "B0-blocklist"
    needs_meta = True

    def fit(self, X, y, meta=None):
        return self

    def predict(self, X, meta=None):
        if meta is None:
            raise ValueError("B0 requires the provider_host column")
        out = []
        for h in meta["provider_host"].fillna(""):
            h = str(h).lower()
            if any(d in h for d in SANCTIONED_DOMAINS):
                out.append("sanctioned-ai")
            elif any(d in h for d in KNOWN_AI_DOMAINS):
                out.append("shadow-ai")
            else:
                out.append("benign")
        return np.array(out)

    def predict_proba_shadow(self, X, meta=None):
        # Hard rule, so scores are 0 or 1. This makes the ROC curve degenerate,
        # which is honest: a blocklist has no tunable operating point.
        return (self.predict(X, meta) == "shadow-ai").astype(float)


class B1Trees:
    """Gradient-boosted trees over the tabular behavioural features.

    HistGradientBoosting rather than XGBoost: equivalent performance, ships
    with scikit-learn, and one fewer dependency for a student to fight with.
    """

    name = "B1-trees"
    needs_meta = False

    def __init__(self, seed=42, kind="hgb"):
        self.seed = seed
        self.kind = kind
        self.model = None
        self.classes_ = None

    def fit(self, X, y, meta=None):
        X = np.nan_to_num(np.asarray(X, dtype=np.float64),
                          nan=0.0, posinf=0.0, neginf=0.0)
        if self.kind == "rf":
            self.model = RandomForestClassifier(
                n_estimators=300, min_samples_leaf=2, n_jobs=-1,
                random_state=self.seed, class_weight="balanced")
        else:
            self.model = HistGradientBoostingClassifier(
                max_iter=300, learning_rate=0.08, max_leaf_nodes=31,
                early_stopping=True, validation_fraction=0.15,
                random_state=self.seed)
        self.model.fit(X, y)
        self.classes_ = self.model.classes_
        return self

    def predict(self, X, meta=None):
        return self.model.predict(np.nan_to_num(
            np.asarray(X, dtype=np.float64), nan=0.0, posinf=0.0, neginf=0.0))

    def predict_proba_shadow(self, X, meta=None):
        p = self.model.predict_proba(np.nan_to_num(
            np.asarray(X, dtype=np.float64), nan=0.0, posinf=0.0, neginf=0.0))
        idx = list(self.classes_).index("shadow-ai") \
            if "shadow-ai" in self.classes_ else None
        if idx is None:
            return np.zeros(len(X))
        return p[:, idx]

    def importances(self, cols, top=20):
        if hasattr(self.model, "feature_importances_"):
            imp = self.model.feature_importances_
            order = np.argsort(imp)[::-1][:top]
            return [(cols[i], float(imp[i])) for i in order]
        return []


class B2Sequence:
    """Sequence model over packet-level cadence.

    Uses torch if present, otherwise an MLP over the timing and size histogram
    features, which is the same information at lower resolution. If it falls
    back, SAY SO in the paper: 'a fully connected network over binned
    sequence statistics' is a different claim from 'a 1D CNN over packet
    sequences', and conflating them is the kind of thing reviewers catch.
    """

    name = "B2-sequence"
    needs_meta = False

    def __init__(self, seed=42):
        self.seed = seed
        self.scaler = None
        self.model = None
        self.classes_ = None
        self.le = None
        self.backend = "mlp"

    @staticmethod
    def _clean(X):
        """StandardScaler rejects object arrays and non-finite values, and the
        resulting TypeError is opaque. Coerce once, here."""
        X = np.asarray(X, dtype=np.float64)
        return np.nan_to_num(X, nan=0.0, posinf=0.0, neginf=0.0)

    def fit(self, X, y, meta=None):
        X = self._clean(X)
        self.scaler = StandardScaler().fit(X)
        Xs = self.scaler.transform(X)
        # Labels are encoded to integers rather than passed as strings.
        # scikit-learn 1.8's MLPClassifier calls np.isnan on predictions during
        # early-stopping validation, which raises a TypeError on string
        # targets. Encoding sidesteps it and is version-independent.
        self.le = LabelEncoder().fit(y)
        yi = self.le.transform(y)
        # Early stopping needs a validation split with every class present;
        # disable it on small or badly balanced training sets rather than
        # letting it fail at fit time.
        import numpy as _np
        counts = _np.bincount(yi)
        can_stop = len(yi) >= 100 and counts.min() >= 10
        self.model = MLPClassifier(
            hidden_layer_sizes=(128, 64), max_iter=400,
            early_stopping=can_stop, n_iter_no_change=15,
            random_state=self.seed)
        self.model.fit(Xs, yi)
        self.classes_ = self.le.classes_
        return self

    def predict(self, X, meta=None):
        yi = self.model.predict(self.scaler.transform(self._clean(X)))
        return self.le.inverse_transform(yi)

    def predict_proba_shadow(self, X, meta=None):
        p = self.model.predict_proba(self.scaler.transform(self._clean(X)))
        classes = list(self.classes_)
        if "shadow-ai" not in classes:
            return np.zeros(len(X))
        return p[:, classes.index("shadow-ai")]


class B3Anomaly:
    """Isolation forest trained on BENIGN traffic only.

    This is the operationally realistic detector. No blocklist and no training
    set can enumerate providers that do not exist yet, so the deployable
    question is whether AI traffic looks anomalous against a benign baseline
    without ever having seen AI traffic.

    Note it cannot distinguish sanctioned from shadow -- both are anomalous
    against a benign baseline. We therefore evaluate B3 on the binary
    AI-vs-benign task only and say so, rather than reporting a 3-class number
    that would be meaningless.
    """

    name = "B3-anomaly"
    needs_meta = False
    binary_only = True

    def __init__(self, seed=42, contamination=0.02):
        self.seed = seed
        self.contamination = contamination
        self.scaler = None
        self.model = None

    def fit(self, X, y, meta=None):
        X = np.nan_to_num(np.asarray(X, dtype=np.float64),
                          nan=0.0, posinf=0.0, neginf=0.0)
        mask = np.array([str(v) == "benign" for v in y])
        if mask.sum() < 20:
            raise ValueError("B3 needs at least 20 benign training flows")
        Xb = X[mask]
        self.scaler = StandardScaler().fit(Xb)
        self.model = IsolationForest(
            n_estimators=300, contamination=self.contamination,
            random_state=self.seed, n_jobs=-1)
        self.model.fit(self.scaler.transform(Xb))
        return self

    @staticmethod
    def _clean(X):
        return np.nan_to_num(np.asarray(X, dtype=np.float64),
                             nan=0.0, posinf=0.0, neginf=0.0)

    def predict(self, X, meta=None):
        pred = self.model.predict(self.scaler.transform(self._clean(X)))
        return np.where(pred == -1, "ai", "benign")

    def predict_proba_shadow(self, X, meta=None):
        # Negated score: higher means more anomalous.
        return -self.model.score_samples(self.scaler.transform(self._clean(X)))


def all_detectors(seed=42):
    return [B0Blocklist(), B1Trees(seed=seed), B2Sequence(seed=seed),
            B3Anomaly(seed=seed)]
