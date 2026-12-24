"""
model.py - the saved model and how it is used.

A NetAnomalyModel holds everything needed to score traffic:
  * the feature encoder (one-hot for protocol / service / flag)
  * a LightGBM classifier (which known attack type is this?)
  * a probability calibrator (so "80% confident" really means about 80%)
  * an Isolation Forest trained only on normal traffic (is this unusual?)
  * an alert threshold: a connection is only called Normal when the classifier is
    very sure, so new attack types that look "a bit normal" still raise an alert
  * plain-English explanations for each alert
"""
from __future__ import annotations

import numpy as np
import pandas as pd

from features import (ALL_FEATURES, CATEGORICAL_FEATURES, FEATURE_DESCRIPTIONS,
                      NUMERIC_FEATURES)

MODEL_FORMAT_VERSION = 3
RATE_FEATURES = {f for f in NUMERIC_FEATURES if f.endswith('_rate')}


def format_value(feature, value):
    if feature in CATEGORICAL_FEATURES:
        return str(value)
    if feature in RATE_FEATURES:
        return f'{float(value) * 100:.0f}%'
    if feature == 'duration':
        return f'{float(value):.2f}s'
    if feature == 'land':
        return 'yes' if float(value) else 'no'
    return f'{float(value):,.0f}'


class NetAnomalyModel:
    """Everything the scorer needs, saved together in one joblib file."""

    def __init__(self, preprocessor, classifier, calibrator, anomaly_detector,
                 anomaly_threshold, normal_profile, metadata, normal_margin_threshold=None):
        self.format_version = MODEL_FORMAT_VERSION
        self.features = list(ALL_FEATURES)
        self.preprocessor = preprocessor
        self.classifier = classifier
        self.calibrator = calibrator
        self.anomaly_detector = anomaly_detector
        self.anomaly_threshold = float(anomaly_threshold)
        self.normal_profile = normal_profile  # {'median': {...}, 'scale': {...}}
        self.metadata = metadata
        # Call a row Normal only if its Normal margin (see normal_margin) is at least this.
        # None means plain argmax.
        self.normal_margin_threshold = None if normal_margin_threshold is None else float(normal_margin_threshold)
        self.classes = [str(c) for c in calibrator.classes_]
        # map every encoded column back to the original feature name
        names = list(preprocessor.get_feature_names_out())
        self._encoded_names = names
        self._encoded_to_feature = [self._source_feature(n) for n in names]

    @staticmethod
    def _source_feature(encoded_name):
        name = encoded_name.split('__', 1)[-1]
        for cat in CATEGORICAL_FEATURES:
            if name.startswith(cat + '_'):
                return cat
        return name

    # ------------------------------------------------------------------
    def check_features(self, X: pd.DataFrame):
        missing = [c for c in self.features if c not in X.columns]
        if missing:
            raise ValueError(f'Feature columns missing: {missing}. '
                             'Build features with features.conn_to_features().')
        return X[self.features]

    def transform(self, X):
        return self.preprocessor.transform(self.check_features(X))

    def normal_margin(self, Xt) -> np.ndarray:
        """How much more the classifier believes "Normal" than all attack classes together.

        Log-odds of P(Normal) against P(any attack), from the raw LightGBM scores, so it does
        not round off to 1.0 the way probabilities do near certainty."""
        raw = np.asarray(self.classifier.predict(Xt, raw_score=True), dtype=float)
        classes = [str(c) for c in self.classifier.classes_]
        return normal_margin_from_raw(raw, classes.index('Normal'))

    def predict(self, X: pd.DataFrame) -> pd.DataFrame:
        """Return label, confidence, anomaly score and flag for each row."""
        Xt = self.transform(X)
        proba = self.calibrator.predict_proba(Xt)
        idx = proba.argmax(axis=1)
        if self.normal_margin_threshold is not None and 'Normal' in self.classes:
            ni = self.classes.index('Normal')
            not_sure = (idx == ni) & (self.normal_margin(Xt) < self.normal_margin_threshold)
            if not_sure.any():
                attack_proba = proba.copy()
                attack_proba[:, ni] = -1.0
                idx = np.where(not_sure, attack_proba.argmax(axis=1), idx)
        labels = np.array(self.classes)[idx]
        anomaly_score = -self.anomaly_detector.score_samples(Xt)
        out = pd.DataFrame({
            'predicted_label': labels,
            'confidence': proba[np.arange(len(idx)), idx],
            'anomaly_score': anomaly_score,
            'is_anomaly': anomaly_score > self.anomaly_threshold,
        }, index=X.index)
        for i, c in enumerate(self.classes):
            out[f'prob_{c}'] = proba[:, i]
        return out

    # ------------------------------------------------------------------
    def explain_prediction(self, X: pd.DataFrame, labels, top_k=3):
        """Top reasons the classifier picked each row's label (TreeSHAP)."""
        if len(X) == 0:
            return []
        Xt = self.transform(X)
        contrib = self.classifier.predict(Xt, pred_contrib=True)
        n_cols = len(self._encoded_names) + 1  # +1 is the bias term
        if isinstance(contrib, list):  # some LightGBM versions return one array per class
            contrib = np.hstack(contrib)
        contrib = np.asarray(contrib)
        reasons = []
        class_index = {c: i for i, c in enumerate(self.classes)}
        for row in range(len(X)):
            k = class_index[str(labels[row])]
            block = contrib[row, k * n_cols:(k + 1) * n_cols - 1]
            per_feature = {}
            for col, value in enumerate(block):
                f = self._encoded_to_feature[col]
                per_feature[f] = per_feature.get(f, 0.0) + float(value)
            top = sorted(per_feature.items(), key=lambda kv: kv[1], reverse=True)[:top_k]
            reasons.append([self._reason(f, X.iloc[row][f], w) for f, w in top if w > 0])
        return reasons

    def explain_anomaly(self, X: pd.DataFrame, top_k=3):
        """Which numeric features are furthest from normal traffic (robust z-score)."""
        med = self.normal_profile['median']
        scale = self.normal_profile['scale']
        reasons = []
        for _, row in X.iterrows():
            scores = {f: abs(float(row[f]) - med[f]) / scale[f] for f in NUMERIC_FEATURES}
            top = sorted(scores.items(), key=lambda kv: kv[1], reverse=True)[:top_k]
            reasons.append([
                {'feature': f, 'description': FEATURE_DESCRIPTIONS.get(f, f),
                 'value': format_value(f, row[f]), 'typical': format_value(f, med[f]),
                 'weight': round(s, 2)}
                for f, s in top if s > 0
            ])
        return reasons

    @staticmethod
    def _reason(feature, value, weight):
        return {'feature': feature, 'description': FEATURE_DESCRIPTIONS.get(feature, feature),
                'value': format_value(feature, value), 'weight': round(float(weight), 3)}

    # ------------------------------------------------------------------
    def info(self):
        m = self.metadata
        return {
            'name': m.get('name'),
            'trained_on': m.get('dataset'),
            'trained_at': m.get('trained_at'),
            'classes': self.classes,
            'n_features': len(self.features),
            'test_metrics': m.get('test_summary'),
            'normal_margin_threshold': self.normal_margin_threshold,
            'anomaly_baseline': m.get('anomaly_baseline'),
        }


def normal_margin_from_raw(raw: np.ndarray, normal_index: int) -> np.ndarray:
    """log P(Normal) - log P(any attack), from raw multiclass scores (softmax logits)."""
    raw = np.asarray(raw, dtype=float)
    others = np.delete(raw, normal_index, axis=1)
    top = others.max(axis=1, keepdims=True)
    lse = top[:, 0] + np.log(np.exp(others - top).sum(axis=1))
    return raw[:, normal_index] - lse


def robust_profile(X_num: pd.DataFrame):
    """Median and spread of each numeric feature in normal traffic."""
    med = X_num.median()
    q1, q3 = X_num.quantile(0.25), X_num.quantile(0.75)
    scale = (q3 - q1)
    # avoid dividing by zero: fall back to std, then to 1
    scale = scale.where(scale > 0, X_num.std()).where(lambda s: s > 0, 1.0)
    return {'median': {k: float(v) for k, v in med.items()},
            'scale': {k: float(v) for k, v in scale.items()}}
