"""Classical ML and anomaly baselines sharing a uniform scoring interface."""

from __future__ import annotations

from typing import Any

import numpy as np
from lightgbm import LGBMClassifier
from sklearn.ensemble import HistGradientBoostingClassifier, IsolationForest, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.tree import DecisionTreeClassifier


class BaselineModel:
    """Thin typed wrapper giving classical baselines a uniform fit/predict_proba interface."""

    def __init__(
        self,
        name: str,
        estimator: Any,
        *,
        unsupervised: bool = False,
        benign_index: int = 0,
    ) -> None:
        self.name = name
        self.estimator = estimator
        self.unsupervised = unsupervised
        self.benign_index = benign_index
        self.classes_: np.ndarray = np.array([])

    def fit(self, x_train: np.ndarray, y_train: np.ndarray) -> BaselineModel:
        if self.unsupervised:
            self.classes_ = np.unique(y_train)
            normal_mask = y_train == self.benign_index
            fit_x = x_train[normal_mask] if np.any(normal_mask) else x_train
            self.estimator.fit(fit_x)
            return self
        self.estimator.fit(x_train, y_train)
        self.classes_ = np.asarray(self.estimator.classes_)
        return self

    def predict_proba(self, x: np.ndarray) -> np.ndarray:
        if self.unsupervised:
            scores = self.estimator.decision_function(x)
            # decision_function < 0 => anomalous; map monotonically so 0.5 is exact boundary
            anom_prob = np.clip(0.5 - scores * 2.0, 0.01, 0.99)
            benign_prob = 1.0 - anom_prob
            n_cls = max(2, len(self.classes_))
            b_idx = self.benign_index if 0 <= self.benign_index < n_cls else 0
            # Put anomaly mass on one attack column so argmax matches binary 0.5 boundary
            att_idx = 0 if b_idx != 0 else 1
            probs = np.zeros((len(x), n_cls), dtype=np.float64)
            probs[:, b_idx] = benign_prob
            probs[:, att_idx] = anom_prob
            return probs
        return np.asarray(self.estimator.predict_proba(x), dtype=np.float64)

    def predict(self, x: np.ndarray) -> np.ndarray:
        if self.unsupervised:
            probs = self.predict_proba(x)
            return np.asarray(np.argmax(probs, axis=1), dtype=np.int64)
        return np.asarray(self.estimator.predict(x))


def build_baseline_model(
    name: str, *, seed: int = 42, n_jobs: int = -1, benign_index: int = 0
) -> BaselineModel:
    """Instantiate a classical ML or anomaly baseline by name."""
    key = name.strip().lower()
    if key == "random_forest":
        return BaselineModel(
            key,
            RandomForestClassifier(
                n_estimators=120,
                max_depth=18,
                n_jobs=n_jobs,
                random_state=seed,
                class_weight="balanced_subsample",
            ),
        )
    if key == "lightgbm":
        return BaselineModel(
            key,
            LGBMClassifier(
                n_estimators=150,
                learning_rate=0.08,
                num_leaves=31,
                random_state=seed,
                n_jobs=n_jobs,
                verbose=-1,
            ),
        )
    if key in ("gbdt", "xgboost_compat"):
        return BaselineModel(
            key,
            HistGradientBoostingClassifier(
                max_iter=150,
                learning_rate=0.08,
                random_state=seed,
            ),
        )
    if key == "logistic_regression":
        return BaselineModel(
            key,
            LogisticRegression(
                max_iter=800,
                class_weight="balanced",
                random_state=seed,
            ),
        )
    if key == "decision_stump":
        return BaselineModel(
            key,
            DecisionTreeClassifier(max_depth=1, random_state=seed),
        )
    if key == "isolation_forest":
        return BaselineModel(
            key,
            IsolationForest(
                n_estimators=100,
                contamination=0.05,
                random_state=seed,
                n_jobs=n_jobs,
            ),
            unsupervised=True,
            benign_index=benign_index,
        )
    raise ValueError(f"Unknown baseline '{name}'")
