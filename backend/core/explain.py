"""
Explainability for the federated ensemble.

Two clearly distinguished explanation types:

ENSEMBLE explanation (what the user sees as "the" explanation of a prediction)
    Shapley values of the *aggregated ensemble probability function* f(x) =
    aggregate(client probabilities), i.e. exactly the function that produced the
    displayed prediction (same strategy, same active clients, same weights).
    Estimated with SHAP's model-agnostic PermutationExplainer against a fixed
    background set. Additivity is exact: base_value + sum(phi) == f(x) for every
    class. The individual phi are sampling estimates of the Shapley values
    (seeded, therefore reproducible).

CLIENT explanations (used for cross-client comparison)
    Exact TreeSHAP of each client XGBoost model in its raw output (log-odds)
    space. These explain the individual clients, NOT the ensemble; they are used
    for ranking-consistency analysis (Kendall tau), not to justify a prediction.

Why not exact TreeSHAP on the ensemble: shap's TreeExplainer cannot produce
probability-space values for these multiclass XGBoost models (verified: it
raises "Model does not have a known objective"), and softmax(weighted margins)
is not the weighted average of client probabilities, so averaging client
log-odds SHAP values would explain a different function.
"""

from __future__ import annotations

import threading
from typing import Callable, Dict, List, Optional, Sequence

import numpy as np
import pandas as pd
import shap

_lock = threading.Lock()


class EnsembleExplainer:
    def __init__(self, background: pd.DataFrame, max_evals: int = 400, seed: int = 0):
        self.background = background.reset_index(drop=True)
        self.max_evals = max_evals
        self.seed = seed
        self._client_explainers: Dict[int, object] = {}

    def explain_ensemble(self, predict_fn: Callable[[pd.DataFrame], np.ndarray], x: pd.DataFrame,
                         classes: Sequence[str]) -> Dict:
        cols = list(x.columns)

        def f(arr):
            return predict_fn(pd.DataFrame(arr, columns=cols))

        masker = shap.maskers.Independent(self.background.values, max_samples=len(self.background))
        explainer = shap.PermutationExplainer(f, masker, seed=self.seed)
        with _lock:
            sv = explainer(x.values, max_evals=self.max_evals, silent=True)
        values = np.asarray(sv.values)[0]          # (n_features, n_classes)
        base = np.asarray(sv.base_values)[0]       # (n_classes,)
        fx = predict_fn(x)[0]
        return {
            "type": "ensemble_permutation_shap",
            "output_space": "probability",
            "values": values,
            "base_values": base,
            "model_output": fx,
            "additivity_max_error": float(np.max(np.abs(base + values.sum(axis=0) - fx))),
            "background_size": int(len(self.background)),
            "max_evals": self.max_evals,
            "seed": self.seed,
        }

    def client_shap(self, client_id: int, model, X: pd.DataFrame) -> np.ndarray:
        """Exact TreeSHAP (log-odds space) -> (n_samples, n_features, n_classes)."""
        if client_id not in self._client_explainers:
            self._client_explainers[client_id] = shap.TreeExplainer(model)
        with _lock:
            sv = self._client_explainers[client_id](X)
        return np.asarray(sv.values)


def to_feature_records(values: np.ndarray, x_row: Sequence[float], features: Sequence[str],
                       class_idx: int, top_k: Optional[int] = None) -> List[Dict]:
    """Rows of {feature, value, shap_value, direction} for one class, sorted by |phi|."""
    phi = values[:, class_idx]
    order = np.argsort(-np.abs(phi))
    if top_k:
        order = order[:top_k]
    return [{
        "feature": features[i],
        "value": float(x_row[i]),
        "shap_value": float(phi[i]),
        "direction": "increases" if phi[i] > 0 else "decreases",
    } for i in order]


def class_aware_reasons(values: np.ndarray, x_row: Sequence[float], features: Sequence[str],
                        class_idx: int, class_name: str, top_k: int = 3) -> List[str]:
    """Plain-language reasons generated from the ensemble SHAP values of the predicted class."""
    recs = to_feature_records(values, x_row, features, class_idx)
    support = [r for r in recs if r["shap_value"] > 0][:top_k]
    against = [r for r in recs if r["shap_value"] < 0][:1]
    reasons = []
    for r in support:
        reasons.append(f"{r['feature']} = {r['value']:.4g} raised the {class_name} probability by "
                       f"{r['shap_value'] * 100:.1f} percentage points")
    for r in against:
        reasons.append(f"{r['feature']} = {r['value']:.4g} lowered the {class_name} probability by "
                       f"{abs(r['shap_value']) * 100:.1f} percentage points")
    if not reasons:
        reasons.append(f"No single feature moved the {class_name} probability materially from the background mean")
    return reasons
