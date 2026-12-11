"""Evaluation metrics beyond accuracy, plus per-client contribution analysis."""

from __future__ import annotations

from typing import Dict, List, Optional, Sequence

import numpy as np
from sklearn.metrics import (
    accuracy_score,
    balanced_accuracy_score,
    confusion_matrix,
    f1_score,
    matthews_corrcoef,
    precision_recall_fscore_support,
)

from .aggregation import aggregate


def _safe_log(p):
    return np.log(np.clip(p, 1e-12, 1.0))


def expected_calibration_error(probs: np.ndarray, y_idx: np.ndarray, n_bins: int = 10) -> float:
    conf = probs.max(axis=1)
    correct = (probs.argmax(axis=1) == y_idx).astype(float)
    bins = np.linspace(0.0, 1.0, n_bins + 1)
    ece = 0.0
    for lo, hi in zip(bins[:-1], bins[1:]):
        sel = (conf > lo) & (conf <= hi)
        if sel.any():
            ece += sel.mean() * abs(correct[sel].mean() - conf[sel].mean())
    return float(ece)


def classification_metrics(probs: np.ndarray, y_idx: np.ndarray, classes: Sequence[str]) -> Dict:
    """Full metric suite for an aggregated probability matrix."""
    labels = list(range(len(classes)))
    y_pred = probs.argmax(axis=1)
    p, r, f, s = precision_recall_fscore_support(y_idx, y_pred, labels=labels, zero_division=0)
    cm = confusion_matrix(y_idx, y_pred, labels=labels)
    per_class = {}
    for i, c in enumerate(classes):
        fp = cm[:, i].sum() - cm[i, i]
        tn = cm.sum() - cm[i, :].sum() - cm[:, i].sum() + cm[i, i]
        per_class[c] = {
            "precision": float(p[i]),
            "recall": float(r[i]),
            "f1": float(f[i]),
            "support": int(s[i]),
            "false_positive_rate": float(fp / (fp + tn)) if (fp + tn) else 0.0,
        }
    one_hot = np.eye(len(classes))[y_idx]
    return {
        "n_samples": int(len(y_idx)),
        "accuracy": float(accuracy_score(y_idx, y_pred)),
        "balanced_accuracy": float(balanced_accuracy_score(y_idx, y_pred)),
        "macro_f1": float(f1_score(y_idx, y_pred, labels=labels, average="macro", zero_division=0)),
        "weighted_f1": float(f1_score(y_idx, y_pred, labels=labels, average="weighted", zero_division=0)),
        "mcc": float(matthews_corrcoef(y_idx, y_pred)),
        "log_loss": float(-np.mean(np.sum(one_hot * _safe_log(probs), axis=1))),
        "brier": float(np.mean(np.sum((probs - one_hot) ** 2, axis=1))),
        "ece": expected_calibration_error(probs, y_idx),
        "mean_confidence": float(probs.max(axis=1).mean()),
        "per_class": per_class,
        "confusion_matrix": cm.tolist(),
        "classes": list(classes),
    }


def js_divergence(p: np.ndarray, q: np.ndarray) -> np.ndarray:
    """Row-wise Jensen-Shannon divergence (base 2, in [0, 1])."""
    m = 0.5 * (p + q)
    kl = lambda a, b: np.sum(a * (np.log2(np.clip(a, 1e-12, 1)) - np.log2(np.clip(b, 1e-12, 1))), axis=1)
    return 0.5 * kl(p, m) + 0.5 * kl(q, m)


def client_contributions(
    P: np.ndarray,
    y_idx: Optional[np.ndarray],
    classes: Sequence[str],
    strategy: str,
    weights: Sequence[float],
) -> List[Dict]:
    """
    Per-client contribution metrics on a dataset.

    * agreement_with_ensemble: share of samples where the client's argmax equals the ensemble's
    * mean_js_divergence: mean JS divergence between client and ensemble probabilities
    * accuracy / macro_f1 of the client alone (if labels provided)
    * loo_delta_*: ensemble metric WITH all clients minus WITHOUT this client
      (positive = client helps; leave-one-out contribution)
    """
    n = P.shape[0]
    full = aggregate(P, strategy, weights)
    full_pred = full.argmax(axis=1)
    labels = list(range(len(classes)))
    full_acc = full_f1 = None
    if y_idx is not None:
        full_acc = accuracy_score(y_idx, full_pred)
        full_f1 = f1_score(y_idx, full_pred, labels=labels, average="macro", zero_division=0)

    out = []
    for i in range(n):
        pi = P[i]
        row = {
            "client_id": i,
            "weight": float(weights[i]),
            "agreement_with_ensemble": float((pi.argmax(axis=1) == full_pred).mean()),
            "mean_js_divergence": float(js_divergence(pi, full).mean()),
            "mean_confidence": float(pi.max(axis=1).mean()),
        }
        if y_idx is not None:
            mask = np.ones(n, dtype=bool)
            mask[i] = False
            loo = aggregate(P, strategy, weights, active=mask).argmax(axis=1)
            row.update({
                "accuracy": float(accuracy_score(y_idx, pi.argmax(axis=1))),
                "macro_f1": float(f1_score(y_idx, pi.argmax(axis=1), labels=labels, average="macro", zero_division=0)),
                "loo_delta_accuracy": float(full_acc - accuracy_score(y_idx, loo)),
                "loo_delta_macro_f1": float(full_f1 - f1_score(y_idx, loo, labels=labels, average="macro", zero_division=0)),
            })
        out.append(row)
    return out
