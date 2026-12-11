"""
Probability-level aggregation of the frozen federated XGBoost clients.

IMPORTANT TERMINOLOGY: this is NOT FedAvg. The eight clients are independent
XGBoost models; the server combines their *predicted class probabilities*
(soft voting / ensemble aggregation). No model parameters are averaged.

All strategies operate on a tensor P of shape (n_clients, n_samples, n_classes).
"""

from __future__ import annotations

from typing import Dict, Optional, Sequence

import numpy as np

STRATEGIES: Dict[str, str] = {
    "weighted": "Weighted soft voting using the stored aggregation weights "
                "(original deployed behaviour; weights renormalised over available clients).",
    "uniform": "Uniform soft voting: arithmetic mean of client probabilities.",
    "median": "Coordinate-wise median of client probabilities, renormalised per sample. "
              "Robust to a minority of outlying clients.",
    "trimmed_mean": "Coordinate-wise trimmed mean (drops the k highest and k lowest client "
                    "probabilities per class, default k=1), renormalised per sample.",
}
DEFAULT_STRATEGY = "weighted"


def client_probabilities(models: Sequence, X) -> np.ndarray:
    """Stack predict_proba of every client -> (n_clients, n_samples, n_classes)."""
    return np.stack([m.predict_proba(X) for m in models], axis=0)


def _renormalise(p: np.ndarray) -> np.ndarray:
    s = p.sum(axis=1, keepdims=True)
    s[s == 0] = 1.0
    return p / s


def aggregate(
    P: np.ndarray,
    strategy: str = DEFAULT_STRATEGY,
    weights: Optional[Sequence[float]] = None,
    active: Optional[Sequence[bool]] = None,
    trim_k: int = 1,
) -> np.ndarray:
    """
    Combine client probabilities.

    P       : (n_clients, n_samples, n_classes)
    weights : per-client weights (required for 'weighted')
    active  : boolean mask of available clients (dropout simulation). Default: all.
    """
    if strategy not in STRATEGIES:
        raise ValueError(f"Unknown strategy '{strategy}'. Options: {list(STRATEGIES)}")
    n_clients = P.shape[0]
    mask = np.ones(n_clients, dtype=bool) if active is None else np.asarray(active, dtype=bool)
    if mask.shape != (n_clients,):
        raise ValueError(f"active mask must have length {n_clients}")
    if not mask.any():
        raise ValueError("No clients available: cannot aggregate")

    Pa = P[mask]

    if strategy == "weighted":
        if weights is None:
            raise ValueError("'weighted' strategy requires weights")
        w = np.asarray(weights, dtype=float)[mask]
        if w.sum() <= 0:
            raise ValueError("Available clients have zero total weight")
        if mask.all():
            # Exactly the original backend computation: sum_i w_i * p_i
            out = None
            for wi, pi in zip(w, Pa):
                out = wi * pi if out is None else out + wi * pi
            return out
        return np.tensordot(w / w.sum(), Pa, axes=1)

    if strategy == "uniform":
        return Pa.mean(axis=0)

    if strategy == "median":
        return _renormalise(np.median(Pa, axis=0))

    if strategy == "trimmed_mean":
        m = Pa.shape[0]
        k = trim_k if m - 2 * trim_k >= 1 else 0
        srt = np.sort(Pa, axis=0)
        return _renormalise(srt[k:m - k].mean(axis=0))

    raise AssertionError("unreachable")


def simulate_availability(n_clients: int, dropout_rate: float, rng: np.random.Generator,
                          min_clients: int = 1) -> np.ndarray:
    """
    Bernoulli client dropout: each client independently unavailable with
    probability `dropout_rate`. Guarantees at least `min_clients` available
    (re-adds random dropped clients if needed) and reports the realised mask.
    """
    if not 0.0 <= dropout_rate <= 1.0:
        raise ValueError("dropout_rate must be in [0, 1]")
    mask = rng.random(n_clients) >= dropout_rate
    if mask.sum() < min_clients:
        dropped = np.flatnonzero(~mask)
        rng.shuffle(dropped)
        mask[dropped[: min_clients - mask.sum()]] = True
    return mask


def normalisation_report(probs: np.ndarray, atol: float = 1e-6) -> Dict:
    sums = probs.sum(axis=1)
    return {
        "min_row_sum": float(sums.min()),
        "max_row_sum": float(sums.max()),
        "all_rows_sum_to_one": bool(np.allclose(sums, 1.0, atol=atol)),
        "all_non_negative": bool((probs >= -1e-12).all()),
    }
