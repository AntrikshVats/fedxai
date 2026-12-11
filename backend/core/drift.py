"""
Statistical drift indicators between a reference feature distribution and recently scored events.

PSI (population stability index) with bins from reference quantiles, plus a two-sample
Kolmogorov-Smirnov test. Conventional PSI reading: < 0.10 stable, 0.10-0.25 moderate shift,
> 0.25 significant shift.

Drift is evidence that inputs differ from the reference. It does NOT show that accuracy has
declined: that requires labelled ground truth.
"""

from __future__ import annotations

from typing import Dict, List

import numpy as np
from scipy.stats import ks_2samp

PSI_MODERATE, PSI_SIGNIFICANT = 0.10, 0.25
EPS = 1e-4


def _edges(ref: np.ndarray, n_bins: int = 10) -> np.ndarray:
    qs = np.quantile(ref, np.linspace(0, 1, n_bins + 1))
    inner = np.unique(qs[1:-1])
    return np.concatenate([[-np.inf], inner, [np.inf]])


def psi(ref: np.ndarray, cur: np.ndarray, n_bins: int = 10) -> Dict:
    edges = _edges(ref, n_bins)
    rp = np.histogram(ref, edges)[0] / len(ref)
    cp = np.histogram(cur, edges)[0] / len(cur)
    rp_, cp_ = np.clip(rp, EPS, None), np.clip(cp, EPS, None)
    value = float(np.sum((cp_ - rp_) * np.log(cp_ / rp_)))
    labels = []
    for lo, hi in zip(edges[:-1], edges[1:]):
        labels.append(f"< {hi:.4g}" if np.isinf(lo) else (f">= {lo:.4g}" if np.isinf(hi) else f"{lo:.4g} - {hi:.4g}"))
    return {"psi": value, "bins": labels, "reference_props": rp.tolist(), "current_props": cp.tolist(),
            "n_bins_effective": int(len(edges) - 1)}


def status(v: float) -> str:
    return "significant" if v > PSI_SIGNIFICANT else "moderate" if v > PSI_MODERATE else "stable"


def feature_drift(ref_X: np.ndarray, cur_X: np.ndarray, features: List[str]) -> List[Dict]:
    out = []
    for j, f in enumerate(features):
        r, c = ref_X[:, j], cur_X[:, j]
        p = psi(r, c)
        ks = ks_2samp(r, c)
        out.append({
            "feature": f, "psi": p["psi"], "status": status(p["psi"]),
            "ks_statistic": float(ks.statistic), "ks_pvalue": float(ks.pvalue),
            "reference_median": float(np.median(r)), "current_median": float(np.median(c)),
            "reference_mean": float(np.mean(r)), "current_mean": float(np.mean(c)),
            "histogram": {"bins": p["bins"], "reference": p["reference_props"], "current": p["current_props"]},
            "n_bins_effective": p["n_bins_effective"],
        })
    return sorted(out, key=lambda d: -d["psi"])
