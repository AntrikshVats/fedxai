"""
Controlled federated experiments.

Two families of experiments, never mixed:

1. EXPERIMENTAL clients (trained here, stored under experiments/models/):
   small XGBoost clients trained on the deduplicated local dataset under IID and
   Dirichlet non-IID partitions, with optional label-flip poisoning and dropout.
   The local dataset is largely template-generated (see dataset_validation.json),
   so absolute accuracy is NOT an IDS performance estimate. The purpose is to
   observe *relative* federated behaviour (heterogeneity, disagreement,
   robustness of aggregation rules).

2. PRODUCTION clients (the eight frozen models; never retrained or modified):
   explanation consistency, feature-importance agreement, simulated corrupted
   client outputs at inference time, and latency.
"""

from __future__ import annotations

import time
from itertools import combinations
from typing import Dict, List, Optional, Sequence, Tuple

import numpy as np
import pandas as pd
import xgboost as xgb
from scipy.stats import kendalltau
from sklearn.metrics import f1_score, matthews_corrcoef, roc_auc_score

from . import aggregation
from .metrics import classification_metrics, js_divergence

CLASSES = ["DDoS", "DoS", "Normal Traffic", "Port Scanning"]
NORMAL_IDX = CLASSES.index("Normal Traffic")
DOS_FAMILY = {CLASSES.index("DDoS"), CLASSES.index("DoS")}

# Fixed a priori; NOT tuned on the test set (no hyperparameter search is performed).
CLIENT_PARAMS = {
    "objective": "multi:softprob",
    "num_class": 4,
    "max_depth": 4,
    "eta": 0.1,
    "min_child_weight": 1,
    "eval_metric": "mlogloss",
    "nthread": 4,
}
NUM_ROUNDS = 50


# ------------------------------------------------------------------ data

def temporal_holdout(df: pd.DataFrame, label_col: str, test_frac: float = 0.25) -> Tuple[pd.DataFrame, pd.DataFrame]:
    """Per class, the LAST test_frac of rows (capture order) form the test set.
    Because each class is a single contiguous capture session, this keeps later
    parts of each session unseen and reduces within-session leakage compared with
    a random row split."""
    tr, te = [], []
    for _, g in df.groupby(label_col, sort=False):
        cut = int(round(len(g) * (1 - test_frac)))
        tr.append(g.iloc[:cut])
        te.append(g.iloc[cut:])
    return pd.concat(tr), pd.concat(te)


def partition_iid(y: np.ndarray, n_clients: int, rng: np.random.Generator) -> List[np.ndarray]:
    idx = rng.permutation(len(y))
    return [np.sort(p) for p in np.array_split(idx, n_clients)]


def partition_dirichlet(y: np.ndarray, n_clients: int, alpha: float, rng: np.random.Generator,
                        min_size: int = 10, max_tries: int = 200) -> List[np.ndarray]:
    """Label-skew partition (Hsu et al., 2019): for each class, client shares ~ Dir(alpha)."""
    for _ in range(max_tries):
        parts = [[] for _ in range(n_clients)]
        for c in np.unique(y):
            idx = rng.permutation(np.flatnonzero(y == c))
            props = rng.dirichlet(np.full(n_clients, alpha))
            cuts = (np.cumsum(props) * len(idx)).astype(int)[:-1]
            for k, chunk in enumerate(np.split(idx, cuts)):
                parts[k].extend(chunk.tolist())
        if min(len(p) for p in parts) >= min_size:
            return [np.sort(np.array(p, dtype=int)) for p in parts]
    raise RuntimeError(f"Could not create Dirichlet partition with min_size={min_size}")


def partition_stats(y: np.ndarray, parts: Sequence[np.ndarray]) -> List[Dict]:
    return [{
        "client_id": k,
        "n_samples": int(len(p)),
        "class_counts": {CLASSES[c]: int((y[p] == c).sum()) for c in range(4)},
        "n_classes_present": int(len(np.unique(y[p]))),
    } for k, p in enumerate(parts)]


# ------------------------------------------------------------------ training

def train_client(X: np.ndarray, y: np.ndarray, seed: int) -> xgb.Booster:
    params = dict(CLIENT_PARAMS, seed=seed)
    return xgb.train(params, xgb.DMatrix(X, label=y), num_boost_round=NUM_ROUNDS)


def predict_clients(boosters: Sequence[xgb.Booster], X: np.ndarray) -> np.ndarray:
    d = xgb.DMatrix(X)
    return np.stack([b.predict(d) for b in boosters], axis=0)


# ------------------------------------------------------------------ evaluation

def family_view(y_idx: np.ndarray, pred_idx: np.ndarray) -> Dict:
    """3-class view in which DDoS and DoS are merged into one 'DoS family' label."""
    m = lambda a: np.where(np.isin(a, list(DOS_FAMILY)), 0, a)
    yt, yp = m(y_idx), m(pred_idx)
    return {
        "accuracy": float((yt == yp).mean()),
        "macro_f1": float(f1_score(yt, yp, average="macro", zero_division=0)),
        "mcc": float(matthews_corrcoef(yt, yp)),
    }


def attack_detection(y_idx: np.ndarray, pred_idx: np.ndarray) -> Dict:
    """Binary view: any attack vs Normal Traffic."""
    yt, yp = y_idx != NORMAL_IDX, pred_idx != NORMAL_IDX
    tp, fn = int((yt & yp).sum()), int((yt & ~yp).sum())
    fp, tn = int((~yt & yp).sum()), int((~yt & ~yp).sum())
    return {
        "attack_recall": tp / (tp + fn) if tp + fn else None,
        "false_alarm_rate": fp / (fp + tn) if fp + tn else None,
    }


def disagreement_analysis(P: np.ndarray, ens: np.ndarray, y_idx: np.ndarray,
                          active: Optional[np.ndarray] = None) -> Dict:
    """Does client disagreement flag ensemble errors? (trust-signal analysis)"""
    Pa = P if active is None else P[active]
    ens_pred = ens.argmax(axis=1)
    agree = (Pa.argmax(axis=2) == ens_pred[None, :]).mean(axis=0)          # per sample
    jsd = np.mean([js_divergence(p, ens) for p in Pa], axis=0)             # per sample
    wrong = ens_pred != y_idx
    out = {
        "mean_client_agreement": float(agree.mean()),
        "fraction_samples_with_dissent": float((agree < 1).mean()),
        "mean_js_divergence": float(jsd.mean()),
        "ensemble_error_rate": float(wrong.mean()),
        "auroc_disagreement_flags_error": None,
        "auroc_low_confidence_flags_error": None,
    }
    if 0 < wrong.sum() < len(wrong):
        out["auroc_disagreement_flags_error"] = float(roc_auc_score(wrong, 1 - agree + jsd))
        out["auroc_low_confidence_flags_error"] = float(roc_auc_score(wrong, 1 - ens.max(axis=1)))
    return out


def evaluate_ensemble(P: np.ndarray, y_idx: np.ndarray, strategy: str, weights, active=None) -> Dict:
    ens = aggregation.aggregate(P, strategy, weights, active=active)
    pred = ens.argmax(axis=1)
    m = classification_metrics(ens, y_idx, CLASSES)
    m["family_3class"] = family_view(y_idx, pred)
    m["attack_detection"] = attack_detection(y_idx, pred)
    m["disagreement"] = disagreement_analysis(P, ens, y_idx, active)
    return m


def latency_ms(fn, repeats: int = 30) -> Dict:
    fn()  # warm-up
    t = []
    for _ in range(repeats):
        s = time.perf_counter(); fn(); t.append((time.perf_counter() - s) * 1000)
    return {"median_ms": float(np.median(t)), "p95_ms": float(np.percentile(t, 95)), "repeats": repeats}


# ------------------------------------------------------------------ production-model studies

def rank_consistency(importance: np.ndarray, features: Sequence[str]) -> Dict:
    """importance: (n_clients, n_features). Pairwise Kendall tau-b of feature rankings."""
    n = importance.shape[0]
    taus = {}
    for i, j in combinations(range(n), 2):
        t, _ = kendalltau(importance[i], importance[j])
        taus[f"{i}-{j}"] = float(t) if np.isfinite(t) else None
    vals = [v for v in taus.values() if v is not None]
    mean_imp = importance.mean(axis=0)
    order = np.argsort(-mean_imp)
    ranks = np.argsort(np.argsort(-importance, axis=1), axis=1) + 1  # 1 = most important
    matrix = np.ones((n, n))
    for k, v in taus.items():
        i, j = map(int, k.split("-"))
        matrix[i, j] = matrix[j, i] = v if v is not None else np.nan
    return {
        "pairwise_kendall_tau": taus,
        "kendall_tau_matrix": matrix.round(6).tolist(),
        "mean_kendall_tau": float(np.mean(vals)) if vals else None,
        "min_kendall_tau": float(np.min(vals)) if vals else None,
        "consensus_ranking": [
            {"feature": features[f], "mean_importance": float(mean_imp[f]),
             "rank_min": int(ranks[:, f].min()), "rank_max": int(ranks[:, f].max()),
             "importance_cv": float(importance[:, f].std() / (importance[:, f].mean() + 1e-12))}
            for f in order
        ],
        "top5_overlap_all_clients": [features[f] for f in range(len(features))
                                     if all(ranks[c, f] <= 5 for c in range(n))],
    }


def corrupt_outputs(P: np.ndarray, k: int, target_idx: int = NORMAL_IDX) -> np.ndarray:
    """Simulated corrupted clients at inference time: the first k clients report
    full confidence in `target_idx` for every sample (evasion-style attack)."""
    Q = P.copy()
    Q[:k] = 0.0
    Q[:k, :, target_idx] = 1.0
    return Q
