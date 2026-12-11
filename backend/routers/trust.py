"""
Federated Intelligence & Trust Center API.

All values are computed from the frozen production clients on local data, or
read from experiment result files. No trust score is invented: client health
is reported as raw, evidence-based indicators with explicit thresholds.
"""

import json
import os
import time
from typing import Dict, List, Optional

import numpy as np
import pandas as pd
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

import state
from core import aggregation, artifacts, datasets, metrics, risk

router = APIRouter(prefix="/api/trust", tags=["trust"])
RESULTS_DIR = os.path.join(artifacts.REPO_DIR, "experiments", "results")

# Explicit, documented thresholds for health indicators (not a trust score).
FLAG_RULES = {
    "low_agreement": "agreement with ensemble < 0.95 on a reference dataset",
    "high_divergence": "mean JS divergence from ensemble > 0.05",
    "harmful_contribution": "leave-one-out macro-F1 delta < -0.01 (ensemble better without client)",
    "slow": "single-flow latency > 3x the median client latency",
    "integrity": "artifact validation checks failed",
}


class ConsensusRequest(BaseModel):
    values: List[float]
    strategy: str = aggregation.DEFAULT_STRATEGY
    active_clients: Optional[List[int]] = None
    explain: bool = True
    client_explanations: bool = True


class WhatIfRequest(BaseModel):
    baseline: List[float]
    modified: List[float]
    strategy: str = aggregation.DEFAULT_STRATEGY
    active_clients: Optional[List[int]] = None


def _frame(values: List[float]) -> pd.DataFrame:
    eng = state.require_engine()
    if len(values) != len(eng.features):
        raise HTTPException(status_code=400, detail=f"Expected {len(eng.features)} features, got {len(values)}")
    X = pd.DataFrame([values], columns=eng.features).astype(float)
    if not np.all(np.isfinite(X.values)):
        raise HTTPException(status_code=400, detail="Feature values must be finite numbers")
    return X


def _mask(active_clients, n):
    if active_clients is None:
        return None
    if not active_clients or any(not 0 <= i < n for i in active_clients):
        raise HTTPException(status_code=400, detail="active_clients must be a non-empty list of valid client ids")
    return np.array([i in set(active_clients) for i in range(n)])


def _check_strategy(s):
    if s not in aggregation.STRATEGIES:
        raise HTTPException(status_code=400, detail=f"Unknown strategy '{s}'")


@router.post("/consensus")
def consensus(req: ConsensusRequest):
    """Run the real pipeline WITHOUT recording an alert (analysis/simulation only)."""
    eng = state.require_engine()
    _check_strategy(req.strategy)
    X = _frame(req.values)
    mask = _mask(req.active_clients, len(eng.bundle.models))
    pred = eng.predict(X, req.strategy, mask, explain=req.explain,
                       client_explanations=req.client_explanations and req.explain)
    pred["strategy_comparison"] = eng.compare_strategies(X, mask)
    pred["risk"] = risk.score(pred["predicted_class"], pred["confidence"], pred["aggregation"]["client_agreement"])
    pred["mode"] = "analysis (no alert recorded)"
    return pred


@router.post("/what-if")
def what_if(req: WhatIfRequest):
    """Compare the real pipeline output for a baseline and a modified feature vector."""
    eng = state.require_engine()
    _check_strategy(req.strategy)
    Xa, Xb = _frame(req.baseline), _frame(req.modified)
    mask = _mask(req.active_clients, len(eng.bundle.models))
    a = eng.predict(Xa, req.strategy, mask, explain=True)
    b = eng.predict(Xb, req.strategy, mask, explain=True)
    for p in (a, b):
        p["risk"] = risk.score(p["predicted_class"], p["confidence"], p["aggregation"]["client_agreement"])
    changed = [f for f in eng.features if a["feature_values"][f] != b["feature_values"][f]]
    return {
        "baseline": a, "modified": b, "changed_features": changed,
        "probability_delta": {c: b["class_probabilities"][c] - a["class_probabilities"][c] for c in eng.classes},
        "risk_delta": b["risk"]["score"] - a["risk"]["score"],
        "clients_changed_vote": [i for i in range(len(eng.bundle.models))
                                 if a["client_predictions"][i]["predicted_class"] != b["client_predictions"][i]["predicted_class"]],
        "mode": "SIMULATION: hypothetical feature vectors, no alert recorded",
    }


_health_cache: Dict = {}


@router.get("/clients")
def client_health(refresh: bool = False):
    """Evidence-based client health indicators on both local reference datasets."""
    eng = state.require_engine()
    key = tuple(np.round(eng.weights, 12))
    if not refresh and _health_cache.get("key") == key:
        return _health_cache["value"]

    models = eng.bundle.models
    n = len(models)
    x1 = datasets.load("attack_examples", eng.features).X.iloc[[0]]
    lat = []
    for m in models:
        m.predict_proba(x1)
        t = []
        for _ in range(15):
            s = time.perf_counter(); m.predict_proba(x1); t.append((time.perf_counter() - s) * 1000)
        lat.append(float(np.median(t)))
    med_lat = float(np.median(lat))

    checks = eng.bundle.checks
    per_dataset = {}
    for name in ("attack_examples", "local_dataset"):
        data = datasets.load(name, eng.features)
        P = eng.client_probs(data.X)
        y = np.array([eng.classes.index(l) for l in data.y])
        contrib = metrics.client_contributions(P, y, eng.classes, "weighted", eng.weights)
        for i in range(n):
            contrib[i]["ece"] = metrics.expected_calibration_error(P[i], y)
        per_dataset[name] = {"description": data.description, "n_rows": len(y), "clients": contrib}

    clients = []
    for i in range(n):
        integrity = all(c["passed"] for c in checks if c["check"].startswith(f"client_{i}_"))
        flags = []
        for name, d in per_dataset.items():
            c = d["clients"][i]
            if c["agreement_with_ensemble"] < 0.95:
                flags.append({"flag": "low_agreement", "dataset": name, "value": c["agreement_with_ensemble"]})
            if c["mean_js_divergence"] > 0.05:
                flags.append({"flag": "high_divergence", "dataset": name, "value": c["mean_js_divergence"]})
            if c["loo_delta_macro_f1"] < -0.01:
                flags.append({"flag": "harmful_contribution", "dataset": name, "value": c["loo_delta_macro_f1"]})
        if lat[i] > 3 * med_lat:
            flags.append({"flag": "slow", "value": lat[i]})
        if not integrity:
            flags.append({"flag": "integrity"})
        clients.append({
            "client_id": i,
            "available": True,
            "integrity_checks_passed": integrity,
            "weight": float(eng.weights[i]),
            "latency_ms_single_flow": lat[i],
            "flags": flags,
            "status": "attention" if flags else "nominal",
            "evidence": {name: d["clients"][i] for name, d in per_dataset.items()},
        })
    value = {
        "clients": clients,
        "flag_rules": FLAG_RULES,
        "datasets": {k: {"description": v["description"], "n_rows": v["n_rows"]} for k, v in per_dataset.items()},
        "note": "Indicators are measured on local reference data. No composite trust score is computed.",
        "computed_at": time.time(),
    }
    _health_cache.update(key=key, value=value)
    return value


def _read(name):
    p = os.path.join(RESULTS_DIR, name)
    if not os.path.exists(p):
        raise HTTPException(status_code=404, detail=f"{name} not found. Run: cd backend && ./venv/bin/python scripts/run_experiments.py")
    with open(p) as f:
        return json.load(f)


@router.get("/explainability")
def federated_explainability():
    """Cross-client feature importance and SHAP ranking consistency (frozen production clients)."""
    return _read("production_explainability.json")
