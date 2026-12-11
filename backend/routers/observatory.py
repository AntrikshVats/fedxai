"""Model Health & Drift Observatory: computed from the logged scored events (events table)."""

from collections import Counter
from typing import Optional

import numpy as np
from fastapi import APIRouter, HTTPException

import state
from core import aggregation, datasets, drift

router = APIRouter(prefix="/api/observatory", tags=["observatory"])
MIN_EVENTS = 20
RECOMMENDED_EVENTS = 100


def _pct(v, q):
    v = [x for x in v if x is not None]
    return float(np.percentile(v, q)) if v else None


@router.get("/drift")
def drift_report(reference: str = "attack_examples", window: int = 500, source: Optional[str] = None,
                 inputs: str = "all"):
    """inputs: all | genuine | simulated."""
    eng = state.require_engine()
    if reference not in datasets.DATASETS:
        raise HTTPException(status_code=400, detail=f"reference must be one of {list(datasets.DATASETS)}")
    if inputs not in ("all", "genuine", "simulated"):
        raise HTTPException(status_code=400, detail="inputs must be all | genuine | simulated")
    window = max(MIN_EVENTS, min(window, 5000))
    sim = None if inputs == "all" else inputs == "simulated"
    events = eng.store.list_events(limit=window, source=source, simulated=sim)
    ref = datasets.load(reference, eng.features)
    base = {
        "reference": {"dataset": reference, "description": ref.description, "n_rows": len(ref.y)},
        "window": {"requested": window, "n_events": len(events), "inputs": inputs, "source": source},
        "thresholds": {"psi_moderate": drift.PSI_MODERATE, "psi_significant": drift.PSI_SIGNIFICANT},
        "interpretation": "Drift indicators show that recent inputs differ from the reference distribution. "
                          "They do not show that accuracy has declined; that requires labelled ground truth.",
    }
    all_recent = eng.store.list_events(limit=window, source=source)
    n_sim = sum(1 for e in all_recent if e["simulated"])
    base["observation_counts"] = {"in_analysis": len(events), "recent_genuine": len(all_recent) - n_sim,
                                  "recent_simulated": n_sim}
    base["sample_size"] = {
        "n": len(events), "minimum": MIN_EVENTS, "recommended": RECOMMENDED_EVENTS,
        "status": "insufficient" if len(events) < MIN_EVENTS else "low" if len(events) < RECOMMENDED_EVENTS else "adequate"}
    base["methodology"] = {
        "feature_drift": "Population Stability Index per feature with up to 10 bins at reference quantiles "
                         "(epsilon 1e-4 for empty bins), plus a two-sample Kolmogorov-Smirnov test.",
        "prediction_drift": "PSI over the 4 predicted-class shares, current window vs the ensemble's predictions on the reference.",
        "clients": "Availability = share of events in which a client voted; divergence = mean JS divergence "
                   "between each available client and the ensemble.",
        "limits": "Statistical shift only. Without labels, no statement about accuracy is possible.",
    }
    if len(events) < MIN_EVENTS:
        return {**base, "sufficient": False, "min_events": MIN_EVENTS}

    events = list(reversed(events))  # chronological
    cur_X = np.array([[e["features"][f] for f in eng.features] for e in events], dtype=float)
    ref_X = ref.X.values.astype(float)
    feats = drift.feature_drift(ref_X, cur_X, eng.features)

    ref_pred = aggregation.aggregate(eng.client_probs(ref.X), aggregation.DEFAULT_STRATEGY, eng.weights).argmax(1)
    cur_counts = Counter(e["predicted_class"] for e in events)
    ref_counts = Counter(eng.classes[i] for i in ref_pred)
    pred_dist = [{"class": c, "current": cur_counts.get(c, 0) / len(events),
                  "reference_predicted": ref_counts.get(c, 0) / len(ref.y),
                  "reference_labels": ref.y.count(c) / len(ref.y)} for c in eng.classes]
    # PSI on class shares (prediction drift)
    cp = np.clip([d["current"] for d in pred_dist], 1e-4, None)
    rp = np.clip([d["reference_predicted"] for d in pred_dist], 1e-4, None)
    pred_psi = float(np.sum((cp - rp) * np.log(cp / rp)))

    n = len(eng.bundle.models)
    avail = [sum(1 for e in events if e["active_clients"] is None or i in e["active_clients"]) / len(events) for i in range(n)]
    agree = [e["client_agreement"] for e in events if e["client_agreement"] is not None]
    jsd = [e["mean_js_divergence"] for e in events if e["mean_js_divergence"] is not None]
    pms = [e["prediction_ms"] for e in events]
    ems = [e["explanation_ms"] for e in events if e["explanation_ms"] is not None]

    buckets = {}
    for e in events:
        b = e["created_at"][:16]
        d = buckets.setdefault(b, {"bucket": b, "count": 0, "agreement_sum": 0.0, "classes": Counter()})
        d["count"] += 1
        d["agreement_sum"] += e["client_agreement"] or 0
        d["classes"][e["predicted_class"]] += 1
    timeline = [{"bucket": d["bucket"], "count": d["count"], "mean_agreement": d["agreement_sum"] / d["count"],
                 "classes": dict(d["classes"])} for d in buckets.values()]

    sig = [f["feature"] for f in feats if f["status"] == "significant"]
    mod = [f["feature"] for f in feats if f["status"] == "moderate"]
    warnings = []
    if sig:
        warnings.append(f"Significant distribution shift (PSI > {drift.PSI_SIGNIFICANT}) in {len(sig)} feature(s): {', '.join(sig[:6])}")
    if pred_psi > drift.PSI_SIGNIFICANT:
        warnings.append(f"Predicted class mix differs strongly from the reference (PSI {pred_psi:.2f})")
    if agree and np.mean(agree) < 0.9:
        warnings.append(f"Mean client agreement {np.mean(agree):.2f} is below 0.90")
    return {
        **base, "sufficient": True,
        "time_range": {"from": events[0]["created_at"], "to": events[-1]["created_at"]},
        "sources": dict(Counter(e["source"] for e in events)),
        "simulated_share": sum(1 for e in events if e["simulated"]) / len(events),
        "features": feats,
        "summary": {"significant": len(sig), "moderate": len(mod), "stable": len(feats) - len(sig) - len(mod),
                    "max_psi": feats[0]["psi"], "prediction_psi": pred_psi},
        "prediction_distribution": pred_dist,
        "clients": {"availability": avail, "mean_agreement": float(np.mean(agree)) if agree else None,
                    "min_agreement": float(np.min(agree)) if agree else None,
                    "mean_js_divergence": float(np.mean(jsd)) if jsd else None,
                    "share_events_with_dissent": float(np.mean([a < 1 for a in agree])) if agree else None},
        "latency": {"prediction_ms": {"p50": _pct(pms, 50), "p95": _pct(pms, 95), "n": len(pms)},
                    "explanation_ms": {"p50": _pct(ems, 50), "p95": _pct(ems, 95), "n": len(ems)},
                    "explained_share": len(ems) / len(events)},
        "timeline": timeline,
        "warnings": warnings,
        "small_reference_note": "attack_examples has only 40 rows; PSI bins come from its quantiles and are coarse."
        if reference == "attack_examples" else None,
    }
