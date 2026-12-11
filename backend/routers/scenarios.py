"""Attack Scenario Lab API. Runs SYNTHETIC feature sequences through the real pipeline, step by step.

The client drives playback (start / pause / resume = call /step or stop calling; reset = new run),
so pausing never leaves background work running. No network traffic is generated.
"""

import threading
import time
import uuid
from typing import Dict, Optional

import numpy as np
import pandas as pd
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

import state
from core import aggregation, artifacts, risk, scenarios

router = APIRouter(prefix="/api/scenarios", tags=["scenario-lab"])
_runs: Dict[str, Dict] = {}
_lock = threading.Lock()
MAX_RUNS = 20


class RunRequest(BaseModel):
    scenario: str
    intensity: str = "medium"
    profile: int = Field(0, ge=0, le=9)
    seed: int = 7
    strategy: str = aggregation.DEFAULT_STRATEGY
    record_alerts: bool = True


class StepRequest(BaseModel):
    count: int = Field(1, ge=1, le=50)


@router.get("")
def list_scenarios():
    return scenarios.catalog(state.require_engine().features)


def _summary(run: Dict) -> Dict:
    res = run["results"]
    phases = []
    for p in scenarios.SCENARIOS[run["config"]["scenario"]]["phases"]:
        name, cls, _ = p
        rs = [r for r in res if r["phase"] == name]
        first = next((k for k, r in enumerate(rs) if r["predicted_class"] == cls), None)
        phases.append({
            "phase": name, "expected_class": cls, "processed": len(rs),
            "correct": sum(r["correct"] for r in rs),
            "first_detection_offset": first,  # events into the phase until first correct prediction
            "pipeline_ms_to_first_detection": None if first is None else float(sum(r["prediction_ms"] for r in rs[:first + 1])),
        })
    return {
        "run_id": run["id"], "config": run["config"], "total_events": len(run["events"]), "processed": len(res),
        "done": len(res) >= len(run["events"]),
        "accuracy_vs_expected": (sum(r["correct"] for r in res) / len(res)) if res else None,
        "alerts_created": sum(1 for r in res if r["alert_id"]), "max_risk": max((r["risk_score"] for r in res), default=0.0),
        "mean_prediction_ms": float(np.mean([r["prediction_ms"] for r in res])) if res else None,
        "phases": phases, "expected_timeline": [{"index": e["index"], "phase": e["phase"], "expected_class": e["expected_class"]} for e in run["events"]],
        "notice": "SIMULATED: synthetic feature vectors scored by the real federated pipeline; no traffic was generated.",
    }


def _get(run_id: str) -> Dict:
    run = _runs.get(run_id)
    if run is None:
        raise HTTPException(status_code=404, detail="Scenario run not found (runs are kept in memory)")
    return run


@router.post("/runs")
def create_run(req: RunRequest):
    eng = state.require_engine()
    if req.strategy not in aggregation.STRATEGIES:
        raise HTTPException(status_code=400, detail="unknown strategy")
    try:
        events = scenarios.generate(req.scenario, req.intensity, req.profile, req.seed, eng.features)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    run = {"id": uuid.uuid4().hex[:10], "config": req.model_dump(), "events": events, "results": [],
           "created": time.time(), "lock": threading.Lock()}
    with _lock:
        if len(_runs) >= MAX_RUNS:
            del _runs[min(_runs, key=lambda k: _runs[k]["created"])]
        _runs[run["id"]] = run
    return _summary(run)


@router.post("/runs/{run_id}/step")
def step(run_id: str, req: StepRequest):
    eng = state.require_engine()
    run = _get(run_id)
    new = []
    with run["lock"]:
        for _ in range(req.count):
            i = len(run["results"])
            if i >= len(run["events"]):
                break
            ev = run["events"][i]
            X = pd.DataFrame([ev["features"]], columns=eng.features)
            pred = eng.score_event(
                X, "scenario_lab", flow_key=f"scenario:{run_id}:event{i}",
                source_id=f"scenario:{run_id}:{ev['synthetic_source']}",  # source scoped to this run
                flow_info=f"[SYNTHETIC SCENARIO] {run['config']['scenario']} / {ev['phase']} event {i} from {ev['synthetic_source']}",
                session_id=f"scenario:{run_id}", explain="none", record_alert=run["config"]["record_alerts"],
                strategy=run["config"]["strategy"])
            alert = pred["alert"]
            r = alert["risk"] if alert else risk.score(pred["predicted_class"], pred["confidence"],
                                                         pred["aggregation"]["client_agreement"])
            res = {
                "index": i, "phase": ev["phase"], "expected_class": ev["expected_class"],
                "synthetic_source": ev["synthetic_source"], "reference_row": ev["reference_row"],
                "predicted_class": pred["predicted_class"], "confidence": pred["confidence"],
                "correct": pred["predicted_class"] == ev["expected_class"],
                "class_probabilities": pred["class_probabilities"],
                "client_predictions": pred["client_predictions"],
                "client_agreement": pred["aggregation"]["client_agreement"],
                "dissenting_clients": pred["aggregation"]["dissenting_clients"],
                "mean_js_divergence": pred["aggregation"]["mean_js_divergence"],
                "prediction_ms": pred["timing_ms"]["prediction"],
                "risk_score": alert["risk_score"] if alert else r["score"],
                "severity": alert["severity"] if alert else r["severity"],
                "alert_id": alert["id"] if alert else None,
                "risk_components": r["components"],
                "feature_values": pred["feature_values"],
                "explanation": None,
            }
            run["results"].append(res)
            new.append(res)
    return {"new_events": new, "summary": _summary(run)}


@router.get("/runs/{run_id}")
def get_run(run_id: str):
    run = _get(run_id)
    return {"summary": _summary(run), "events": run["results"]}


@router.post("/runs/{run_id}/events/{index}/explain")
def explain_event(run_id: str, index: int):
    """On-demand ensemble explanation for one processed scenario event."""
    eng = state.require_engine()
    run = _get(run_id)
    if not 0 <= index < len(run["results"]):
        raise HTTPException(status_code=404, detail="Event not processed yet")
    res = run["results"][index]
    if res["explanation"] is None:
        X = pd.DataFrame([run["events"][index]["features"]], columns=eng.features)
        t = time.perf_counter()
        e = eng.explain(X, run["config"]["strategy"], None, eng.classes.index(res["predicted_class"]))
        e["explanation_ms"] = (time.perf_counter() - t) * 1000
        res["explanation"] = e
    return res["explanation"]


@router.delete("/runs/{run_id}")
def delete_run(run_id: str):
    with _lock:
        _runs.pop(run_id, None)
    return {"deleted": run_id}
