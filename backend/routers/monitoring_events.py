"""
Monitoring event ingestion.

* POST /api/monitoring/events        flows from network_agent/sniffer.py (live capture) or its
                                     explicitly flagged scripted demo mode
* POST /api/monitoring/replay/start  SIMULATED replay of a stored dataset through the real pipeline
* POST /api/monitoring/csv           batch analysis of an analyst-uploaded CSV of flows
"""

import io
from typing import List, Optional

import numpy as np
import pandas as pd
from fastapi import APIRouter, File, HTTPException, UploadFile
from pydantic import BaseModel, Field

import state
from core import aggregation, artifacts, datasets
from core.metrics import classification_metrics
from monitoring_manager import monitoring_manager

router = APIRouter(prefix="/api/monitoring", tags=["monitoring"])
MODE_TO_SOURCE = {"live": "live", "replay": "replay", "scripted_demo": "scripted_demo"}


class FlowEvent(BaseModel):
    features: List[float]
    flow_info: Optional[str] = None
    flow_key: Optional[str] = None
    source_ip: Optional[str] = None   # source address of the flow (recurrence: same-source identity)
    packets: int = 0


class EventBatch(BaseModel):
    flows: List[FlowEvent] = Field(..., min_length=1, max_length=200)
    session_id: Optional[str] = None
    interface: str = "agent"
    mode: str = "live"            # live | scripted_demo
    packets_seen: int = 0         # packets captured since last batch
    explain: str = "threats"      # always | threats | none (on demand)


class ReplayRequest(BaseModel):
    dataset: str = "local_dataset"
    rate_per_s: float = Field(2.0, gt=0, le=20)
    loop: bool = False
    shuffle: bool = True
    seed: int = 7
    limit: Optional[int] = Field(None, ge=1, le=5000)
    explain: str = "none"         # explanations on demand by default (keeps replay throughput high)


def process_flow(session, values, flow_info, flow_key, true_label=None, explain="threats", source_id=None):
    """The real pipeline via Engine.score_event: prediction, optional explanation, alert, event log."""
    eng = state.require_engine()
    X = pd.DataFrame([values], columns=eng.features).astype(float)
    if not np.all(np.isfinite(X.values)):
        raise ValueError("non-finite feature values")
    pred = eng.score_event(X, MODE_TO_SOURCE[session.mode], flow_key=flow_key, flow_info=flow_info,
                           session_id=session.session_id, explain=explain, source_id=source_id)
    alert = pred["alert"]
    session.add_flow(flow_key or f"flow-{session.event_count}", {
        "flow_info": flow_info, "predicted_class": pred["predicted_class"], "confidence": pred["confidence"]})
    return {
        "predicted_class": pred["predicted_class"],
        "confidence": pred["confidence"],
        "client_agreement": pred["aggregation"]["client_agreement"],
        "dissenting_clients": pred["aggregation"]["dissenting_clients"],
        "flow_info": flow_info,
        "flow_key": flow_key,
        "true_label": true_label,
        "alert_id": alert["id"] if alert else None,
        "risk_score": alert["risk_score"] if alert else 0.0,
        "severity": alert["severity"] if alert else "none",
        "prediction_ms": pred["timing_ms"]["prediction"],
        "explanation_ms": pred["timing_ms"].get("explanation"),
        "explanation": "computed" if pred.get("explanation") else "on_demand",
        "top_features": [c["feature"] for c in pred["explanation"]["contributions"][:3]] if pred.get("explanation") else [],
    }


@router.post("/events")
def ingest_events(batch: EventBatch):
    eng = state.require_engine()
    if batch.mode not in ("live", "scripted_demo"):
        raise HTTPException(status_code=400, detail="mode must be 'live' or 'scripted_demo'")
    session = monitoring_manager.get_session(batch.session_id) if batch.session_id else \
        monitoring_manager.get_active_session(mode=batch.mode)
    if session is None:
        session = monitoring_manager.create_session(batch.interface, mode=batch.mode)
        session.start()
    if session.mode != batch.mode:
        raise HTTPException(status_code=409, detail=f"session {session.session_id} is in mode {session.mode}")
    if not session.is_active:
        raise HTTPException(status_code=409, detail=f"session {session.session_id} is stopped")
    session.add_packet(batch.packets_seen)
    results = []
    for f in batch.flows:
        if len(f.features) != len(eng.features):
            raise HTTPException(status_code=400, detail=f"Expected {len(eng.features)} features")
        if batch.explain not in ("always", "threats", "none"):
            raise HTTPException(status_code=400, detail="explain must be always | threats | none")
        key = f.flow_key or f"{batch.mode}:{session.session_id}:{session.event_count}"
        pred = process_flow(session, f.features, f.flow_info, key, explain=batch.explain,
                            source_id=f"{batch.mode}:{f.source_ip}" if f.source_ip else None)
        session.add_prediction(dict(pred))
        results.append(pred)
    return {"session_id": session.session_id, "mode": session.mode, "simulated": session.simulated,
            "results": results}


@router.post("/replay/start")
def start_replay(req: ReplayRequest):
    eng = state.require_engine()
    if req.dataset not in datasets.DATASETS:
        raise HTTPException(status_code=400, detail=f"Unknown dataset. Options: {list(datasets.DATASETS)}")
    data = datasets.load(req.dataset, eng.features)
    order = np.arange(len(data.y))
    if req.shuffle:
        order = np.random.default_rng(req.seed).permutation(order)
    if req.limit:
        order = order[: req.limit]
    rows = [{"values": data.X.iloc[i].tolist(), "label": data.y[i], "row": int(i)} for i in order]
    for s in monitoring_manager.get_all_sessions():
        if s["mode"] == "replay" and s["is_active"]:
            monitoring_manager.stop_session(s["session_id"])
    session = monitoring_manager.create_session(f"replay:{req.dataset}", mode="replay")
    session.start()
    if req.explain not in ("always", "threats", "none"):
        raise HTTPException(status_code=400, detail="explain must be always | threats | none")
    # Each replayed row is an unrelated stored flow: its own flow key, so rows never inflate each
    # other's recurrence-based risk. (A row replayed again in loop mode does count as recurrence.)
    session.run_replay(
        rows,
        lambda r: process_flow(session, r["values"], f"[SIMULATED REPLAY] {req.dataset} row {r['row']}",
                               f"replay:{session.session_id}:{req.dataset}:row{r['row']}", true_label=r["label"],
                               explain=req.explain),
        req.rate_per_s, req.loop)
    return {"session_id": session.session_id, "mode": "replay", "simulated": True, "rows": len(rows),
            "dataset_description": data.description,
            "explain": req.explain,
            "notice": "SIMULATED: stored dataset rows replayed through the real prediction pipeline. "
                      "This is not live network traffic."}


@router.post("/csv")
def analyse_csv(file: UploadFile = File(...), record_alerts: bool = False, label_column: Optional[str] = None):
    """Batch-analyse uploaded flows (CSV with the 15 feature columns, optional label column)."""
    eng = state.require_engine()
    try:
        df = pd.read_csv(io.BytesIO(file.file.read()))
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Could not parse CSV: {e}")
    missing = [f for f in eng.features if f not in df.columns]
    if missing:
        raise HTTPException(status_code=400, detail=f"Missing feature columns: {missing}")
    if len(df) == 0 or len(df) > 20000:
        raise HTTPException(status_code=400, detail="CSV must contain between 1 and 20000 rows")
    X = df[eng.features].apply(pd.to_numeric, errors="coerce")
    bad = ~np.isfinite(X.values).all(axis=1)
    Xv = X[~bad].astype(float)
    P = eng.client_probs(Xv)
    probs = aggregation.aggregate(P, aggregation.DEFAULT_STRATEGY, eng.weights)
    pred_idx = probs.argmax(axis=1)
    agree = (P.argmax(axis=2) == pred_idx[None, :]).mean(axis=0)
    rows = []
    for k, (i, p) in enumerate(zip(np.flatnonzero(~bad), probs)):
        rows.append({"row": int(i), "predicted_class": eng.classes[int(pred_idx[k])],
                     "confidence": float(p.max()), "client_agreement": float(agree[k])})
    out = {
        "rows_total": int(len(df)), "rows_invalid": int(bad.sum()), "rows_scored": len(rows),
        "class_counts": pd.Series([r["predicted_class"] for r in rows]).value_counts().to_dict(),
        "predictions": rows[:2000], "truncated": len(rows) > 2000, "alerts_created": 0,
    }
    lab = label_column or next((c for c in ("Label", "Attack_Type", "label") if c in df.columns), None)
    if lab:
        labels = df.loc[~bad, lab].astype(str).str.strip().map(lambda l: datasets.LOCAL_LABEL_MAP.get(l, l))
        known = labels.isin(eng.classes).values
        if known.any():
            y = np.array([eng.classes.index(l) for l in labels[known]])
            out["evaluation"] = classification_metrics(probs[known], y, eng.classes)
            out["evaluation"]["label_column"] = lab
    if record_alerts:
        session = monitoring_manager.create_session(f"csv:{file.filename}", mode="live")
        session.start()
        n = 0
        for k, i in enumerate(np.flatnonzero(~bad)):
            if eng.classes[int(pred_idx[k])] != artifacts.NORMAL_CLASS:
                pred = eng.predict(Xv.iloc[[k]], explain=True)
                if eng.record_alert(pred, "csv_upload", flow_key=f"csv:{file.filename}",
                                    flow_info=f"CSV {file.filename} row {int(i)}", session_id=session.session_id):
                    n += 1
            if n >= 200:
                break
        session.stop()
        out["alerts_created"] = n
    return out
