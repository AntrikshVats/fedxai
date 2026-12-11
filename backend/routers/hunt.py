"""Threat Hunting & Forensics: investigation view and report export built only from stored records."""

import csv
import io
import json
from typing import Optional

from fastapi import APIRouter, HTTPException
from fastapi.responses import Response

import state
from core import incidents

router = APIRouter(prefix="/api/hunt", tags=["hunt"])

CSV_FIELDS = ["id", "created_at", "source", "simulated", "predicted_class", "confidence", "risk_score", "severity",
              "status", "client_agreement", "needs_review", "incident_id", "flow_info", "session_id"]


def _cell(v):
    """Neutralise spreadsheet formula injection: text cells starting with = + - @ (or tab/CR) are
    prefixed with a quote. Numbers are written unchanged."""
    if isinstance(v, str) and v[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + v
    return v


def _row(*vals):
    return [_cell(v) for v in vals]


def _store():
    return state.require_engine().store


def _investigation(alert_id: int) -> dict:
    st = _store()
    try:
        a = st.get_alert(alert_id)
    except incidents.NotFound:
        raise HTTPException(status_code=404, detail=f"alert {alert_id} not found")
    inc = st.get_incident(a["incident_id"]) if a.get("incident_id") else None
    related = []
    if a.get("session_id"):
        related = [x for x in st.list_alerts(limit=25, q=a["session_id"])["items"] if x["id"] != alert_id][:20]
    return {
        "alert": a,
        "incident": inc,
        "alert_audit": list(reversed(st.audit_log("alert", alert_id))),
        "related_alerts": [{k: x[k] for k in ("id", "created_at", "predicted_class", "severity", "risk_score", "status")}
                           for x in related],
        "provenance": {"source": a["source"], "simulated": a["simulated"],
                       "note": "All fields are read from the SOC database; nothing is regenerated except an "
                               "explicitly requested on-demand explanation."},
    }


@router.get("/investigation/{alert_id}")
def investigation(alert_id: int):
    return _investigation(alert_id)


@router.get("/report/{alert_id}")
def report(alert_id: int, format: str = "json"):
    inv = _investigation(alert_id)
    a = inv["alert"]
    if format == "json":
        return Response(json.dumps(inv, indent=2, default=str), media_type="application/json",
                        headers={"Content-Disposition": f'attachment; filename="investigation_alert_{alert_id}.json"'})
    if format == "csv":
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(_row("section", "key", "value"))
        for k in CSV_FIELDS:
            w.writerow(_row("alert", k, a.get(k)))
        for f, v in (a.get("features") or {}).items():
            w.writerow(_row("feature", f, v))
        for c, p in (a.get("probabilities") or {}).items():
            w.writerow(_row("probability", c, p))
        for c in ((a.get("explanation") or {}).get("contributions") or []):
            w.writerow(_row("shap_contribution", c["feature"], c["shap_value"]))
        for m in a.get("mitre") or []:
            w.writerow(_row("mitre", m.get("sub_technique_id") or m["technique_id"], m.get("sub_technique") or m["technique"]))
        for c in ((a.get("aggregation") or {}).get("dissenting_clients") or []):
            w.writerow(_row("dissenting_client", c, ""))
        if inv["incident"]:
            w.writerow(_row("incident", "id", inv["incident"]["id"]))
            w.writerow(_row("incident", "status", inv["incident"]["status"]))
            for n in inv["incident"]["notes"]:
                w.writerow(_row("note", f"{n['author']} @ {n['created_at']}", n["body"]))
        for x in inv["alert_audit"] + (inv["incident"]["audit"] if inv["incident"] else []):
            w.writerow(_row("audit", f"{x['created_at']} {x['actor']}", x["action"]))
        return Response(buf.getvalue(), media_type="text/csv",
                        headers={"Content-Disposition": f'attachment; filename="investigation_alert_{alert_id}.csv"'})
    raise HTTPException(status_code=400, detail="format must be json or csv")


@router.get("/export")
def export(predicted_class: Optional[str] = None, severity: Optional[str] = None, simulated: Optional[bool] = None,
           min_confidence: Optional[float] = None, max_confidence: Optional[float] = None,
           since: Optional[str] = None, until: Optional[str] = None, q: Optional[str] = None, status: Optional[str] = None):
    """CSV export of a hunt query (max 5000 rows)."""
    res = _store().list_alerts(status, severity, predicted_class, None, simulated, None, 5000, 0,
                               min_confidence, max_confidence, None, since, until, q)
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=CSV_FIELDS, extrasaction="ignore")
    w.writeheader()
    for a in res["items"]:
        w.writerow({k: _cell(a.get(k)) for k in CSV_FIELDS})
    return Response(buf.getvalue(), media_type="text/csv",
                    headers={"Content-Disposition": 'attachment; filename="hunt_export.csv"'})
