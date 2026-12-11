"""SOC API: alerts, incidents, notes, human-approved response actions, audit, MITRE."""

from typing import List, Optional

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

import state
from core import incidents, mitre, risk

router = APIRouter(prefix="/api", tags=["soc"])


def _store():
    return state.require_engine().store


def _handle(fn, *a, **kw):
    try:
        return fn(*a, **kw)
    except incidents.NotFound as e:
        raise HTTPException(status_code=404, detail=f"Not found: {e}")
    except incidents.InvalidTransition as e:
        raise HTTPException(status_code=409, detail=str(e))


class ActorBody(BaseModel):
    actor: str = Field("analyst", min_length=1, max_length=80)
    reason: Optional[str] = None


class IncidentCreate(BaseModel):
    title: str = Field(..., min_length=3, max_length=200)
    alert_ids: List[int] = Field(..., min_length=1)
    severity: Optional[str] = None
    assignee: Optional[str] = None
    summary: Optional[str] = None
    actor: str = "analyst"


class IncidentUpdate(BaseModel):
    actor: str = "analyst"
    status: Optional[str] = None
    assignee: Optional[str] = None
    severity: Optional[str] = None
    resolution: Optional[str] = None
    summary: Optional[str] = None


class NoteBody(BaseModel):
    author: str = Field("analyst", min_length=1, max_length=80)
    body: str = Field(..., min_length=1, max_length=5000)


class ActionDecision(BaseModel):
    decision: str
    actor: str = "analyst"
    note: Optional[str] = None


@router.get("/alerts")
def list_alerts(status: Optional[str] = None, severity: Optional[str] = None, predicted_class: Optional[str] = None,
                source: Optional[str] = None, simulated: Optional[bool] = None, limit: int = 100, offset: int = 0,
                min_confidence: Optional[float] = None, max_confidence: Optional[float] = None,
                min_risk: Optional[float] = None, since: Optional[str] = None, until: Optional[str] = None,
                q: Optional[str] = None, has_incident: Optional[bool] = None):
    return _store().list_alerts(status, severity, predicted_class, source, simulated, None,
                                max(1, min(limit, 1000)), max(0, offset), min_confidence, max_confidence,
                                min_risk, since, until, q, has_incident)


@router.post("/alerts/{alert_id}/explain")
def explain_alert(alert_id: int, body: ActorBody):
    """Compute the ensemble explanation of a stored alert on demand (stored, audited)."""
    eng = state.require_engine()
    try:
        return _handle(eng.explain_alert, alert_id, body.actor)
    except RuntimeError as e:
        raise HTTPException(status_code=409, detail=str(e))


@router.get("/alerts/{alert_id}")
def get_alert(alert_id: int):
    return _handle(_store().get_alert, alert_id)


@router.post("/alerts/{alert_id}/acknowledge")
def acknowledge_alert(alert_id: int, body: ActorBody):
    return _handle(_store().set_alert_status, alert_id, "acknowledged", body.actor, body.reason)


@router.post("/alerts/{alert_id}/dismiss")
def dismiss_alert(alert_id: int, body: ActorBody):
    if not body.reason:
        raise HTTPException(status_code=400, detail="A reason is required to dismiss an alert")
    return _handle(_store().set_alert_status, alert_id, "dismissed", body.actor, body.reason)


@router.post("/alerts/{alert_id}/reopen")
def reopen_alert(alert_id: int, body: ActorBody):
    return _handle(_store().set_alert_status, alert_id, "new", body.actor, body.reason)


@router.post("/incidents")
def create_incident(body: IncidentCreate):
    return _handle(_store().create_incident, body.title, body.alert_ids, body.actor, body.severity,
                   body.assignee, body.summary)


@router.get("/incidents")
def list_incidents(status: Optional[str] = None, severity: Optional[str] = None):
    return {"items": _store().list_incidents(status, severity)}


@router.get("/incidents/{incident_id}")
def get_incident(incident_id: int):
    return _handle(_store().get_incident, incident_id)


@router.patch("/incidents/{incident_id}")
def update_incident(incident_id: int, body: IncidentUpdate):
    return _handle(_store().update_incident, incident_id, body.actor, body.status, body.assignee,
                   body.severity, body.resolution, body.summary)


@router.post("/incidents/{incident_id}/notes")
def add_note(incident_id: int, body: NoteBody):
    return _handle(_store().add_note, incident_id, body.author, body.body)


@router.post("/incidents/{incident_id}/actions/{action_id}")
def decide_action(incident_id: int, action_id: int, body: ActionDecision):
    return _handle(_store().decide_action, incident_id, action_id, body.decision, body.actor, body.note)


@router.get("/audit")
def audit(entity_type: Optional[str] = None, entity_id: Optional[int] = None, limit: int = 200):
    return {"items": _store().audit_log(entity_type, entity_id, max(1, min(limit, 1000)))}


@router.get("/soc/overview")
def soc_overview(hours: int = 24):
    st = _store()
    out = st.overview(max(1, min(hours, 24 * 30)))
    out["events"] = st.event_counts()
    return out


@router.get("/soc/policy")
def soc_policy():
    return {
        "risk": {"class_severity": risk.CLASS_SEVERITY, "bands": risk.BANDS,
                 "recurrence": {"max_points": risk.RECURRENCE_MAX_POINTS, "scale": risk.RECURRENCE_SCALE,
                                "tau_seconds": risk.RECURRENCE_TAU_S, "window_minutes": risk.RECURRENCE_WINDOW_MIN,
                                "relation_weights": risk.RELATION_WEIGHTS},
                 "review_thresholds": {"confidence": risk.CONFIDENCE_REVIEW, "agreement": risk.AGREEMENT_REVIEW},
                 "description": risk.__doc__},
        "incident_statuses": incidents.INCIDENT_STATUSES,
        "incident_transitions": {k: sorted(v) for k, v in incidents.INCIDENT_TRANSITIONS.items()},
        "alert_statuses": incidents.ALERT_STATUSES,
        "automation_policy": mitre.AUTOMATION_POLICY,
    }


@router.get("/mitre/mappings")
def mitre_mappings():
    return {"mappings": mitre.MITRE_MAPPINGS, "playbooks": mitre.PLAYBOOKS,
            "note": "Class-level mappings: the detector predicts a traffic class, not an adversary procedure.",
            "automation_policy": mitre.AUTOMATION_POLICY}
