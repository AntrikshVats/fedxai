"""Risk scoring, MITRE mapping and the full incident lifecycle."""

import pytest

from conftest import REFERENCE_SAMPLES
from core import mitre, risk


def test_risk_score_policy():
    r = risk.score("DDoS", 1.0)
    assert r["score"] == 70.0 and r["severity"] == "high"          # one detection is never critical
    assert risk.score("Normal Traffic", 0.99)["score"] == 0.0
    assert risk.score("Port Scanning", 0.9)["severity"] == "medium"
    assert risk.score("DoS", 0.5, 0.5)["needs_review"] is True
    many = risk.recurrence([(0, "same_flow")] * 1000)
    assert many["points"] <= risk.RECURRENCE_MAX_POINTS                  # bounded
    assert risk.score("DoS", 1.0, rec=many)["score"] <= 65 + risk.RECURRENCE_MAX_POINTS


def test_mitre_mappings_have_evidence():
    assert mitre.mapping_for("Normal Traffic") == []
    m = mitre.mapping_for("Port Scanning", ["Total_Fwd_Packets", "Flow_IAT_Max"])[0]
    assert m["technique_id"] == "T1046"
    assert m["observed_evidence"] == ["Total_Fwd_Packets"]
    assert mitre.mapping_for("DDoS")[0]["technique_id"] == "T1498"
    assert mitre.mapping_for("DoS")[0]["technique_id"] == "T1499"


def _alert(client, label="DDoS"):
    body = client.post("/api/predict", json={"values": REFERENCE_SAMPLES[label]}).json()
    assert body["alert"] is not None
    return body["alert"]


def test_normal_prediction_creates_no_alert(client):
    body = client.post("/api/predict", json={"values": REFERENCE_SAMPLES["Normal Traffic"]}).json()
    assert body["alert"] is None


def test_alert_contents(client):
    a = _alert(client, "Port Scanning")
    assert a["source"] == "manual" and a["simulated"] is False
    assert a["predicted_class"] == "Port Scanning"
    assert a["mitre"][0]["technique_id"] == "T1046"
    assert a["explanation"]["contributions"]
    assert a["risk"]["policy"].startswith("rule-based")


def test_alert_ack_and_dismiss(client):
    a = _alert(client)
    r = client.post(f"/api/alerts/{a['id']}/acknowledge", json={"actor": "alice"}).json()
    assert r["status"] == "acknowledged" and r["acknowledged_by"] == "alice"
    assert client.post(f"/api/alerts/{a['id']}/dismiss", json={"actor": "alice"}).status_code == 400
    r = client.post(f"/api/alerts/{a['id']}/dismiss", json={"actor": "alice", "reason": "test"}).json()
    assert r["status"] == "dismissed"
    assert client.post("/api/alerts/999999/acknowledge", json={"actor": "x"}).status_code == 404


def test_incident_lifecycle(client):
    a1, a2 = _alert(client, "DDoS"), _alert(client, "Port Scanning")
    inc = client.post("/api/incidents", json={"title": "Flood + scan", "alert_ids": [a1["id"], a2["id"]],
                                              "actor": "alice", "assignee": "bob"}).json()
    iid = inc["id"]
    order = ["low", "medium", "high", "critical"]
    assert inc["status"] == "open"
    assert inc["severity"] == max((a1["severity"], a2["severity"]), key=order.index)  # worst linked alert
    assert {a["status"] for a in inc["alerts"]} == {"escalated"}
    assert {m["technique_id"] for m in inc["mitre"]} == {"T1498", "T1046"}
    assert all(a["status"] == "proposed" for a in inc["actions"])
    assert "Recommendations only" in inc["automation_policy"]

    # invalid transition
    assert client.patch(f"/api/incidents/{iid}", json={"status": "contained"}).status_code == 409
    assert client.patch(f"/api/incidents/{iid}", json={"status": "investigating", "actor": "bob"}).json()["status"] == "investigating"

    inc = client.post(f"/api/incidents/{iid}/notes", json={"author": "bob", "body": "Source is external."}).json()
    assert inc["notes"][-1]["body"] == "Source is external."

    act = inc["actions"][0]["id"]
    assert client.post(f"/api/incidents/{iid}/actions/{act}", json={"decision": "complete"}).status_code == 409
    inc = client.post(f"/api/incidents/{iid}/actions/{act}", json={"decision": "approve", "actor": "lead"}).json()
    assert next(a for a in inc["actions"] if a["id"] == act)["status"] == "approved"
    inc = client.post(f"/api/incidents/{iid}/actions/{act}", json={"decision": "complete", "actor": "bob"}).json()
    assert next(a for a in inc["actions"] if a["id"] == act)["status"] == "completed"

    assert client.patch(f"/api/incidents/{iid}", json={"status": "contained"}).json()["status"] == "contained"
    # resolution required
    assert client.patch(f"/api/incidents/{iid}", json={"status": "resolved"}).status_code == 409
    inc = client.patch(f"/api/incidents/{iid}", json={"status": "resolved", "resolution": "Blocked at edge by NetOps"}).json()
    assert inc["status"] == "resolved" and inc["resolved_at"]
    inc = client.patch(f"/api/incidents/{iid}", json={"status": "closed"}).json()
    assert inc["status"] == "closed"

    actions = [x["action"] for x in inc["audit"]]
    assert "created" in actions and any(a.startswith("action:") for a in actions)
    assert any(x.get("detail", {}) and x["detail"].get("executed_by_system") is False
               for x in inc["audit"] if x["action"].startswith("action:"))


def test_overview_counts(client):
    ov = client.get("/api/soc/overview").json()
    assert ov["alerts_total"] >= 1
    assert "timeline_per_minute" in ov and "top_open_alerts" in ov
    assert client.get("/api/soc/policy").json()["automation_policy"]
    assert client.get("/api/mitre/mappings").status_code == 200


def test_alert_filters(client):
    r = client.get("/api/alerts?predicted_class=DDoS&simulated=false").json()
    assert all(a["predicted_class"] == "DDoS" and not a["simulated"] for a in r["items"])
