"""Security, persistence and presentation guarantees for the final stabilisation."""
import csv
import io
import sqlite3

import pytest

from conftest import REFERENCE_SAMPLES
from core import incidents


def test_csv_exports_neutralise_formula_injection(client):
    evil = "=HYPERLINK(\"http://example.invalid\",\"x\")"
    r = client.post("/api/monitoring/events", json={"mode": "live", "interface": "csvtest", "explain": "none", "flows": [
        {"features": REFERENCE_SAMPLES["DDoS"], "flow_info": evil, "flow_key": "csv-inj", "source_ip": "10.3.3.3"}]}).json()
    aid = r["results"][0]["alert_id"]
    rows = list(csv.reader(io.StringIO(client.get(f"/api/hunt/report/{aid}?format=csv").text)))
    flow = next(v for s, k, v in rows if s == "alert" and k == "flow_info")
    assert flow.startswith("'=")
    neg = next(v for s, k, v in rows if s == "feature" and k == "Init_Win_bytes_backward")
    assert not neg.startswith("'")                      # numbers are not altered
    exp = list(csv.DictReader(io.StringIO(client.get("/api/hunt/export?q=csv-inj").text)))
    assert exp and all(not row["flow_info"].startswith("=") for row in exp)


def test_hunt_export_is_scoped_to_whitelisted_fields(client):
    header = client.get("/api/hunt/export").text.splitlines()[0].split(",")
    assert "features" not in header and "explanation" not in header and "id" in header


def test_cors_limited_to_local_ui(client):
    ok = client.options("/api/health", headers={"Origin": "http://127.0.0.1:5173", "Access-Control-Request-Method": "GET"})
    bad = client.options("/api/health", headers={"Origin": "http://evil.example", "Access-Control-Request-Method": "GET"})
    assert ok.headers.get("access-control-allow-origin") == "http://127.0.0.1:5173"
    assert "access-control-allow-origin" not in bad.headers
    sec = client.get("/api/system/info").json()["security"]
    assert sec["authentication"].startswith("none")


def test_failed_transaction_rolls_back(tmp_path):
    st = incidents.Store(str(tmp_path / "t.db"))
    with pytest.raises(sqlite3.IntegrityError):
        with st._conn() as c:
            c.execute("INSERT INTO incidents(title, created_at, updated_at, status, severity) VALUES ('x','t','t','open','low')")
            c.execute("INSERT INTO incidents(title) VALUES (NULL)")  # NOT NULL violation
    assert st.list_incidents() == []


def test_incident_with_unknown_alert_creates_nothing(client):
    before = len(client.get("/api/incidents").json()["items"])
    assert client.post("/api/incidents", json={"title": "bad", "alert_ids": [99999999]}).status_code == 404
    assert len(client.get("/api/incidents").json()["items"]) == before


def test_store_persists_across_instances(tmp_path):
    p = str(tmp_path / "p.db")
    a = incidents.Store(p).create_alert({"source": "manual", "predicted_class": "DoS", "confidence": 0.9,
                                         "risk_score": 58.5, "severity": "medium"})
    assert incidents.Store(p).get_alert(a["id"])["risk_score"] == 58.5


def test_observatory_reports_sample_and_method(client):
    r = client.get("/api/observatory/drift?inputs=genuine").json()
    assert {"in_analysis", "recent_genuine", "recent_simulated"} <= set(r["observation_counts"])
    assert r["sample_size"]["minimum"] == 20 and r["sample_size"]["status"] in ("insufficient", "low", "adequate")
    assert "Kolmogorov" in r["methodology"]["feature_drift"]
    assert r["reference"]["n_rows"] == 40


def test_composed_scenario_is_labelled(client):
    cat = client.get("/api/scenarios").json()
    ms = next(s for s in cat["scenarios"] if s["id"] == "multi_stage")
    assert ms["composed"] is True and "no 'multi-stage' class" in cat["composed_note"]
    assert {p["expected_class"] for s in cat["scenarios"] for p in s["phases"]} <= {"DDoS", "DoS", "Normal Traffic", "Port Scanning"}


def test_overview_event_counts(client):
    ev = client.get("/api/soc/overview").json()["events"]
    assert ev["total"] == ev["simulated"] + ev["genuine"] and ev["total"] > 0
