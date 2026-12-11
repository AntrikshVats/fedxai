"""Regression tests: replay risk recurrence, on-demand explanations, Scenario Lab, Threat Hunting, Observatory."""
import time

import pytest

from conftest import REFERENCE_SAMPLES
from core import scenarios


def _wait_replay(client, sid):
    for _ in range(200):
        st = client.get(f"/api/monitoring/status?session_id={sid}").json()
        if not st["is_active"]:
            return st
        time.sleep(0.1)
    raise AssertionError("replay did not finish")


def test_replay_rows_do_not_inflate_each_others_risk(client):
    r = client.post("/api/monitoring/replay/start", json={"dataset": "attack_examples", "rate_per_s": 20,
                                                          "limit": 40, "shuffle": False}).json()
    assert r["explain"] == "none"
    _wait_replay(client, r["session_id"])
    alerts = [a for a in client.get("/api/alerts?limit=500&source=replay").json()["items"] if a["session_id"] == r["session_id"]]
    assert len(alerts) == 30  # 30 attack rows, 10 normal rows create no alert
    assert len({a["flow_key"] for a in alerts}) == 30
    # unrelated rows (own flow key, no source identity) never inflate each other
    assert all(a["risk"]["components"]["prior_same_source"] == 0 for a in alerts)
    assert max(a["risk_score"] for a in alerts) <= 70.0 + 15.0
    assert {a["explanation_status"] for a in alerts} == {"on_demand"}
    assert all(a["explanation"] is None for a in alerts)


def test_on_demand_alert_explanation_is_real_and_audited(client):
    r = client.post("/api/monitoring/replay/start", json={"dataset": "attack_examples", "rate_per_s": 20, "limit": 3,
                                                          "shuffle": True, "seed": 1}).json()
    _wait_replay(client, r["session_id"])
    a = next(x for x in client.get("/api/alerts?limit=500&source=replay").json()["items"] if x["session_id"] == r["session_id"])
    e = client.post(f"/api/alerts/{a['id']}/explain", json={"actor": "carol"}).json()
    assert e["explanation_status"] == "computed"
    ex = e["explanation"]
    assert abs(ex["base_value"] + sum(c["shap_value"] for c in ex["contributions"]) - a["confidence"]) < 1e-6
    assert "observed_evidence" in e["mitre"][0]
    assert e["timing"]["explanation_ms"] > 0
    assert any(x["action"] == "explanation_computed" and x["actor"] == "carol" for x in client.get(f"/api/audit?entity_type=alert&entity_id={a['id']}").json()["items"])


def test_scenario_generation_is_deterministic_and_labelled(bundle):
    a = scenarios.generate("multi_stage", "high", 2, 11, bundle.features)
    b = scenarios.generate("multi_stage", "high", 2, 11, bundle.features)
    assert a == b
    assert [e["expected_class"] for e in a][:3] == ["Normal Traffic"] * 3
    assert all(e["synthetic_source"].startswith("198.18.") for e in a)
    idx = bundle.features.index("Init_Win_bytes_backward")
    ref = scenarios.datasets.load("attack_examples", bundle.features).X.values
    assert all(e["features"][idx] == ref[e["reference_row"], idx] for e in a)  # integer fields not jittered


def test_scenario_lab_run_step_explain(client):
    cat = client.get("/api/scenarios").json()
    assert {s["id"] for s in cat["scenarios"]} >= {"ddos_flood", "dos_exhaustion", "port_scan", "normal_baseline"}
    run = client.post("/api/scenarios/runs", json={"scenario": "port_scan", "intensity": "high", "profile": 1}).json()
    rid = run["run_id"]
    assert run["processed"] == 0 and run["total_events"] == 20
    out = client.post(f"/api/scenarios/runs/{rid}/step", json={"count": 8}).json()
    assert len(out["new_events"]) == 8
    ev = out["new_events"][5]
    assert ev["expected_class"] == "Port Scanning" and len(ev["client_predictions"]) == 8
    assert ev["prediction_ms"] > 0
    phases = {p["phase"]: p for p in out["summary"]["phases"]}
    assert phases["baseline"]["processed"] == 4 and phases["scan"]["processed"] == 4
    e = client.post(f"/api/scenarios/runs/{rid}/events/5/explain").json()
    assert abs(e["model_output"] - ev["confidence"]) < 1e-9
    assert client.post(f"/api/scenarios/runs/{rid}/events/19/explain").status_code == 404
    full = client.post(f"/api/scenarios/runs/{rid}/step", json={"count": 50}).json()["summary"]
    assert full["done"] and full["processed"] == 20
    if ev["alert_id"]:
        al = client.get(f"/api/alerts/{ev['alert_id']}").json()
        assert al["simulated"] is True and al["source"] == "scenario_lab"
    assert client.post("/api/scenarios/runs", json={"scenario": "nope"}).status_code == 400


def test_hunt_investigation_and_exports(client):
    v = REFERENCE_SAMPLES["DDoS"]
    a = client.post("/api/predict", json={"values": v}).json()["alert"]
    inc = client.post("/api/incidents", json={"title": "Hunt test", "alert_ids": [a["id"]], "actor": "dan"}).json()
    client.post(f"/api/incidents/{inc['id']}/notes", json={"author": "dan", "body": "forensic note"})
    inv = client.get(f"/api/hunt/investigation/{a['id']}").json()
    assert inv["alert"]["id"] == a["id"] and inv["incident"]["notes"][0]["body"] == "forensic note"
    assert inv["alert"]["features"] and inv["alert"]["explanation"]["contributions"]
    j = client.get(f"/api/hunt/report/{a['id']}?format=json")
    assert j.status_code == 200 and "attachment" in j.headers["content-disposition"]
    c = client.get(f"/api/hunt/report/{a['id']}?format=csv").text
    assert "feature,Flow_IAT_Max" in c and "note," in c and "audit," in c
    assert client.get(f"/api/hunt/report/{a['id']}?format=pdf").status_code == 400
    exp = client.get("/api/hunt/export?predicted_class=DDoS&min_confidence=0.9").text.splitlines()
    assert exp[0].startswith("id,created_at") and len(exp) >= 2
    res = client.get("/api/alerts?min_confidence=0.99&predicted_class=DDoS&has_incident=true").json()
    assert all(x["confidence"] >= 0.99 and x["incident_id"] for x in res["items"])
    assert client.get("/api/hunt/investigation/999999").status_code == 404


def test_observatory_drift(client):
    r = client.get("/api/observatory/drift?reference=attack_examples&window=500").json()
    assert r["sufficient"] is True and r["window"]["n_events"] >= 20
    assert len(r["features"]) == 15
    assert all(f["status"] in ("stable", "moderate", "significant") for f in r["features"])
    assert abs(sum(d["current"] for d in r["prediction_distribution"]) - 1) < 1e-9
    assert len(r["clients"]["availability"]) == 8
    assert r["latency"]["prediction_ms"]["p50"] > 0
    assert "do not show that accuracy has declined" in r["interpretation"]
    assert client.get("/api/observatory/drift?reference=nope").status_code == 400


def test_psi_math():
    import numpy as np
    from core import drift
    rng = np.random.default_rng(0)
    a = rng.normal(0, 1, 2000)
    assert drift.psi(a, rng.normal(0, 1, 2000))["psi"] < 0.05
    assert drift.psi(a, rng.normal(2, 1, 2000))["psi"] > drift.PSI_SIGNIFICANT
