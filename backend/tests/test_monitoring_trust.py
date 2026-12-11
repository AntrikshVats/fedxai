"""Monitoring ingestion, simulated replay, CSV analysis, Trust Center and research endpoints."""

import io
import time

from conftest import REFERENCE_SAMPLES


def test_live_events_feed_session_and_alerts(client):
    r = client.post("/api/monitoring/events", json={
        "interface": "lo0", "mode": "live", "packets_seen": 42,
        "flows": [{"features": REFERENCE_SAMPLES["DDoS"], "flow_info": "10.0.0.1 -> 10.0.0.2", "flow_key": "k1"},
                  {"features": REFERENCE_SAMPLES["Normal Traffic"], "flow_info": "a -> b", "flow_key": "k2"}]})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["simulated"] is False
    assert [x["predicted_class"] for x in body["results"]] == ["DDoS", "Normal Traffic"]
    assert body["results"][0]["alert_id"] is not None and body["results"][1]["alert_id"] is None
    st = client.get(f"/api/monitoring/status?session_id={body['session_id']}").json()
    assert st["packet_count"] == 42 and st["event_count"] == 2 and st["threat_count"] == 1
    assert st["agent_connected"] is True
    preds = client.get(f"/api/monitoring/predictions?session_id={body['session_id']}").json()["predictions"]
    assert len(preds) == 2 and preds[0]["simulated"] is False


def test_scripted_demo_is_flagged_simulated(client):
    r = client.post("/api/monitoring/events", json={"mode": "scripted_demo", "flows": [
        {"features": REFERENCE_SAMPLES["Port Scanning"], "flow_info": "[SCRIPTED DEMO] template"}]}).json()
    assert r["simulated"] is True
    alert = client.get(f"/api/alerts/{r['results'][0]['alert_id']}").json()
    assert alert["simulated"] is True and alert["source"] == "scripted_demo"


def test_replay_is_simulated_and_uses_real_pipeline(client):
    r = client.post("/api/monitoring/replay/start", json={"dataset": "attack_examples", "rate_per_s": 20,
                                                          "limit": 6}).json()
    assert r["simulated"] is True and "SIMULATED" in r["notice"]
    sid = r["session_id"]
    for _ in range(100):
        st = client.get(f"/api/monitoring/status?session_id={sid}").json()
        if not st["is_active"]:
            break
        time.sleep(0.2)
    assert st["event_count"] == 6
    assert st["replay"]["observed_accuracy"] == 1.0  # attack_examples are all classified correctly (baseline)
    preds = client.get(f"/api/monitoring/predictions?session_id={sid}&limit=10").json()["predictions"]
    assert all(p["simulated"] for p in preds)
    assert all("SIMULATED" in p["flow_info"] for p in preds)


def test_csv_analysis(client):
    with open(__import__("core.datasets", fromlist=["x"]).DATASETS["attack_examples"]["path"], "rb") as f:
        data = f.read()
    r = client.post("/api/monitoring/csv", files={"file": ("ex.csv", data, "text/csv")}).json()
    assert r["rows_scored"] == 40 and r["evaluation"]["accuracy"] == 1.0
    bad = client.post("/api/monitoring/csv", files={"file": ("x.csv", b"a,b\n1,2\n", "text/csv")})
    assert bad.status_code == 400


def test_trust_consensus_and_strategy_comparison(client):
    r = client.post("/api/trust/consensus", json={"values": REFERENCE_SAMPLES["DoS"], "active_clients": [0, 1, 2]}).json()
    assert r["predicted_class"] == "DoS"
    assert set(r["strategy_comparison"]) == {"weighted", "uniform", "median", "trimmed_mean"}
    assert r["aggregation"]["active_clients"] == [0, 1, 2]
    assert len(r["explanation"]["client_level"]["clients"]) == 8
    assert "no alert" in r["mode"]


def test_trust_what_if(client):
    base = REFERENCE_SAMPLES["Normal Traffic"]
    mod = list(base); mod[3] = 235.0  # Init_Win_bytes_backward
    r = client.post("/api/trust/what-if", json={"baseline": base, "modified": mod}).json()
    assert r["changed_features"] == ["Init_Win_bytes_backward"]
    assert abs(sum(r["probability_delta"].values())) < 1e-6
    assert "SIMULATION" in r["mode"]


def test_trust_clients_health(client):
    r = client.get("/api/trust/clients").json()
    assert len(r["clients"]) == 8
    c = r["clients"][0]
    assert c["integrity_checks_passed"] is True
    assert set(c["evidence"]) == {"attack_examples", "local_dataset"}
    assert "trust score" in r["note"]


def test_research_endpoints(client):
    files = client.get("/api/research/files").json()["files"]
    names = {f["name"] for f in files}
    if "summary.json" in names:
        s = client.get("/api/research/summary").json()
        assert "heterogeneity" in s["summary"]
        assert client.get("/api/research/files/heterogeneity.csv").status_code == 200
    assert client.get("/api/research/files/..%2Fconfig.py").status_code == 404
    assert client.get("/api/system/info").json()["models"]["validation_passed"] is True
