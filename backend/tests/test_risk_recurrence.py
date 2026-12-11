"""Risk recurrence: bounded, time-decayed, identity-aware (flow vs source vs unrelated)."""
from datetime import datetime, timedelta, timezone

from conftest import REFERENCE_SAMPLES
from core import risk


def _live(client, features, source_ip, key):
    r = client.post("/api/monitoring/events", json={"mode": "live", "interface": "test-risk", "explain": "none",
                    "flows": [{"features": features, "flow_key": key, "source_ip": source_ip, "flow_info": key}]})
    assert r.status_code == 200, r.text
    return client.get(f"/api/alerts/{r.json()['results'][0]['alert_id']}").json()


def test_recurrence_is_bounded_and_decays():
    one = risk.recurrence([(0, "same_flow")])
    old = risk.recurrence([(600, "same_flow")])           # 10 min old, tau = 5 min
    assert 0 < old["points"] < one["points"]
    assert risk.recurrence([(0, "unrelated")])["points"] == 0
    flood = risk.recurrence([(0, "same_flow")] * 10_000)
    assert flood["points"] <= risk.RECURRENCE_MAX_POINTS
    assert risk.recurrence([(0, "same_source")] * 4)["points"] < risk.recurrence([(0, "same_flow")] * 4)["points"]


def test_repeated_identical_flow_raises_risk(client):
    v = [x * 1.0001 for x in REFERENCE_SAMPLES["DoS"]]           # unique to this test
    a = [_live(client, v, None, f"rep-flow-{i}") for i in range(4)]
    assert [x["risk"]["components"]["prior_same_flow"] for x in a] == [0, 1, 2, 3]
    scores = [x["risk_score"] for x in a]
    assert scores == sorted(scores) and scores[-1] > scores[0]
    assert scores[-1] < 65 + risk.RECURRENCE_MAX_POINTS


def test_different_flows_from_same_source_count_less(client):
    base = REFERENCE_SAMPLES["DoS"]
    a = [_live(client, [x * (1 + 0.001 * (i + 2)) for x in base], "10.9.9.9", f"src-flow-{i}") for i in range(3)]
    assert [x["risk"]["components"]["prior_same_source"] for x in a] == [0, 1, 2]
    assert all(x["risk"]["components"]["prior_same_flow"] == 0 for x in a)
    assert a[2]["risk"]["components"]["recurrence_points"] < risk.recurrence([(0, "same_flow")] * 2)["points"] + 1e-9


def test_unrelated_sources_do_not_inflate(client):
    base = REFERENCE_SAMPLES["DoS"]
    a = [_live(client, [x * (1 + 0.0001 * (i + 50)) for x in base], f"10.7.0.{i}", f"unrel-{i}") for i in range(4)]
    assert all(x["risk"]["components"]["recurrence_points"] == 0 for x in a)
    assert len({x["risk_score"] for x in a}) <= 2  # identical except confidence rounding


def test_high_frequency_simulated_attack_is_not_all_critical(client):
    run = client.post("/api/scenarios/runs", json={"scenario": "ddos_flood", "intensity": "high"}).json()
    out = client.post(f"/api/scenarios/runs/{run['run_id']}/step", json={"count": 20}).json()
    flood = [e for e in out["new_events"] if e["phase"] == "flood"]
    assert len(flood) == 12
    assert flood[0]["risk_components"]["recurrence_points"] == 0
    assert all(e["severity"] != "critical" for e in flood)
    assert all(e["risk_score"] <= 70.0 + risk.RECURRENCE_MAX_POINTS for e in flood)
    # recurrence is from the same synthetic source (scoped to this run), never from other runs
    assert flood[-1]["risk_components"]["prior_same_source"] == 11
    run2 = client.post("/api/scenarios/runs", json={"scenario": "ddos_flood", "intensity": "high"}).json()
    e2 = client.post(f"/api/scenarios/runs/{run2['run_id']}/step", json={"count": 5}).json()["new_events"][4]
    assert e2["risk_components"]["prior_same_source"] == 0


def test_store_recurrence_window_and_decay(client):
    import state
    store = state.engine.store
    t = datetime.now(timezone.utc)
    common = {"source": "live", "simulated": False, "predicted_class": "DDoS", "confidence": 1.0, "client_agreement": 1.0,
              "risk_score": 70, "severity": "high", "flow_fingerprint": "decay-fp", "source_id": "decay-src"}
    store.create_alert({**common, "created_at": (t - timedelta(minutes=10)).isoformat(timespec="milliseconds")})
    store.create_alert({**common, "created_at": (t - timedelta(minutes=45)).isoformat(timespec="milliseconds")})  # outside window
    priors = store.recent_related("DDoS", "decay-fp", None, None, risk.RECURRENCE_WINDOW_MIN)
    assert len(priors) == 1 and 590 < priors[0][0] < 610 and priors[0][1] == "same_flow"
    rec = risk.recurrence(priors)
    assert rec["decayed_weight"] < 0.2  # exp(-600/300) ~ 0.135
