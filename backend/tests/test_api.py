"""API integration tests (FastAPI TestClient, in-process)."""

import os

import numpy as np
import pytest

from conftest import REFERENCE_SAMPLES
from core import artifacts


def test_health(client):
    r = client.get("/api/health")
    assert r.status_code == 200
    body = r.json()
    assert body["models_loaded"] is True
    assert body["num_clients"] == 8
    assert body["classes"] == ["DDoS", "DoS", "Normal Traffic", "Port Scanning"]


@pytest.mark.parametrize("label", list(REFERENCE_SAMPLES))
def test_reference_predictions(client, label):
    r = client.post("/api/predict", json={"values": REFERENCE_SAMPLES[label]})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["predicted_class"] == label
    assert abs(sum(body["class_probabilities"].values()) - 1.0) < 1e-6
    assert body["aggregation"]["strategy"] == "weighted"
    assert len(body["client_predictions"]) == 8
    assert "error" not in body["shap_plots"]


@pytest.mark.parametrize("strategy", ["weighted", "uniform", "median", "trimmed_mean"])
def test_predict_with_each_strategy(client, strategy):
    r = client.post("/api/predict", json={"values": REFERENCE_SAMPLES["DoS"], "strategy": strategy})
    assert r.status_code == 200
    assert r.json()["aggregation"]["strategy"] == strategy


def test_predict_with_subset_of_clients(client):
    r = client.post("/api/predict", json={"values": REFERENCE_SAMPLES["DDoS"], "active_clients": [0, 2]})
    assert r.status_code == 200
    agg = r.json()["aggregation"]
    assert agg["active_clients"] == [0, 2]
    assert abs(agg["probability_sum"] - 1.0) < 1e-6


@pytest.mark.parametrize("payload,status", [
    ({"values": [1, 2]}, 400),
    ({"values": REFERENCE_SAMPLES["DoS"], "strategy": "fedavg"}, 400),
    ({"values": REFERENCE_SAMPLES["DoS"], "active_clients": [9]}, 400),
    ({"values": REFERENCE_SAMPLES["DoS"], "active_clients": []}, 400),
])
def test_predict_rejects_bad_input(client, payload, status):
    assert client.post("/api/predict", json=payload).status_code == status


def test_predict_text_and_file(client):
    text = ",".join(str(v) for v in REFERENCE_SAMPLES["Port Scanning"])
    r = client.post("/api/predict/text", json={"text": text})
    assert r.json()["predicted_class"] == "Port Scanning"
    r = client.post("/api/predict/file", files={"file": ("s.txt", text.encode(), "text/plain")})
    assert r.json()["predicted_class"] == "Port Scanning"
    r = client.post("/api/predict/file", files={"file": ("b.bin", b"\xff\xfe\x00", "application/octet-stream")})
    assert r.status_code == 400


def test_weights_validation_and_override_isolation(client):
    original = client.get("/api/models/validation").json()["original_weights"]
    assert client.post("/api/models/weights", json={"weights": [-1] + [1] * 7}).status_code == 400
    assert client.post("/api/models/weights", json={"weights": [0] * 8}).status_code == 400
    assert client.post("/api/models/weights", json={"weights": [1] * 3}).status_code == 400

    r = client.post("/api/models/weights", json={"weights": [2] * 8, "save_to_disk": True})
    assert r.status_code == 200
    assert np.allclose(r.json()["weights"], 0.125)
    # Override written to the isolated runtime dir, never to backend/models
    assert os.path.exists(artifacts.WEIGHTS_OVERRIDE_PATH)
    assert "models" not in os.path.relpath(artifacts.WEIGHTS_OVERRIDE_PATH, artifacts.BACKEND_DIR).split(os.sep)[0]

    r = client.delete("/api/models/weights")
    assert r.status_code == 200
    assert np.allclose(r.json()["weights"], original)
    assert not os.path.exists(artifacts.WEIGHTS_OVERRIDE_PATH)


def test_models_validation_endpoint(client):
    body = client.get("/api/models/validation").json()
    assert body["valid"] is True
    assert "not FedAvg" in body["aggregation_note"]


def test_all_listed_visualizations_exist(client):
    vis = client.get("/api/visualizations").json()["visualizations"]
    missing = [v["filename"] for v in vis if not v["available"]]
    assert missing == []


def test_federation_evaluate_reproduces_baseline_accuracy(client, baseline):
    for name in ("attack_examples", "local_dataset"):
        body = client.post("/api/federation/evaluate", json={"dataset": name}).json()
        assert abs(body["accuracy"] - baseline["datasets"][name]["accuracy_observed"]) < 1e-12
        assert body["normalisation"]["all_rows_sum_to_one"]


def test_federation_dropout_is_seeded(client):
    req = {"dataset": "local_dataset", "strategy": "uniform", "dropout_rate": 0.5, "trials": 10, "seed": 3}
    a = client.post("/api/federation/evaluate", json=req).json()
    b = client.post("/api/federation/evaluate", json=req).json()
    assert a["trials"] == b["trials"]
    assert all(len(t["active_clients"]) >= 1 for t in a["trials"])


def test_federation_contributions(client):
    body = client.get("/api/federation/contributions?dataset=attack_examples").json()
    assert len(body["clients"]) == 8


def test_monitoring_stop_without_session_is_404(client):
    # Previously swallowed into a 500
    assert client.post("/api/monitoring/stop").status_code == 404
