"""The explanation must correspond to the displayed prediction."""

import numpy as np
import pytest

from conftest import REFERENCE_SAMPLES


@pytest.mark.parametrize("label", list(REFERENCE_SAMPLES))
def test_explanation_matches_displayed_prediction(client, label):
    body = client.post("/api/predict", json={"values": REFERENCE_SAMPLES[label], "record_alert": False}).json()
    e = body["explanation"]
    assert e["type"] == "ensemble"
    assert e["predicted_class"] == body["predicted_class"]
    # explained model output equals the displayed probability of the predicted class
    assert abs(e["model_output"] - body["class_probabilities"][body["predicted_class"]]) < 1e-9
    # additivity: base + sum(contributions) == displayed probability
    total = e["base_value"] + sum(c["shap_value"] for c in e["contributions"])
    assert abs(total - body["confidence"]) < 1e-6
    assert e["additivity_max_error"] < 1e-6
    assert len(e["contributions"]) == 15
    assert e["reasons"]


def test_explanation_follows_strategy_and_active_clients(client):
    v = REFERENCE_SAMPLES["DDoS"]
    a = client.post("/api/predict", json={"values": v, "record_alert": False, "strategy": "median",
                                          "active_clients": [1, 4, 6]}).json()
    assert abs(a["explanation"]["model_output"] - a["confidence"]) < 1e-9


def test_explanation_is_deterministic(client):
    v = REFERENCE_SAMPLES["Port Scanning"]
    a = client.post("/api/predict", json={"values": v, "record_alert": False}).json()["explanation"]
    b = client.post("/api/predict", json={"values": v, "record_alert": False}).json()["explanation"]
    assert a["contributions"] == b["contributions"]


def test_client_level_explanations_are_labelled(client):
    body = client.post("/api/predict", json={"values": REFERENCE_SAMPLES["DoS"], "record_alert": False,
                                             "client_explanations": True}).json()
    cl = body["explanation"]["client_level"]
    assert "log-odds" in cl["method"] and "not the ensemble" in cl["method"]
    assert len(cl["clients"]) == 8


def test_legacy_plot_optional(client):
    body = client.post("/api/predict", json={"values": REFERENCE_SAMPLES["DoS"], "record_alert": False,
                                             "include_plots": True}).json()
    assert "force" in body["shap_plots"] and len(body["shap_plots"]["force"]) > 1000


def test_rank_consistency_math():
    from core.experiments import rank_consistency
    imp = np.array([[3, 2, 1], [3, 2, 1], [1, 2, 3]], dtype=float)
    r = rank_consistency(imp, ["a", "b", "c"])
    assert np.isclose(r["pairwise_kendall_tau"]["0-1"], 1.0)
    assert np.isclose(r["pairwise_kendall_tau"]["0-2"], -1.0)
    assert r["consensus_ranking"][0]["feature"] in ("a", "c")
