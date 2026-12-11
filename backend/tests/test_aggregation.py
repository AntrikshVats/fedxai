"""Aggregation correctness and regression tests."""

import numpy as np
import pandas as pd
import pytest

from core import aggregation, datasets
from record_baseline import legacy_federated_predict_proba


@pytest.fixture(scope="module")
def local_P(bundle):
    data = datasets.load("local_dataset", bundle.features)
    return data, aggregation.client_probabilities(bundle.models, data.X)


def test_weighted_equals_legacy_exactly(bundle, local_P):
    data, P = local_P
    legacy = legacy_federated_predict_proba(bundle.models, bundle.original_weights, data.X)
    new = aggregation.aggregate(P, "weighted", bundle.original_weights)
    np.testing.assert_array_equal(new, legacy)


@pytest.mark.parametrize("name", ["attack_examples", "local_dataset"])
def test_regression_against_baseline(bundle, baseline, name):
    data = datasets.load(name, bundle.features)
    P = aggregation.client_probabilities(bundle.models, data.X)
    probs = aggregation.aggregate(P, "weighted", bundle.original_weights)
    ref = baseline["datasets"][name]
    np.testing.assert_allclose(probs, np.array(ref["probabilities"]), atol=1e-9)
    pred = [bundle.classes[i] for i in probs.argmax(axis=1)]
    assert pred == ref["predicted"]
    assert data.y == ref["true_labels"]


@pytest.mark.parametrize("strategy", list(aggregation.STRATEGIES))
def test_strategies_produce_valid_distributions(bundle, local_P, strategy):
    _, P = local_P
    probs = aggregation.aggregate(P, strategy, bundle.original_weights)
    rep = aggregation.normalisation_report(probs)
    assert rep["all_rows_sum_to_one"], rep
    assert rep["all_non_negative"]


def test_weighted_subset_is_renormalised(bundle, local_P):
    _, P = local_P
    mask = np.array([True, False, True, False, True, False, True, False])
    probs = aggregation.aggregate(P, "weighted", bundle.original_weights, active=mask)
    w = bundle.original_weights[mask] / bundle.original_weights[mask].sum()
    np.testing.assert_allclose(probs, np.tensordot(w, P[mask], axes=1))
    assert np.allclose(probs.sum(axis=1), 1.0)


def test_single_active_client_equals_that_client(bundle, local_P):
    _, P = local_P
    mask = np.zeros(8, dtype=bool); mask[3] = True
    for s in aggregation.STRATEGIES:
        probs = aggregation.aggregate(P, s, bundle.original_weights, active=mask)
        np.testing.assert_allclose(probs, P[3] / P[3].sum(axis=1, keepdims=True), atol=1e-7)


def test_trimmed_mean_matches_manual():
    rng = np.random.default_rng(0)
    raw = rng.random((8, 5, 4))
    P = raw / raw.sum(axis=2, keepdims=True)
    out = aggregation.aggregate(P, "trimmed_mean")
    manual = np.sort(P, axis=0)[1:7].mean(axis=0)
    manual /= manual.sum(axis=1, keepdims=True)
    np.testing.assert_allclose(out, manual)


def test_median_robust_to_single_outlier_client():
    P = np.tile(np.array([[0.9, 0.05, 0.03, 0.02]]), (8, 1, 1))
    P[0] = [[0.0, 0.0, 1.0, 0.0]]  # one adversarial client
    assert aggregation.aggregate(P, "median").argmax() == 0
    assert aggregation.aggregate(P, "trimmed_mean").argmax() == 0


def test_no_clients_raises():
    P = np.full((8, 1, 4), 0.25)
    with pytest.raises(ValueError, match="No clients"):
        aggregation.aggregate(P, "uniform", active=np.zeros(8, dtype=bool))


def test_unknown_strategy_raises():
    with pytest.raises(ValueError):
        aggregation.aggregate(np.full((8, 1, 4), 0.25), "fedavg")


def test_dropout_simulation_properties():
    rng = np.random.default_rng(1)
    assert aggregation.simulate_availability(8, 0.0, rng).all()
    for _ in range(200):
        m = aggregation.simulate_availability(8, 0.99, rng, min_clients=2)
        assert m.sum() >= 2
    a = aggregation.simulate_availability(8, 0.5, np.random.default_rng(7))
    b = aggregation.simulate_availability(8, 0.5, np.random.default_rng(7))
    assert (a == b).all()
    with pytest.raises(ValueError):
        aggregation.simulate_availability(8, 1.5, rng)
