import numpy as np
from sklearn.metrics import accuracy_score, f1_score

from core import metrics

CLASSES = ["DDoS", "DoS", "Normal Traffic", "Port Scanning"]


def _probs(pred, n_classes=4, conf=0.97):
    p = np.full((len(pred), n_classes), (1 - conf) / (n_classes - 1))
    p[np.arange(len(pred)), pred] = conf
    return p


def test_metrics_match_sklearn():
    rng = np.random.default_rng(0)
    y = rng.integers(0, 4, 300)
    pred = np.where(rng.random(300) < 0.8, y, rng.integers(0, 4, 300))
    m = metrics.classification_metrics(_probs(pred), y, CLASSES)
    assert np.isclose(m["accuracy"], accuracy_score(y, pred))
    assert np.isclose(m["macro_f1"], f1_score(y, pred, average="macro"))
    assert np.array(m["confusion_matrix"]).sum() == 300
    for c in CLASSES:
        assert 0 <= m["per_class"][c]["false_positive_rate"] <= 1


def test_ece_zero_for_perfectly_calibrated_certain_predictions():
    y = np.array([0, 1, 2, 3])
    assert metrics.expected_calibration_error(np.eye(4), y) == 0.0


def test_js_divergence_bounds():
    p = np.array([[1.0, 0, 0, 0]])
    q = np.array([[0, 1.0, 0, 0]])
    assert np.isclose(metrics.js_divergence(p, p), 0).all()
    assert np.isclose(metrics.js_divergence(p, q), 1.0).all()


def test_client_contributions_shape():
    rng = np.random.default_rng(0)
    raw = rng.random((8, 50, 4))
    P = raw / raw.sum(axis=2, keepdims=True)
    y = rng.integers(0, 4, 50)
    out = metrics.client_contributions(P, y, CLASSES, "uniform", np.ones(8) / 8)
    assert len(out) == 8
    assert {"loo_delta_accuracy", "agreement_with_ensemble", "mean_js_divergence"} <= set(out[0])
