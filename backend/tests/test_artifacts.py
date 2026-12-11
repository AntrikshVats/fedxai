"""Model artifact protection and loading tests."""

import numpy as np
import pytest

from core import artifacts


def test_protected_artifacts_unchanged(baseline):
    """The eight client models and metadata must be byte-identical to the Phase 0 baseline."""
    current = artifacts.manifest()
    expected = baseline["model_manifest_sha256"]
    assert set(current) == set(expected)
    for name, digest in expected.items():
        assert current[name] == digest, f"{name} was modified!"


def test_all_eight_models_load(bundle):
    assert bundle.n_clients == 8
    assert bundle.classes == ["DDoS", "DoS", "Normal Traffic", "Port Scanning"]
    assert len(bundle.features) == 15


def test_bundle_validation_passes(bundle):
    failed = [c for c in bundle.checks if not c["passed"]]
    assert failed == []


def test_feature_order_matches_baseline(bundle, baseline):
    assert bundle.features == baseline["features"]


def test_original_weights_match_baseline(bundle, baseline):
    np.testing.assert_allclose(bundle.original_weights, baseline["aggregation_weights"], rtol=0, atol=1e-15)


@pytest.mark.parametrize("weights,msg", [
    ([1] * 7, "Expected 8"),
    ([-1] + [1] * 7, "non-negative"),
    ([0] * 8, "positive"),
    ([float("nan")] + [1] * 7, "finite"),
])
def test_validate_weights_rejects_invalid(weights, msg):
    with pytest.raises(ValueError, match=msg):
        artifacts.validate_weights(weights, 8)


def test_validate_weights_normalises():
    w = artifacts.validate_weights([2] * 8, 8)
    assert np.isclose(w.sum(), 1.0)
    assert np.allclose(w, 0.125)
