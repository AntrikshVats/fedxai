"""Experiment infrastructure: partitions, holdout split, poisoning/corruption helpers."""
import numpy as np
import pandas as pd

from core import experiments as E


def test_temporal_holdout_takes_last_rows_per_class():
    df = pd.DataFrame({"Label": ["a"] * 8 + ["b"] * 4, "x": range(12)})
    tr, te = E.temporal_holdout(df, "Label", 0.25)
    assert list(te["x"]) == [6, 7, 11]
    assert set(tr["x"]).isdisjoint(te["x"])


def test_iid_partition_covers_all_rows_once():
    y = np.repeat([0, 1, 2, 3], 50)
    parts = E.partition_iid(y, 8, np.random.default_rng(0))
    allidx = np.concatenate(parts)
    assert sorted(allidx) == list(range(200))


def test_dirichlet_partition_is_disjoint_reproducible_and_skewed():
    y = np.repeat([0, 1, 2, 3], 100)
    a = E.partition_dirichlet(y, 8, 0.1, np.random.default_rng(1))
    b = E.partition_dirichlet(y, 8, 0.1, np.random.default_rng(1))
    assert all((x == z).all() for x, z in zip(a, b))
    allidx = np.concatenate(a)
    assert len(allidx) == len(set(allidx)) == 400
    assert min(len(p) for p in a) >= 10
    present = [len(np.unique(y[p])) for p in a]
    iid = [len(np.unique(y[p])) for p in E.partition_iid(y, 8, np.random.default_rng(1))]
    assert np.mean(present) < np.mean(iid)


def test_trained_client_outputs_four_classes_even_if_missing():
    X = np.random.default_rng(0).random((30, 15))
    y = np.array([0, 2] * 15)
    b = E.train_client(X, y, 0)
    P = E.predict_clients([b], X)
    assert P.shape == (1, 30, 4)
    assert np.allclose(P.sum(axis=2), 1)


def test_corrupt_outputs():
    P = np.full((8, 3, 4), 0.25)
    Q = E.corrupt_outputs(P, 2)
    assert (Q[:2, :, E.NORMAL_IDX] == 1).all() and (Q[2:] == 0.25).all()
    assert (P == 0.25).all()  # input untouched


def test_disagreement_analysis_bounds():
    rng = np.random.default_rng(0)
    raw = rng.random((8, 40, 4)); P = raw / raw.sum(axis=2, keepdims=True)
    y = rng.integers(0, 4, 40)
    d = E.disagreement_analysis(P, P.mean(axis=0), y)
    assert 0 <= d["mean_client_agreement"] <= 1
    assert d["auroc_disagreement_flags_error"] is None or 0 <= d["auroc_disagreement_flags_error"] <= 1
