"""
Phase 0 baseline recorder.

Loads the eight frozen client models exactly as the ORIGINAL backend did
(joblib + weighted probability sum, see legacy_federated_predict_proba) and
records, for every labelled row available locally:
  * the per-class ensemble probabilities
  * the predicted class
plus SHA-256 hashes of every model artifact and library versions.

The output (tests/fixtures/baseline.json) is used by the regression tests to
prove that later refactors do not change predictions of the frozen models.

This script never writes to backend/models/.

Usage (from backend/):  ./venv/bin/python scripts/record_baseline.py
"""

import hashlib
import json
import os
import platform
import sys
import warnings

warnings.filterwarnings("ignore")

import joblib
import numpy as np
import pandas as pd

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO_DIR = os.path.dirname(BACKEND_DIR)
MODELS_DIR = os.path.join(BACKEND_DIR, "models")
OUT_PATH = os.path.join(BACKEND_DIR, "tests", "fixtures", "baseline.json")

ATTACK_EXAMPLES = os.path.join(REPO_DIR, "attack_examples.txt")
LOCAL_DATASET = os.path.join(REPO_DIR, "dataset_tools", "dataset.csv")

# Label strings in dataset_tools/dataset.csv differ from the model's classes.
LOCAL_LABEL_MAP = {
    "DDoS": "DDoS",
    "DoS": "DoS",
    "Normal": "Normal Traffic",
    "PortScan": "Port Scanning",
}


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def legacy_federated_predict_proba(models, weights, X):
    """Verbatim logic of the original backend/main.py implementation."""
    total = None
    for model, weight in zip(models, weights):
        probs = model.predict_proba(X)
        if total is None:
            total = weight * probs
        else:
            total += weight * probs
    return total


def main():
    files = sorted(os.listdir(MODELS_DIR))
    manifest = {f: sha256(os.path.join(MODELS_DIR, f)) for f in files if f.endswith(".joblib")}

    models = [joblib.load(os.path.join(MODELS_DIR, f"federated_xgb_client_{i}.joblib")) for i in range(8)]
    weights = joblib.load(os.path.join(MODELS_DIR, "aggregation_weights.joblib"))
    le = joblib.load(os.path.join(MODELS_DIR, "label_encoder.joblib"))
    features = list(joblib.load(os.path.join(MODELS_DIR, "feature_columns.joblib")))

    datasets = {}

    ex = pd.read_csv(ATTACK_EXAMPLES)
    datasets["attack_examples"] = (ex[features], ex["Attack_Type"].tolist())

    local = pd.read_csv(LOCAL_DATASET)
    datasets["local_dataset"] = (local[features], [LOCAL_LABEL_MAP[l] for l in local["Label"]])

    out = {
        "description": "Baseline predictions of the frozen 8-client ensemble using the ORIGINAL aggregation code.",
        "classes": [str(c) for c in le.classes_],
        "features": features,
        "aggregation_weights": [float(w) for w in weights],
        "model_manifest_sha256": manifest,
        "versions": {
            "python": platform.python_version(),
            "numpy": np.__version__,
            "pandas": pd.__version__,
            "xgboost": __import__("xgboost").__version__,
            "sklearn": __import__("sklearn").__version__,
        },
        "datasets": {},
    }

    for name, (X, y_true) in datasets.items():
        probs = legacy_federated_predict_proba(models, weights, X)
        pred_idx = probs.argmax(axis=1)
        pred = [str(le.classes_[i]) for i in pred_idx]
        acc = float(np.mean([p == t for p, t in zip(pred, y_true)]))
        out["datasets"][name] = {
            "n_rows": int(len(X)),
            "true_labels": y_true,
            "predicted": pred,
            "probabilities": np.round(probs, 10).tolist(),
            "accuracy_observed": acc,
        }
        print(f"{name}: n={len(X)} accuracy={acc:.4f}")

    with open(OUT_PATH, "w") as f:
        json.dump(out, f)
    print("wrote", OUT_PATH)


if __name__ == "__main__":
    sys.exit(main())
