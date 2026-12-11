"""
Loading and validation of the frozen federated model artifacts.

The eight client models in backend/models/ are READ-ONLY inputs. Nothing in
this module (or anywhere in the application) writes to the original files.
User-edited aggregation weights are stored in a separate override file.
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass, field
from typing import Dict, List, Optional

import joblib
import numpy as np

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO_DIR = os.path.dirname(BACKEND_DIR)
MODELS_DIR = os.path.join(BACKEND_DIR, "models")
DATA_DIR = os.path.join(BACKEND_DIR, "data")  # runtime state (SQLite, overrides)
WEIGHTS_OVERRIDE_PATH = os.path.join(DATA_DIR, "aggregation_weights_override.json")

NUM_CLIENTS = 8
EXPECTED_CLASSES = ["DDoS", "DoS", "Normal Traffic", "Port Scanning"]
NORMAL_CLASS = "Normal Traffic"

PROTECTED_FILES = [f"federated_xgb_client_{i}.joblib" for i in range(NUM_CLIENTS)] + [
    "aggregation_weights.joblib",
    "label_encoder.joblib",
    "feature_columns.joblib",
]


def sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


@dataclass
class ModelBundle:
    models: list
    original_weights: np.ndarray
    weights: np.ndarray
    weights_source: str
    classes: List[str]
    features: List[str]
    label_encoder: object
    checks: List[Dict] = field(default_factory=list)

    @property
    def n_clients(self) -> int:
        return len(self.models)

    @property
    def valid(self) -> bool:
        return all(c["passed"] for c in self.checks)


def validate_weights(weights, n_clients: int) -> np.ndarray:
    """Validate user-supplied aggregation weights and return them normalised to sum 1."""
    w = np.asarray(weights, dtype=float)
    if w.ndim != 1 or len(w) != n_clients:
        raise ValueError(f"Expected {n_clients} weights, got {len(w) if w.ndim == 1 else w.shape}")
    if not np.all(np.isfinite(w)):
        raise ValueError("Weights must be finite numbers")
    if np.any(w < 0):
        raise ValueError("Weights must be non-negative")
    if w.sum() <= 0:
        raise ValueError("At least one weight must be positive")
    return w / w.sum()


def load_weights_override() -> Optional[np.ndarray]:
    if not os.path.exists(WEIGHTS_OVERRIDE_PATH):
        return None
    with open(WEIGHTS_OVERRIDE_PATH) as f:
        return np.asarray(json.load(f)["weights"], dtype=float)


def save_weights_override(weights: np.ndarray) -> str:
    os.makedirs(DATA_DIR, exist_ok=True)
    with open(WEIGHTS_OVERRIDE_PATH, "w") as f:
        json.dump({"weights": [float(x) for x in weights]}, f, indent=2)
    return WEIGHTS_OVERRIDE_PATH


def clear_weights_override() -> bool:
    if os.path.exists(WEIGHTS_OVERRIDE_PATH):
        os.remove(WEIGHTS_OVERRIDE_PATH)
        return True
    return False


def _check(name: str, passed: bool, detail: str = "") -> Dict:
    return {"check": name, "passed": bool(passed), "detail": detail}


def validate_bundle(models, weights, classes, features) -> List[Dict]:
    checks = [
        _check("client_count", len(models) == NUM_CLIENTS, f"{len(models)} client models loaded"),
        _check("class_labels", list(classes) == EXPECTED_CLASSES, f"classes={list(classes)}"),
        _check("feature_count", len(features) == 15, f"{len(features)} features"),
        _check("weights_length", len(weights) == len(models), f"{len(weights)} weights"),
        _check("weights_non_negative", bool(np.all(np.asarray(weights) >= 0)), ""),
        _check("weights_sum_to_one", abs(float(np.sum(weights)) - 1.0) < 1e-6, f"sum={float(np.sum(weights)):.12f}"),
    ]
    for i, m in enumerate(models):
        n_cls = getattr(m, "n_classes_", None)
        cls_ids = list(getattr(m, "classes_", []))
        booster_feats = m.get_booster().feature_names
        checks.append(_check(
            f"client_{i}_output_classes",
            n_cls == len(classes) and cls_ids == list(range(len(classes))),
            f"n_classes_={n_cls}",
        ))
        checks.append(_check(
            f"client_{i}_feature_order",
            booster_feats is None or list(booster_feats) == list(features),
            "booster feature names match feature_columns.joblib",
        ))
    return checks


def load_bundle(models_dir: str = MODELS_DIR, use_override: bool = True) -> ModelBundle:
    models = []
    for i in range(NUM_CLIENTS):
        path = os.path.join(models_dir, f"federated_xgb_client_{i}.joblib")
        if not os.path.exists(path):
            raise FileNotFoundError(path)
        models.append(joblib.load(path))

    label_encoder = joblib.load(os.path.join(models_dir, "label_encoder.joblib"))
    features = list(joblib.load(os.path.join(models_dir, "feature_columns.joblib")))
    weights_path = os.path.join(models_dir, "aggregation_weights.joblib")
    original = np.asarray(joblib.load(weights_path), dtype=float) if os.path.exists(weights_path) \
        else np.ones(len(models)) / len(models)

    weights, source = original, "original (aggregation_weights.joblib)"
    if use_override:
        override = load_weights_override()
        if override is not None:
            weights, source = validate_weights(override, len(models)), "override (data/aggregation_weights_override.json)"

    classes = [str(c) for c in label_encoder.classes_]
    bundle = ModelBundle(models, original, weights, source, classes, features, label_encoder)
    bundle.checks = validate_bundle(models, weights, classes, features)
    return bundle


def manifest(models_dir: str = MODELS_DIR) -> Dict[str, str]:
    return {f: sha256(os.path.join(models_dir, f)) for f in PROTECTED_FILES
            if os.path.exists(os.path.join(models_dir, f))}
