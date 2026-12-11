"""
TrustMesh Backend API
TrustMesh — A Federated, Explainable AI-Powered Cybersecurity and Threat Intelligence Platform.
Collaborative Intelligence. Explainable Security. Trusted Decisions.

FastAPI server: federated XGBoost intrusion detection with ensemble explainability,
risk-based alerting and incident management.
"""

import os
import io
import json
import base64
import warnings
import traceback
import time
import threading

warnings.filterwarnings("ignore")

# pyrefly: ignore [missing-import]
import numpy as np
import pandas as pd
# pyrefly: ignore [missing-import]
import joblib
import shap
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

from fastapi import FastAPI, UploadFile, File, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from pydantic import BaseModel
from typing import List, Optional, Dict, Any
from monitoring_manager import monitoring_manager
from core import artifacts, aggregation, datasets as local_datasets, metrics as core_metrics
from core import engine as core_engine
import state

# ============================================================
# APP SETUP
# ============================================================

app = FastAPI(
    title="TrustMesh API",
    description=("TrustMesh — A Federated, Explainable AI-Powered Cybersecurity and Threat Intelligence Platform. Collaborative Intelligence. Explainable Security. Trusted Decisions. "
                 "Federated XGBoost intrusion detection (probability-level ensemble aggregation), "
                 "ensemble SHAP explanations, risk-based alerting, incident management and threat hunting. "
                 "Local demonstration deployment: no authentication."),
    version="2.0.0"
)

# LOCAL DEMONSTRATION DEPLOYMENT: there is no authentication. The UI reaches the API through the
# Vite proxy (same origin); cross-origin access is limited to the local UI origins. Override with
# FEDXAI_CORS_ORIGINS (comma-separated) only for trusted local setups.
CORS_ORIGINS = [o.strip() for o in os.environ.get(
    "FEDXAI_CORS_ORIGINS", "http://127.0.0.1:5173,http://localhost:5173").split(",") if o.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_credentials=False,
    allow_methods=["GET", "POST", "PATCH", "DELETE"],
    allow_headers=["Content-Type"],
)

# ============================================================
# PATHS
# ============================================================

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MODELS_DIR = os.path.join(BASE_DIR, "models")
STATIC_DIR = os.path.join(BASE_DIR, "static")
VIZ_DIR = os.path.join(STATIC_DIR, "visualizations")

# Ensure directories exist
os.makedirs(MODELS_DIR, exist_ok=True)
os.makedirs(VIZ_DIR, exist_ok=True)

# Routers (SOC, Trust Center, Research, monitoring event ingestion)
from routers import soc as soc_router, trust as trust_router, research as research_router  # noqa: E402
from routers import monitoring_events as monitoring_events_router  # noqa: E402
app.include_router(soc_router.router)
app.include_router(trust_router.router)
app.include_router(research_router.router)
app.include_router(monitoring_events_router.router)
from routers import scenarios as scenarios_router, hunt as hunt_router, observatory as observatory_router  # noqa: E402
app.include_router(scenarios_router.router)
app.include_router(hunt_router.router)
app.include_router(observatory_router.router)

# Mount static files
if os.path.isdir(STATIC_DIR):
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

# ============================================================
# GLOBAL STATE
# ============================================================

client_models = []
agg_weights = None
label_encoder = None
feature_columns = None
shap_explainer = None
model_bundle = None
NUM_CLIENTS = artifacts.NUM_CLIENTS

# ============================================================
# LOAD MODELS
# ============================================================

def load_models():
    """Load the frozen client models (read-only) and validate them."""
    global client_models, agg_weights, label_encoder, feature_columns, shap_explainer, model_bundle

    try:
        bundle = artifacts.load_bundle()
    except Exception as e:
        print(f"Error loading models: {e}")
        traceback.print_exc()
        client_models = []
        return False

    model_bundle = bundle
    client_models = bundle.models
    agg_weights = bundle.weights
    label_encoder = bundle.label_encoder
    feature_columns = bundle.features

    # Single shared prediction pipeline (ensemble prediction + ensemble explanation + alerts)
    state.engine = core_engine.Engine(bundle)
    shap_explainer = state.engine.explainer

    failed = [c for c in bundle.checks if not c["passed"]]
    print(f"Loaded {len(client_models)} federated models. Weights: {bundle.weights_source}")
    print(f"Classes: {bundle.classes}")
    if failed:
        print("WARNING: artifact validation failures:", failed)
    return True

# ============================================================
# FEDERATED PREDICTION  (probability-level ensemble, NOT FedAvg)
# ============================================================

def federated_predict_proba(X_input, strategy=aggregation.DEFAULT_STRATEGY, active=None):
    """Aggregate client class probabilities. Default reproduces the original weighted soft vote."""
    P = aggregation.client_probabilities(client_models, X_input)
    return aggregation.aggregate(P, strategy, agg_weights, active=active)

# ============================================================
# HUMAN READABLE EXPLANATION
# ============================================================

def explain_attack(sample_row):
    """Rule-of-thumb traffic indicators (static thresholds, NOT model explanations).
    Kept for analyst context; the model explanation is the ensemble SHAP result."""
    reasons = []
    fv = {col: float(sample_row[col]) for col in feature_columns if col in sample_row.index}
    if fv.get("Flow_IAT_Max", 0) > 10000:
        reasons.append("Long inter-arrival gaps (Flow_IAT_Max > 10 ms)")
    if fv.get("Flow_Bytes_s", 0) > 100000:
        reasons.append("High byte rate (Flow_Bytes_s > 100 kB/s)")
    if fv.get("Flow_Packets_s", 0) > 5000:
        reasons.append("High packet rate (Flow_Packets_s > 5000/s)")
    if fv.get("Packet_Length_Mean", 0) > 1000:
        reasons.append("Large mean packet length (> 1000 bytes)")
    if fv.get("Bwd_Packets_s", 0) > 1000:
        reasons.append("High backward packet rate (> 1000/s)")
    if fv.get("PSH_Flag_Count", 0) > 5:
        reasons.append("Many PSH flags (> 5)")
    if fv.get("Total_Fwd_Packets", 0) > 1000:
        reasons.append("High forward packet count (> 1000)")
    return reasons

# ============================================================
# SHAP PLOTS (rendered from the ENSEMBLE explanation, optional)
# ============================================================

_plot_lock = threading.Lock()  # pyplot is not thread-safe


def generate_shap_plots(explanation, include_images=False):
    """Legacy-compatible shap_plots payload built from the ensemble explanation."""
    plots = {"top_features": explanation["contributions"][:10],
             "source": "ensemble explanation (see `explanation`)"}
    if not include_images:
        return plots
    try:
        contrib = explanation["contributions"]
        names = [c["feature"] for c in contrib][::-1]
        vals = [c["shap_value"] for c in contrib][::-1]
        with _plot_lock:
            fig = plt.figure(figsize=(10, 6))
            plt.barh(names, vals, color=["#F87171" if v > 0 else "#22D3EE" for v in vals])
            plt.title(f"Ensemble SHAP: {explanation['predicted_class']} probability", color="#F1F5F9")
            plt.xlabel("Contribution to class probability", color="#94A3B8")
            ax = plt.gca(); ax.set_facecolor("#0B1220"); fig.patch.set_facecolor("#0B1220")
            ax.tick_params(colors="#94A3B8")
            buf = io.BytesIO()
            fig.savefig(buf, format="png", dpi=110, bbox_inches="tight", facecolor="#0B1220")
            plt.close(fig)
        buf.seek(0)
        plots["force"] = base64.b64encode(buf.read()).decode("utf-8")
    except Exception as e:
        plots["error"] = str(e)
    return plots

# ============================================================
# PYDANTIC MODELS
# ============================================================

class PredictOptions(BaseModel):
    strategy: str = aggregation.DEFAULT_STRATEGY
    active_clients: Optional[List[int]] = None  # None = all clients available
    explain: bool = True                         # ensemble SHAP explanation
    client_explanations: bool = False            # per-client TreeSHAP (log-odds)
    include_plots: bool = False                  # legacy base64 PNG plot
    record_alert: bool = True                    # create an alert for non-normal predictions
    source: str = "manual"                       # manual | csv_upload (what-if: set record_alert=False)

class FeatureInput(PredictOptions):
    """Input for prediction - list of feature values"""
    values: List[float]

class TextInput(PredictOptions):
    """Input for prediction - raw text (comma or space separated)"""
    text: str

class PredictionResponse(BaseModel):
    """Response from prediction endpoint"""
    predicted_class: str
    confidence: float
    class_probabilities: Dict[str, float]
    reasons: List[str]
    shap_plots: Dict[str, Any]
    feature_values: Dict[str, float]
    status: str = "success"
    aggregation: Optional[Dict[str, Any]] = None
    client_predictions: Optional[List[Dict[str, Any]]] = None
    explanation: Optional[Dict[str, Any]] = None
    alert: Optional[Dict[str, Any]] = None
    heuristic_indicators: Optional[List[str]] = None
    timing_ms: Optional[Dict[str, float]] = None

class VisualizationInfo(BaseModel):
    """Info about a visualization"""
    name: str
    title: str
    description: str
    inference: str
    category: str
    filename: str

class ClientModelInfo(BaseModel):
    client_id: int
    loaded: bool
    weight: float

class ModelStatusResponse(BaseModel):
    global_status: str
    num_clients: int
    models: List[ClientModelInfo]
    weights_source: Optional[str] = None

class UpdateWeightsRequest(BaseModel):
    weights: List[float]
    save_to_disk: bool = False

# ============================================================
# VISUALIZATION METADATA
# ============================================================

VISUALIZATION_DATA = [
    {
        "name": "class_distribution_bar",
        "title": "Class Distribution (Bar Chart)",
        "description": "Bar chart showing the count of samples in each class.",
        "inference": "The dataset is heavily imbalanced with Normal Traffic being the dominant class.",
        "category": "Data Distribution",
        "filename": "class_distribution_bar.png"
    },
    {
        "name": "class_distribution_pie",
        "title": "Traffic Distribution (Pie Chart)",
        "description": "Pie chart visualizing the proportion of each traffic type in the dataset.",
        "inference": "Normal Traffic accounts for the majority of all traffic.",
        "category": "Data Distribution",
        "filename": "class_distribution_pie.png"
    },
    {
        "name": "feature_histograms",
        "title": "Feature Distributions (Histograms)",
        "description": "Histograms of the first 9 features showing the distribution of values across the dataset.",
        "inference": "Most features exhibit highly skewed distributions with long right tails, indicating extreme values typical of network attack traffic.",
        "category": "Feature Analysis",
        "filename": "feature_histograms.png"
    },
    {
        "name": "feature_boxplots",
        "title": "Feature Boxplots",
        "description": "Box plots for all features showing median, quartiles, and outliers.",
        "inference": "Significant outliers are present in most features, particularly in flow-related metrics. These outliers often correspond to attack traffic.",
        "category": "Feature Analysis",
        "filename": "feature_boxplots.png"
    },
    {
        "name": "correlation_matrix",
        "title": "Feature Correlation Matrix",
        "description": "Heatmap showing pairwise correlation between all features.",
        "inference": "Several feature pairs show very high correlation (>0.95). 12 highly correlated features were removed to reduce multicollinearity.",
        "category": "Feature Analysis",
        "filename": "correlation_matrix.png"
    },
    {
        "name": "feature_importance",
        "title": "Top Feature Importance (Federated Avg)",
        "description": "Average feature importance across all 8 federated XGBoost clients.",
        "inference": "Bwd_Packet_Length_Min and Packet_Length_Mean are top important features.",
        "category": "Model Analysis",
        "filename": "feature_importance.png"
    },
    {
        "name": "pca_visualization",
        "title": "PCA 2D Visualization",
        "description": "Principal Component Analysis reducing features to 2 dimensions.",
        "inference": "PCA reveals somewhat separable clusters for classes.",
        "category": "Dimensionality Reduction",
        "filename": "pca_visualization.png"
    },
    {
        "name": "tsne_visualization",
        "title": "t-SNE 2D Visualization",
        "description": "t-SNE dimensionality reduction showing non-linear class separability.",
        "inference": "t-SNE reveals well-defined clusters for each attack type, confirming strong discriminative power of selected features.",
        "category": "Dimensionality Reduction",
        "filename": "tsne_visualization.png"
    },
    {
        "name": "confusion_matrix",
        "title": "Confusion Matrix",
        "description": "Matrix showing correct and incorrect predictions across all four classes.",
        "inference": "The model achieves very high accuracy across all classes.",
        "category": "Model Analysis",
        "filename": "confusion_matrix.png"
    },
    {
        "name": "shap_summary",
        "title": "SHAP Summary Plot",
        "description": "Global SHAP analysis showing feature impact across all predictions.",
        "inference": "SHAP confirms Bwd_Packet_Length_Min as one of the most impactful features globally.",
        "category": "Explainability (XAI)",
        "filename": "shap_summary.png"
    },
    {
        "name": "shap_waterfall",
        "title": "SHAP Waterfall Plot (Sample)",
        "description": "Waterfall diagram decomposing a single prediction by feature contributions.",
        "inference": "The waterfall plot shows how each feature pushes the output from the base rate. Red increases, blue decreases the score.",
        "category": "Explainability (XAI)",
        "filename": "shap_waterfall.png"
    },
    {
        "name": "class_shap_ddos",
        "title": "Class-wise SHAP: DDoS",
        "description": "Pre-generated SHAP summary for the DDoS class.",
        "inference": "Pre-generated by the original (unpublished) training run; not reproducible from this repository.",
        "category": "Explainability (XAI)",
        "filename": "class_shap_ddos.png"
    },
    {
        "name": "class_shap_dos",
        "title": "Class-wise SHAP: DoS",
        "description": "Pre-generated SHAP summary for the DoS class.",
        "inference": "Pre-generated by the original (unpublished) training run; not reproducible from this repository.",
        "category": "Explainability (XAI)",
        "filename": "class_shap_dos.png"
    },
    {
        "name": "class_shap_port_scanning",
        "title": "Class-wise SHAP: Port Scanning",
        "description": "Pre-generated SHAP summary for the Port Scanning class.",
        "inference": "Pre-generated by the original (unpublished) training run; not reproducible from this repository.",
        "category": "Explainability (XAI)",
        "filename": "class_shap_port_scanning.png"
    },
    {
        "name": "class_shap_normal_traffic",
        "title": "Class-wise SHAP: Normal Traffic",
        "description": "Pre-generated SHAP summary for the Normal Traffic class.",
        "inference": "Pre-generated by the original (unpublished) training run; not reproducible from this repository.",
        "category": "Explainability (XAI)",
        "filename": "class_shap_normal_traffic.png"
    }
]

# Every static figure above was produced by the original training run, whose code is
# not in this repository. They are displayed as historical artefacts only.
VISUALIZATION_PROVENANCE = (
    "Static figures were generated by the original training notebook run that produced the "
    "deployed 4-class models. That training code is not in this repository, so these figures "
    "cannot be regenerated or independently verified here."
)

# ============================================================
# STARTUP EVENT
# ============================================================

@app.on_event("startup")
async def startup_event():
    success = load_models()
    if not success:
        print("\n" + "="*50)
        print("WARNING: Models not loaded!")
        print("Please place model files in:", MODELS_DIR)
        print("Required files:")
        print("  - federated_xgb_client_0.joblib through federated_xgb_client_7.joblib")
        print("  - label_encoder.joblib")
        print("  - aggregation_weights.joblib")
        print("  - feature_columns.joblib")
        print("="*50 + "\n")

# ============================================================
# ENDPOINTS
# ============================================================

# ============================================================
# MODEL MANAGEMENT ENDPOINTS
# ============================================================

@app.get("/api/models/status", response_model=ModelStatusResponse)
async def get_models_status():
    global client_models, agg_weights, NUM_CLIENTS
    
    models_info = []
    for i in range(len(client_models)):
        weight = float(agg_weights[i]) if agg_weights is not None and i < len(agg_weights) else 0.0
        models_info.append(ClientModelInfo(
            client_id=i,
            loaded=True,
            weight=weight
        ))
        
    global_status = "healthy" if len(client_models) > 0 else "error: no models loaded"
    if model_bundle is not None and not model_bundle.valid:
        global_status = "degraded: artifact validation failed"

    return ModelStatusResponse(
        global_status=global_status,
        num_clients=len(client_models),
        models=models_info,
        weights_source=model_bundle.weights_source if model_bundle else None,
    )

@app.post("/api/models/reload")
async def reload_models():
    success = load_models()
    if success:
        return {"status": "success", "message": f"Models reloaded successfully. Loaded {len(client_models)} models."}
    else:
        raise HTTPException(status_code=500, detail="Failed to reload models.")

@app.post("/api/models/weights")
async def update_weights(req: UpdateWeightsRequest):
    """Update aggregation weights. Weights are validated and normalised to sum to 1.
    The original aggregation_weights.joblib is never modified; save_to_disk writes an
    override file in backend/data/."""
    global agg_weights, client_models

    try:
        new_weights = artifacts.validate_weights(req.weights, len(client_models))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    agg_weights = new_weights
    if model_bundle is not None:
        model_bundle.weights = new_weights
        model_bundle.weights_source = "runtime (in-memory, not persisted)"

    saved_path = None
    if req.save_to_disk:
        try:
            saved_path = artifacts.save_weights_override(new_weights)
            if model_bundle is not None:
                model_bundle.weights_source = "override (data/aggregation_weights_override.json)"
        except Exception as e:
            raise HTTPException(status_code=500, detail=f"Failed to save weights override: {str(e)}")

    return {
        "status": "success",
        "message": "Weights updated successfully (normalised to sum to 1).",
        "weights": [float(w) for w in new_weights],
        "saved_override": saved_path is not None,
    }

@app.delete("/api/models/weights")
async def reset_weights():
    """Restore the original stored aggregation weights and remove any override file."""
    global agg_weights
    removed = artifacts.clear_weights_override()
    if model_bundle is not None:
        model_bundle.weights = model_bundle.original_weights
        model_bundle.weights_source = "original (aggregation_weights.joblib)"
        agg_weights = model_bundle.original_weights
    return {"status": "success", "override_removed": removed,
            "weights": [float(w) for w in agg_weights]}

@app.get("/api/models/validation")
async def get_model_validation():
    """Integrity and consistency checks of the frozen model artifacts."""
    if model_bundle is None:
        raise HTTPException(status_code=503, detail="Models not loaded")
    return {
        "valid": model_bundle.valid,
        "checks": model_bundle.checks,
        "weights_source": model_bundle.weights_source,
        "original_weights": [float(w) for w in model_bundle.original_weights],
        "current_weights": [float(w) for w in agg_weights],
        "manifest_sha256": artifacts.manifest(),
        "aggregation_note": "Probability-level ensemble aggregation (soft voting) of independently "
                            "trained XGBoost clients. This is not FedAvg: no parameters are averaged.",
    }

# ============================================================
# FEDERATION ANALYSIS ENDPOINTS
# ============================================================

_client_prob_cache: Dict[str, Any] = {}


def _dataset_client_probs(name: str):
    """Client probability tensor for a local labelled dataset (cached per process)."""
    if len(client_models) == 0:
        raise HTTPException(status_code=503, detail="Models not loaded")
    if name not in local_datasets.DATASETS:
        raise HTTPException(status_code=400, detail=f"Unknown dataset '{name}'. Options: {list(local_datasets.DATASETS)}")
    if name not in _client_prob_cache:
        data = local_datasets.load(name, feature_columns)
        P = aggregation.client_probabilities(client_models, data.X)
        classes = list(label_encoder.classes_)
        y_idx = np.array([classes.index(l) for l in data.y])
        _client_prob_cache[name] = (data, P, y_idx)
    return _client_prob_cache[name]


class EvaluateRequest(BaseModel):
    dataset: str = "local_dataset"
    strategy: str = aggregation.DEFAULT_STRATEGY
    active_clients: Optional[List[int]] = None
    dropout_rate: Optional[float] = None   # if set: random client dropout simulation
    trials: int = 20
    seed: int = 42


@app.get("/api/federation/strategies")
def get_strategies():
    return {
        "default": aggregation.DEFAULT_STRATEGY,
        "strategies": [{"id": k, "description": v} for k, v in aggregation.STRATEGIES.items()],
        "note": "All strategies aggregate client class probabilities (ensemble soft voting). None is FedAvg.",
    }


@app.get("/api/federation/datasets")
def get_local_datasets():
    out = []
    for name, spec in local_datasets.DATASETS.items():
        data = local_datasets.load(name, feature_columns) if feature_columns else None
        counts = pd.Series(data.y).value_counts().to_dict() if data else {}
        out.append({"id": name, "description": spec["description"],
                    "n_rows": len(data.y) if data else None, "class_counts": counts})
    return {"datasets": out}


@app.post("/api/federation/evaluate")
def evaluate_federation(req: EvaluateRequest):
    """Evaluate an aggregation strategy on a local labelled dataset, optionally with
    fixed client availability or simulated random dropout (frozen models; no retraining)."""
    if req.strategy not in aggregation.STRATEGIES:
        raise HTTPException(status_code=400, detail=f"Unknown strategy '{req.strategy}'")
    data, P, y_idx = _dataset_client_probs(req.dataset)
    classes = list(label_encoder.classes_)

    if req.dropout_rate is not None:
        if not 0.0 <= req.dropout_rate < 1.0:
            raise HTTPException(status_code=400, detail="dropout_rate must be in [0, 1)")
        if not 1 <= req.trials <= 500:
            raise HTTPException(status_code=400, detail="trials must be in [1, 500]")
        rng = np.random.default_rng(req.seed)
        trials = []
        for _ in range(req.trials):
            mask = aggregation.simulate_availability(len(client_models), req.dropout_rate, rng)
            m = core_metrics.classification_metrics(
                aggregation.aggregate(P, req.strategy, agg_weights, active=mask), y_idx, classes)
            trials.append({"active_clients": [int(i) for i in np.flatnonzero(mask)],
                           "accuracy": m["accuracy"], "macro_f1": m["macro_f1"]})
        acc = np.array([t["accuracy"] for t in trials])
        f1 = np.array([t["macro_f1"] for t in trials])
        return {
            "dataset": req.dataset, "dataset_description": data.description,
            "strategy": req.strategy, "dropout_rate": req.dropout_rate, "seed": req.seed,
            "trials": trials,
            "summary": {"accuracy_mean": float(acc.mean()), "accuracy_std": float(acc.std()),
                        "macro_f1_mean": float(f1.mean()), "macro_f1_std": float(f1.std()),
                        "mean_active_clients": float(np.mean([len(t["active_clients"]) for t in trials]))},
        }

    mask = _active_mask(req.active_clients)
    t0 = time.perf_counter()
    probs = aggregation.aggregate(P, req.strategy, agg_weights, active=mask)
    agg_ms = (time.perf_counter() - t0) * 1000
    result = core_metrics.classification_metrics(probs, y_idx, classes)
    result.update({
        "dataset": req.dataset, "dataset_description": data.description,
        "strategy": req.strategy,
        "active_clients": list(range(len(client_models))) if mask is None else [int(i) for i in np.flatnonzero(mask)],
        "normalisation": aggregation.normalisation_report(probs),
        "aggregation_time_ms": agg_ms,
    })
    return result


@app.get("/api/federation/contributions")
def get_client_contributions(dataset: str = "local_dataset", strategy: str = aggregation.DEFAULT_STRATEGY):
    """Per-client contribution metrics (agreement, divergence, leave-one-out deltas)."""
    if strategy not in aggregation.STRATEGIES:
        raise HTTPException(status_code=400, detail=f"Unknown strategy '{strategy}'")
    data, P, y_idx = _dataset_client_probs(dataset)
    return {
        "dataset": dataset, "dataset_description": data.description, "strategy": strategy,
        "clients": core_metrics.client_contributions(P, y_idx, list(label_encoder.classes_), strategy, agg_weights),
        "definitions": {
            "agreement_with_ensemble": "Fraction of samples where client argmax equals ensemble argmax.",
            "mean_js_divergence": "Mean Jensen-Shannon divergence (base 2) between client and ensemble probabilities.",
            "loo_delta_accuracy": "Ensemble accuracy with all clients minus accuracy without this client.",
            "loo_delta_macro_f1": "Same as above for macro-F1. Positive values mean the client helps.",
        },
    }


@app.get("/api/system/info")
def system_info():
    """Versions, artifact integrity and runtime configuration for the System Information page."""
    import platform, sys
    import sklearn, xgboost, fastapi
    from core import incidents as core_incidents
    eng = state.engine
    results_dir = os.path.join(artifacts.REPO_DIR, "experiments", "results")
    return {
        "app": {"name": "TrustMesh", "title": "TrustMesh — A Federated, Explainable AI-Powered Cybersecurity and Threat Intelligence Platform",
                "tagline": "Collaborative Intelligence. Explainable Security. Trusted Decisions.", "api_version": app.version},
        "runtime": {"python": platform.python_version(), "platform": platform.platform(),
                    "machine": platform.machine()},
        "libraries": {"numpy": np.__version__, "pandas": pd.__version__, "xgboost": xgboost.__version__,
                      "scikit-learn": sklearn.__version__, "shap": shap.__version__, "fastapi": fastapi.__version__},
        "models": {
            "loaded": eng is not None, "n_clients": len(client_models),
            "classes": eng.classes if eng else [], "features": eng.features if eng else [],
            "weights_source": model_bundle.weights_source if model_bundle else None,
            "validation_passed": model_bundle.valid if model_bundle else False,
            "manifest_sha256": artifacts.manifest(),
            "provenance": "Deployed 4-class models were trained outside this repository (original training code "
                          "not available). No verified test-set metric exists for them; see README.",
            "serialization_warning": "Client models are pickles written by an older XGBoost version; "
                                     "predictions are regression-tested against the recorded baseline.",
        },
        "aggregation": {"default": aggregation.DEFAULT_STRATEGY, "strategies": list(aggregation.STRATEGIES),
                        "note": "Probability-level ensemble aggregation; not FedAvg."},
        "explainability": {"method": "Permutation SHAP on the ensemble probability function",
                           "background": eng.background_description if eng else None},
        "storage": {"database": core_incidents.default_db_path(),
                    "weights_override": artifacts.WEIGHTS_OVERRIDE_PATH},
        "experiments": {"results_available": os.path.exists(os.path.join(results_dir, "summary.json"))},
        "privacy": "No differential privacy mechanism is implemented; no formal privacy guarantee is claimed.",
        "security": {"authentication": "none (local demonstration deployment)",
                     "cors_origins": CORS_ORIGINS,
                     "autonomous_response": "disabled: response actions are recommendations recorded after analyst approval",
                     "deployment": "Bind to 127.0.0.1 only; not production-secured."},
    }

@app.get("/api/health")
async def health_check():
    return {
        "status": "healthy",
        "models_loaded": len(client_models) > 0,
        "num_clients": len(client_models),
        "classes": list(label_encoder.classes_) if label_encoder else [],
        "features": feature_columns if feature_columns else []
    }

@app.get("/api/features")
async def get_features():
    if feature_columns is None:
        raise HTTPException(status_code=503, detail="Models not loaded")
    return {
        "features": feature_columns,
        "count": len(feature_columns)
    }

@app.get("/api/visualizations")
async def get_visualizations():
    """Return list of available visualizations with metadata"""
    result = []
    for viz in VISUALIZATION_DATA:
        filepath = os.path.join(VIZ_DIR, viz["filename"])
        result.append({
            **viz,
            "available": os.path.exists(filepath),
            "url": f"/static/visualizations/{viz['filename']}"
        })
    return {"visualizations": result, "provenance": VISUALIZATION_PROVENANCE}

@app.get("/api/visualizations/{filename}")
async def get_visualization_image(filename: str):
    """Serve a specific visualization image"""
    filepath = os.path.join(VIZ_DIR, os.path.basename(filename))
    if not os.path.exists(filepath):
        raise HTTPException(status_code=404, detail=f"Visualization '{filename}' not found")
    return FileResponse(filepath, media_type="image/png")

def _active_mask(active_clients):
    """Translate a list of available client ids into a boolean mask (None = all)."""
    if active_clients is None:
        return None
    ids = set(active_clients)
    bad = [i for i in ids if not 0 <= i < len(client_models)]
    if bad:
        raise HTTPException(status_code=400, detail=f"Invalid client ids: {sorted(bad)}")
    if not ids:
        raise HTTPException(status_code=400, detail="active_clients must contain at least one client")
    return np.array([i in ids for i in range(len(client_models))])


def _do_prediction(sample_df, opts: "PredictOptions" = None):
    """Core prediction logic: one pipeline for prediction, explanation and alerting."""
    opts = opts or PredictOptions()
    if len(client_models) == 0 or state.engine is None:
        raise HTTPException(status_code=503, detail="Models not loaded. Please place model files in the models/ directory.")
    if opts.strategy not in aggregation.STRATEGIES:
        raise HTTPException(status_code=400, detail=f"Unknown strategy '{opts.strategy}'. Options: {list(aggregation.STRATEGIES)}")
    if not np.all(np.isfinite(sample_df.values)):
        raise HTTPException(status_code=400, detail="Feature values must be finite numbers")
    if opts.source not in ("manual", "csv_upload"):
        raise HTTPException(status_code=400, detail="source must be 'manual' or 'csv_upload' for this endpoint")

    mask = _active_mask(opts.active_clients)
    pred = state.engine.predict(sample_df, opts.strategy, mask, explain=opts.explain,
                                client_explanations=opts.client_explanations and opts.explain)
    expl = pred.get("explanation")
    alert = None
    # Recurrence is counted per identical feature vector (resubmitting the same flow), never across
    # unrelated submissions.
    import hashlib
    digest = hashlib.sha1(np.asarray(sample_df.values, dtype=float).tobytes()).hexdigest()[:12]
    flow_key = f"{opts.source}:{digest}"
    if opts.record_alert:
        alert = state.engine.record_alert(pred, opts.source, flow_key=flow_key,
                                          flow_info="Analyst-submitted flow features")
    if opts.record_alert:  # analysis-only calls (record_alert=False) are not logged as monitored events
        state.engine.store.record_event({
            "source": opts.source, "simulated": False, "flow_key": flow_key,
            "predicted_class": pred["predicted_class"], "confidence": pred["confidence"],
            "client_agreement": pred["aggregation"]["client_agreement"],
            "mean_js_divergence": pred["aggregation"]["mean_js_divergence"],
            "active_clients": pred["aggregation"]["active_clients"], "strategy": opts.strategy,
            "features": pred["feature_values"], "probabilities": pred["class_probabilities"],
            "prediction_ms": pred["timing_ms"]["prediction"], "explanation_ms": pred["timing_ms"].get("explanation"),
            "alert_id": alert["id"] if alert else None})

    return PredictionResponse(
        predicted_class=pred["predicted_class"],
        confidence=pred["confidence"],
        class_probabilities=pred["class_probabilities"],
        reasons=expl["reasons"] if expl else [],
        shap_plots=generate_shap_plots(expl, opts.include_plots) if expl else {},
        feature_values=pred["feature_values"],
        aggregation=pred["aggregation"],
        client_predictions=pred["client_predictions"],
        explanation=expl,
        alert=alert,
        heuristic_indicators=explain_attack(sample_df.iloc[0]),
        timing_ms=pred["timing_ms"],
    )

@app.post("/api/predict", response_model=PredictionResponse)
def predict_from_values(input_data: FeatureInput):
    """Predict from a list of feature values"""
    if feature_columns is None:
        raise HTTPException(status_code=503, detail="Models not loaded")

    if len(input_data.values) != len(feature_columns):
        raise HTTPException(
            status_code=400,
            detail=f"Expected {len(feature_columns)} features, got {len(input_data.values)}. Features: {feature_columns}"
        )

    sample_df = pd.DataFrame([input_data.values], columns=feature_columns)
    return _do_prediction(sample_df, input_data)

@app.post("/api/predict/text", response_model=PredictionResponse)
def predict_from_text(input_data: TextInput):
    """Predict from comma or space separated text"""
    if feature_columns is None:
        raise HTTPException(status_code=503, detail="Models not loaded")

    text = input_data.text.strip()

    # Try comma-separated first, then space/tab
    if "," in text:
        parts = [p.strip() for p in text.split(",") if p.strip()]
    else:
        parts = text.split()

    try:
        values = [float(p) for p in parts]
    except ValueError:
        raise HTTPException(status_code=400, detail="Could not parse values. Provide numeric values separated by commas or spaces.")

    if len(values) != len(feature_columns):
        raise HTTPException(
            status_code=400,
            detail=f"Expected {len(feature_columns)} features, got {len(values)}. Features: {feature_columns}"
        )

    sample_df = pd.DataFrame([values], columns=feature_columns)
    return _do_prediction(sample_df, input_data)

@app.post("/api/predict/file", response_model=PredictionResponse)
def predict_from_file(file: UploadFile = File(...), strategy: str = aggregation.DEFAULT_STRATEGY,
                      record_alert: bool = True):
    """Predict from uploaded text file"""
    if feature_columns is None:
        raise HTTPException(status_code=503, detail="Models not loaded")

    content = file.file.read()
    try:
        text = content.decode("utf-8").strip()
    except UnicodeDecodeError:
        raise HTTPException(status_code=400, detail="File must be UTF-8 text.")

    # Try comma-separated first, then space/tab
    if "," in text:
        parts = [p.strip() for p in text.split(",") if p.strip()]
    else:
        parts = text.split()

    try:
        values = [float(p) for p in parts]
    except ValueError:
        raise HTTPException(status_code=400, detail="File must contain numeric values separated by commas or spaces.")

    if len(values) != len(feature_columns):
        raise HTTPException(
            status_code=400,
            detail=f"Expected {len(feature_columns)} features, got {len(values)}. Features: {feature_columns}"
        )

    sample_df = pd.DataFrame([values], columns=feature_columns)
    return _do_prediction(sample_df, PredictOptions(strategy=strategy, record_alert=record_alert))

# ============================================================
# MONITORING ENDPOINTS
# ============================================================

@app.get("/api/monitoring/interfaces")
async def get_network_interfaces():
    """Get list of available network interfaces"""
    try:
        interfaces = []
        
        # Try scapy first
        try:
            from scapy.arch import get_if_list
            interfaces = get_if_list()
        except Exception as e:
            print(f"Scapy interface detection failed: {e}")
        
        # Fallback: Try Windows ipconfig or other methods
        if not interfaces:
            import subprocess
            import sys
            
            try:
                if sys.platform == "win32":
                    # On Windows, try to get interfaces from ipconfig
                    result = subprocess.run(
                        ["ipconfig"],
                        capture_output=True,
                        text=True,
                        timeout=5
                    )
                    output = result.stdout
                    interfaces = []
                    for line in output.split('\n'):
                        if "adapter" in line.lower():
                            adapter_name = line.split(':')[0].strip()
                            if adapter_name:
                                interfaces.append(adapter_name)
                else:
                    # On Linux/Mac
                    result = subprocess.run(
                        ["ip", "link", "show"],
                        capture_output=True,
                        text=True,
                        timeout=5
                    )
                    for line in result.stdout.split('\n'):
                        if ':' in line and not line.strip().startswith('link'):
                            parts = line.strip().split(':')
                            if parts and parts[0].strip():
                                interfaces.append(parts[0].strip())
            except Exception as e:
                print(f"Fallback interface detection failed: {e}")
        
        if not interfaces:
            return {
                "interfaces": [],
                "error": "No interfaces detected",
                "message": "Could not retrieve network interfaces. Try running with Administrator privileges."
            }
        
        return {
            "interfaces": list(set(interfaces)),  # Remove duplicates
            "count": len(set(interfaces))
        }
    except Exception as e:
        return {
            "interfaces": [],
            "error": str(e),
            "message": "Could not retrieve interfaces. Make sure Npcap is installed on Windows."
        }

@app.post("/api/monitoring/start")
async def start_monitoring(interface: str):
    """Start monitoring on a specific network interface"""
    try:
        from scapy.arch import get_if_list
        available_interfaces = get_if_list()
        
        if interface not in available_interfaces:
            raise HTTPException(status_code=400, detail=f"Interface '{interface}' not found. Available: {available_interfaces}")
        
        session = monitoring_manager.create_session(interface)
        session.start()
        
        return {
            "status": "started",
            "session_id": session.session_id,
            "interface": interface,
            "message": f"Monitoring started on {interface}"
        }
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/api/monitoring/stop")
async def stop_monitoring(session_id: str = None):
    """Stop monitoring session"""
    try:
        if session_id:
            success = monitoring_manager.stop_session(session_id)
            if not success:
                raise HTTPException(status_code=404, detail=f"Session '{session_id}' not found")
        else:
            # Stop the active session
            active = monitoring_manager.get_active_session()
            if active:
                monitoring_manager.stop_session(active.session_id)
                session_id = active.session_id
            else:
                raise HTTPException(status_code=404, detail="No active monitoring session")
        
        return {
            "status": "stopped",
            "session_id": session_id,
            "message": "Monitoring stopped"
        }
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/api/monitoring/status")
async def get_monitoring_status(session_id: str = None):
    """Get status of monitoring session"""
    try:
        if session_id:
            status = monitoring_manager.get_session_status(session_id)
            if not status:
                raise HTTPException(status_code=404, detail=f"Session '{session_id}' not found")
            return status
        else:
            # Return all sessions
            sessions = monitoring_manager.get_all_sessions()
            active = monitoring_manager.get_active_session()
            return {
                "sessions": sessions,
                "active_session": active.session_id if active else None,
                "total_sessions": len(sessions)
            }
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/api/monitoring/flows")
async def get_monitoring_flows(session_id: str = None):
    """Get flows detected in a monitoring session"""
    try:
        session = None
        if session_id:
            session = monitoring_manager.get_session(session_id)
            if not session:
                raise HTTPException(status_code=404, detail=f"Session '{session_id}' not found")
        else:
            session = monitoring_manager.get_active_session()
            if not session:
                raise HTTPException(status_code=404, detail="No active monitoring session")
        
        flows = session.get_flows()
        return {
            "session_id": session.session_id,
            "interface": session.interface,
            "flows": flows,
            "flow_count": len(flows)
        }
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/api/monitoring/predictions")
async def get_monitoring_predictions(session_id: str = None, limit: int = 20):
    """Get recent predictions from a monitoring session"""
    try:
        session = None
        if session_id:
            session = monitoring_manager.get_session(session_id)
            if not session:
                raise HTTPException(status_code=404, detail=f"Session '{session_id}' not found")
        else:
            session = monitoring_manager.get_active_session()
            if not session:
                raise HTTPException(status_code=404, detail="No active monitoring session")
        
        predictions = session.get_predictions(limit)
        return {
            "session_id": session.session_id,
            "interface": session.interface,
            "predictions": predictions,
            "prediction_count": len(predictions)
        }
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

# ============================================================
# RUN
# ============================================================

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=8000)  # local demonstration only
