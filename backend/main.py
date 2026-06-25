"""
FedXAI-IDS Backend API
FastAPI server for Federated XGBoost Intrusion Detection System
with SHAP Explainability
"""

import os
import io
import json
import base64
import warnings
import traceback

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

# ============================================================
# APP SETUP
# ============================================================

app = FastAPI(
    title="FedXAI-IDS API",
    description="Federated XGBoost Intrusion Detection System with Explainable AI",
    version="1.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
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
NUM_CLIENTS = 8

# ============================================================
# LOAD MODELS
# ============================================================

def load_models():
    global client_models, agg_weights, label_encoder, feature_columns, shap_explainer

    try:
        # Load client models
        client_models = []
        for i in range(NUM_CLIENTS):
            model_path = os.path.join(MODELS_DIR, f"federated_xgb_client_{i}.joblib")
            if os.path.exists(model_path):
                client_models.append(joblib.load(model_path))

        if len(client_models) == 0:
            print("WARNING: No client models found in models/ directory!")
            print(f"Looking in: {MODELS_DIR}")
            return False

        # Load aggregation weights
        weights_path = os.path.join(MODELS_DIR, "aggregation_weights.joblib")
        if os.path.exists(weights_path):
            agg_weights = joblib.load(weights_path)
        else:
            # Equal weights if file not found
            agg_weights = np.ones(len(client_models)) / len(client_models)

        # Load label encoder
        encoder_path = os.path.join(MODELS_DIR, "label_encoder.joblib")
        if os.path.exists(encoder_path):
            label_encoder = joblib.load(encoder_path)
        else:
            print("WARNING: label_encoder.joblib not found!")
            return False

        # Load feature columns
        features_path = os.path.join(MODELS_DIR, "feature_columns.joblib")
        if os.path.exists(features_path):
            feature_columns = joblib.load(features_path)
        else:
            print("WARNING: feature_columns.joblib not found!")
            return False

        # Create SHAP explainer from best model (first one as fallback)
        shap_explainer = shap.Explainer(client_models[0])

        print(f"Loaded {len(client_models)} federated models successfully!")
        print(f"Classes: {list(label_encoder.classes_)}")
        print(f"Features: {feature_columns}")
        return True
    except Exception as e:
        print(f"Error loading models: {e}")
        traceback.print_exc()
        return False

# ============================================================
# FEDERATED PREDICTION
# ============================================================

def federated_predict_proba(X_input):
    """Weighted average prediction from all federated clients"""
    total = None
    for model, weight in zip(client_models, agg_weights):
        probs = model.predict_proba(X_input)
        if total is None:
            total = weight * probs
        else:
            total += weight * probs
    return total

# ============================================================
# HUMAN READABLE EXPLANATION
# ============================================================

def explain_attack(sample_row):
    """Generate human-readable reasons for the prediction"""
    reasons = []

    feature_values = {}
    for col in feature_columns:
        if col in sample_row.index:
            feature_values[col] = float(sample_row[col])

    if feature_values.get("Flow_IAT_Max", 0) > 10000:
        reasons.append("Long packet inactivity intervals detected — may indicate slow attack patterns")
    if feature_values.get("Flow_Bytes_s", 0) > 100000:
        reasons.append("Extremely high traffic rate — characteristic of volumetric attacks")
    if feature_values.get("Flow_Packets_s", 0) > 5000:
        reasons.append("Abnormally high packet frequency — possible flooding behavior")
    if feature_values.get("Packet_Length_Mean", 0) > 1000:
        reasons.append("Large average packet payload — potential data exfiltration")
    if feature_values.get("Bwd_Packets_s", 0) > 1000:
        reasons.append("High backward traffic intensity — unusual response patterns")
    if feature_values.get("PSH_Flag_Count", 0) > 5:
        reasons.append("Suspicious push flag activity — possible exploit delivery")
    if feature_values.get("Total_Fwd_Packets", 0) > 1000:
        reasons.append("High forward packet count — scanning or brute force indicator")
    if feature_values.get("Bwd_Packet_Length_Min", 0) == 0:
        reasons.append("Zero-length backward packets — reconnaissance signature")

    if len(reasons) == 0:
        reasons.append("Traffic appears relatively normal but matched known attack signatures")

    return reasons

# ============================================================
# SHAP GENERATION
# ============================================================

def generate_shap_plots(sample_df, pred_class_idx):
    """Generate SHAP waterfall and force plots as base64 images"""
    plots = {}

    try:
        # Get SHAP values
        shap_values_obj = shap_explainer(sample_df)

        # Create waterfall plot
        single_explanation = shap.Explanation(
            values=shap_values_obj.values[0, :, pred_class_idx],
            base_values=shap_values_obj.base_values[0, pred_class_idx],
            data=sample_df.values[0],
            feature_names=sample_df.columns.tolist()
        )

        # Waterfall Plot
        fig_waterfall = plt.figure(figsize=(12, 8))
        shap.plots.waterfall(single_explanation, max_display=15, show=False)
        plt.tight_layout()

        buf = io.BytesIO()
        fig_waterfall.savefig(buf, format="png", dpi=120, bbox_inches="tight",
                             facecolor="#0a0a1a", edgecolor="none")
        buf.seek(0)
        plots["waterfall"] = base64.b64encode(buf.read()).decode("utf-8")
        plt.close(fig_waterfall)

        # Force Plot (as bar chart of SHAP values)
        fig_bar = plt.figure(figsize=(12, 6))
        shap_vals = shap_values_obj.values[0, :, pred_class_idx]
        feature_names = sample_df.columns.tolist()

        sorted_idx = np.argsort(np.abs(shap_vals))[::-1]
        sorted_vals = shap_vals[sorted_idx]
        sorted_names = [feature_names[i] for i in sorted_idx]

        colors = ["#ef4444" if v > 0 else "#3b82f6" for v in sorted_vals]
        plt.barh(range(len(sorted_vals)), sorted_vals, color=colors)
        plt.yticks(range(len(sorted_names)), sorted_names)
        plt.xlabel("SHAP Value (impact on model output)", color="white")
        plt.title("Feature Contributions to Prediction", color="white", fontsize=14)
        plt.gca().invert_yaxis()
        plt.gca().set_facecolor("#0a0a1a")
        fig_bar.patch.set_facecolor("#0a0a1a")
        plt.gca().tick_params(colors="white")
        plt.gca().xaxis.label.set_color("white")
        plt.gca().spines['bottom'].set_color('#333')
        plt.gca().spines['left'].set_color('#333')
        plt.gca().spines['top'].set_visible(False)
        plt.gca().spines['right'].set_visible(False)
        plt.tight_layout()

        buf2 = io.BytesIO()
        fig_bar.savefig(buf2, format="png", dpi=120, bbox_inches="tight",
                        facecolor="#0a0a1a", edgecolor="none")
        buf2.seek(0)
        plots["force"] = base64.b64encode(buf2.read()).decode("utf-8")
        plt.close(fig_bar)

        # Top contributing features
        top_features = []
        for idx in sorted_idx[:10]:
            top_features.append({
                "feature": feature_names[idx],
                "value": float(sample_df.values[0][idx]),
                "shap_value": float(shap_vals[idx]),
                "direction": "increases" if shap_vals[idx] > 0 else "decreases"
            })
        plots["top_features"] = top_features

    except Exception as e:
        print(f"SHAP error: {e}")
        traceback.print_exc()
        plots["error"] = str(e)

    return plots

# ============================================================
# PYDANTIC MODELS
# ============================================================

class FeatureInput(BaseModel):
    """Input for prediction - list of feature values"""
    values: List[float]

class TextInput(BaseModel):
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
        "name": "class_shap_dos",
        "title": "Class-wise SHAP: DoS & DDoS",
        "description": "SHAP summary for DoS & DDoS class predictions.",
        "inference": "For DoS attacks, high Flow_Bytes_s and Flow_Packets_s are the strongest indicators.",
        "category": "Explainability (XAI)",
        "filename": "class_shap_dos.png"
    },
    {
        "name": "class_shap_probe",
        "title": "Class-wise SHAP: Port Scanning",
        "description": "SHAP summary for Port Scanning predictions.",
        "inference": "Port Scanning attacks are identified by low Bwd_Packet_Length_Min.",
        "category": "Explainability (XAI)",
        "filename": "class_shap_probe.png"
    },
    {
        "name": "class_shap_unauth",
        "title": "Class-wise SHAP: Normal Traffic",
        "description": "SHAP summary for Normal Traffic predictions.",
        "inference": "Normal Traffic is characterized by moderate flow rates.",
        "category": "Explainability (XAI)",
        "filename": "class_shap_unauth.png"
    }
]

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
    
    return ModelStatusResponse(
        global_status=global_status,
        num_clients=len(client_models),
        models=models_info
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
    global agg_weights, client_models
    
    if len(req.weights) != len(client_models):
        raise HTTPException(
            status_code=400, 
            detail=f"Expected {len(client_models)} weights, got {len(req.weights)}"
        )
        
    agg_weights = np.array(req.weights)
    
    if req.save_to_disk:
        weights_path = os.path.join(MODELS_DIR, "aggregation_weights.joblib")
        try:
            joblib.dump(agg_weights, weights_path)
        except Exception as e:
            raise HTTPException(status_code=500, detail=f"Failed to save weights to disk: {str(e)}")
            
    return {"status": "success", "message": "Weights updated successfully."}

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
    return {"visualizations": result}

@app.get("/api/visualizations/{filename}")
async def get_visualization_image(filename: str):
    """Serve a specific visualization image"""
    filepath = os.path.join(VIZ_DIR, filename)
    if not os.path.exists(filepath):
        raise HTTPException(status_code=404, detail=f"Visualization '{filename}' not found")
    return FileResponse(filepath, media_type="image/png")

def _do_prediction(sample_df):
    """Core prediction logic"""
    if len(client_models) == 0:
        raise HTTPException(status_code=503, detail="Models not loaded. Please place model files in the models/ directory.")

    # Run federated prediction
    probs = federated_predict_proba(sample_df)
    pred_idx = int(np.argmax(probs, axis=1)[0])
    pred_label = label_encoder.inverse_transform([pred_idx])[0]
    confidence = float(np.max(probs))

    # Class probabilities
    class_probs = {}
    for i, cls in enumerate(label_encoder.classes_):
        class_probs[cls] = float(probs[0][i])

    # Human readable reasons
    sample_row = sample_df.iloc[0]
    reasons = explain_attack(sample_row)

    # SHAP analysis
    shap_plots = generate_shap_plots(sample_df, pred_idx)

    # Feature values
    feat_vals = {}
    for col in feature_columns:
        feat_vals[col] = float(sample_df[col].values[0])

    return PredictionResponse(
        predicted_class=pred_label,
        confidence=confidence,
        class_probabilities=class_probs,
        reasons=reasons,
        shap_plots=shap_plots,
        feature_values=feat_vals
    )

@app.post("/api/predict", response_model=PredictionResponse)
async def predict_from_values(input_data: FeatureInput):
    """Predict from a list of feature values"""
    if feature_columns is None:
        raise HTTPException(status_code=503, detail="Models not loaded")

    if len(input_data.values) != len(feature_columns):
        raise HTTPException(
            status_code=400,
            detail=f"Expected {len(feature_columns)} features, got {len(input_data.values)}. Features: {feature_columns}"
        )

    sample_df = pd.DataFrame([input_data.values], columns=feature_columns)
    return _do_prediction(sample_df)

@app.post("/api/predict/text", response_model=PredictionResponse)
async def predict_from_text(input_data: TextInput):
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
    return _do_prediction(sample_df)

@app.post("/api/predict/file", response_model=PredictionResponse)
async def predict_from_file(file: UploadFile = File(...)):
    """Predict from uploaded text file"""
    if feature_columns is None:
        raise HTTPException(status_code=503, detail="Models not loaded")

    content = await file.read()
    text = content.decode("utf-8").strip()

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
    return _do_prediction(sample_df)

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
    uvicorn.run(app, host="0.0.0.0", port=8000)
