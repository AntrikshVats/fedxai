# ⛨ FedXAI-IDS — Federated Explainable AI Intrusion Detection System

A full-stack web application for network intrusion detection using **Federated XGBoost** with **SHAP-based Explainable AI**, built on the **CICIDS2017** dataset.

![Python](https://img.shields.io/badge/Python-3.10+-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.115-009688?logo=fastapi&logoColor=white)
![React](https://img.shields.io/badge/React-18-61DAFB?logo=react&logoColor=black)
![XGBoost](https://img.shields.io/badge/XGBoost-2.1-FF6600)
![SHAP](https://img.shields.io/badge/SHAP-0.46-purple)

---

## 📋 Table of Contents

- [Overview](#-overview)
- [Features](#-features)
- [Architecture](#-architecture)
- [Prerequisites](#-prerequisites)
- [Project Structure](#-project-structure)
- [Setup Instructions](#-setup-instructions)
  - [1. Clone / Download](#1-clone--download)
  - [2. Model Files from Kaggle](#2-model-files-from-kaggle)
  - [3. Visualization Images (Optional)](#3-visualization-images-optional)
  - [4. Backend Setup](#4-backend-setup)
  - [5. Frontend Setup](#5-frontend-setup)
- [Running the Application](#-running-the-application)
- [API Endpoints](#-api-endpoints)
- [Attack Classes](#-attack-classes)
- [Input Features](#-input-features)
- [XAI Components](#-xai-components)
- [Tech Stack](#-tech-stack)

---

## 🔬 Overview

FedXAI-IDS simulates a **Federated Learning** scenario where **8 independent XGBoost clients** are trained on partitions of the CICIDS2017 dataset. Predictions are made by aggregating outputs using **performance-weighted averaging**. Every prediction comes with comprehensive **SHAP explainability reports**, including waterfall plots, feature contribution charts, and human-readable security analysis.

**Key Metrics:**
| Metric | Value |
|--------|-------|
| Accuracy | ~99%+ |
| Federated Clients | 8 |
| Features Used | 15 (selected from 52) |
| Attack Classes | 3 (DoS, Probe, Unauthorized Access) |
| Training Samples | 2.5M+ |
| XAI Method | SHAP TreeExplainer |

---

## ✨ Features

- **3 Input Modes** — Manual form entry, clipboard paste, or `.txt` file upload
- **Sample Data Buttons** — Instantly load example DoS, Probe, or Unauthorized Access traffic
- **Real-time Predictions** — Federated XGBoost ensemble with confidence scores
- **SHAP Waterfall Plots** — Per-prediction feature contribution breakdown
- **Feature Contribution Charts** — Visual SHAP value bar charts
- **Top Contributing Features Table** — Ranked by SHAP magnitude with direction indicators
- **Human-Readable Security Analysis** — Natural language behavioral indicators
- **Class Probabilities** — Animated bars for all 3 attack classes
- **Visualization Gallery** — 14 pre-training visualizations with expert inferences
- **Dark Cybersecurity Theme** — Glassmorphism, gradient accents, grid background, glow effects
- **Responsive Design** — Works on desktop and mobile

---

## 🏗 Architecture

```
┌──────────────────────┐        ┌──────────────────────────────┐
│   React Frontend     │  ───►  │      FastAPI Backend          │
│   (Vite, Port 5173)  │  API   │      (Uvicorn, Port 8000)     │
│                      │  Proxy │                                │
│  • Predict Page      │        │  • Federated XGBoost (8 models)│
│  • Visualizations    │        │  • SHAP TreeExplainer          │
│  • About Page        │        │  • Static viz images           │
└──────────────────────┘        └──────────────────────────────┘
```

---

## 📦 Prerequisites

- **Python 3.10+** — [Download](https://www.python.org/downloads/)
- **Node.js 18+** — [Download](https://nodejs.org/)
- **npm** (comes with Node.js)
- **pip** (comes with Python)

---

## 📁 Project Structure

```
FEDXAI-IDS(cns_final_project)/
│
├── README.md                          # This file
├── code.py                            # Model training & XAI code (Kaggle)
├── fedxai-without-malware.ipynb       # Jupyter notebook (EDA + training)
│
├── backend/
│   ├── main.py                        # FastAPI application
│   ├── requirements.txt               # Python dependencies
│   ├── models/                        # ← Place model files here
│   │   ├── federated_xgb_client_0.joblib
│   │   ├── federated_xgb_client_1.joblib
│   │   ├── ... (through client_7)
│   │   ├── label_encoder.joblib
│   │   ├── aggregation_weights.joblib
│   │   └── feature_columns.joblib
│   └── static/
│       └── visualizations/            # ← Place visualization PNGs here
│
└── frontend/
    ├── package.json
    ├── vite.config.js
    ├── index.html
    ├── public/
    │   └── vite.svg
    └── src/
        ├── main.jsx
        ├── App.jsx
        ├── index.css
        └── pages/
            ├── PredictPage.jsx
            ├── VisualizationsPage.jsx
            └── AboutPage.jsx
```

---

## 🚀 Setup Instructions

### 1. Clone / Download

```bash
cd "FEDXAI-IDS(cns_final_project)"
```

### 2. Model Files from Kaggle

The trained models are saved when you run `code.py` on Kaggle. Download the following output files from your Kaggle notebook and place them in `backend/models/`:

| File | Description |
|------|-------------|
| `federated_xgb_client_0.joblib` | Federated client 0 model |
| `federated_xgb_client_1.joblib` | Federated client 1 model |
| `federated_xgb_client_2.joblib` | Federated client 2 model |
| `federated_xgb_client_3.joblib` | Federated client 3 model |
| `federated_xgb_client_4.joblib` | Federated client 4 model |
| `federated_xgb_client_5.joblib` | Federated client 5 model |
| `federated_xgb_client_6.joblib` | Federated client 6 model |
| `federated_xgb_client_7.joblib` | Federated client 7 model |
| `label_encoder.joblib` | Fitted LabelEncoder (DoS, Probe, Unauthorized_Access) |
| `aggregation_weights.joblib` | Client aggregation weights (F1 × size) |
| `feature_columns.joblib` | List of 15 feature column names |

> **How to get these files:**
> 1. Open your Kaggle notebook
> 2. Run all cells (the `code.py` section saves models at the end)
> 3. Go to the **Output** tab of your notebook
> 4. Download all `.joblib` files
> 5. Copy them into `backend/models/`

### 3. Visualization Images (Optional)

To display pre-training visualizations on the Visualizations page, save the plot outputs from your notebook as PNG files and place them in `backend/static/visualizations/`:

```
class_distribution_bar.png
class_distribution_pie.png
feature_histograms.png
feature_boxplots.png
correlation_matrix.png
feature_importance.png
pca_visualization.png
tsne_visualization.png
confusion_matrix.png
shap_summary.png
shap_waterfall.png
class_shap_dos.png
class_shap_probe.png
class_shap_unauth.png
```

> **Note:** The Visualizations page works even without these images — it shows placeholder cards with the inference text.

### 4. Backend Setup

```bash
# Navigate to backend
cd backend

# (Optional) Create a virtual environment
python -m venv venv

# Activate virtual environment
# Windows:
venv\Scripts\activate
# macOS/Linux:
# source venv/bin/activate

# Install dependencies
pip install -r requirements.txt
```

### 5. Frontend Setup

```bash
# Navigate to frontend
cd frontend

# Install dependencies
npm install
```

---

## 🏃 Running the Application

You need **two terminal windows** — one for the backend, one for the frontend.

### Terminal 1 — Backend

```bash
cd backend
python main.py
```

The API server starts at: **http://localhost:8000**

You should see:
```
Loaded 8 federated models successfully!
Classes: ['DoS', 'Probe', 'Unauthorized_Access']
Features: ['Flow_IAT_Max', 'Bwd_Packet_Length_Min', ...]
INFO:     Uvicorn running on http://0.0.0.0:8000
```

### Terminal 2 — Frontend

```bash
cd frontend
npm run dev
```

The frontend starts at: **http://localhost:5173**

### Open the App

Open **http://localhost:5173** in your browser.

---

## 🔌 API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/api/health` | Health check, shows loaded models & classes |
| `GET` | `/api/features` | Returns list of 15 feature names |
| `POST` | `/api/predict` | Predict from JSON array of 15 feature values |
| `POST` | `/api/predict/text` | Predict from comma/space-separated text |
| `POST` | `/api/predict/file` | Predict from uploaded `.txt` file |
| `GET` | `/api/visualizations` | List all visualization metadata |
| `GET` | `/api/visualizations/{filename}` | Serve a visualization image |

### Example — Predict via cURL

```bash
curl -X POST http://localhost:8000/api/predict \
  -H "Content-Type: application/json" \
  -d '{"values": [28, 0, 0, 252, 42969.45, 98.42, 160, 0, 1244480.0, 144, 596, 0, 7246.38, 8, 1]}'
```

### Example — Predict via Text

```bash
curl -X POST http://localhost:8000/api/predict/text \
  -H "Content-Type: application/json" \
  -d '{"text": "28, 0, 0, 252, 42969.45, 98.42, 160, 0, 1244480.0, 144, 596, 0, 7246.38, 8, 1"}'
```

---

## 🎯 Attack Classes

| Class | Color | Description |
|-------|-------|-------------|
| **DoS** | 🔴 Red | Denial of Service — DDoS, Hulk, GoldenEye, Slowloris, SlowHTTPTest |
| **Probe** | 🟡 Amber | Scanning & Reconnaissance — Port Scans |
| **Unauthorized Access** | 🔵 Blue | Normal/Benign traffic and SSH/FTP-Patator attempts |

---

## 📋 Input Features

The model uses **15 selected features** (from the original 52 in CICIDS2017):

| # | Feature | Description |
|---|---------|-------------|
| 1 | `Flow_IAT_Max` | Maximum inter-arrival time between flows |
| 2 | `Bwd_Packet_Length_Min` | Minimum backward packet length |
| 3 | `Active_Min` | Minimum active time |
| 4 | `Init_Win_bytes_backward` | Initial TCP window size (backward) |
| 5 | `Bwd_Packets_s` | Backward packets per second |
| 6 | `Packet_Length_Mean` | Mean packet length |
| 7 | `Fwd_Header_Length` | Forward header length |
| 8 | `Fwd_IAT_Min` | Minimum forward inter-arrival time |
| 9 | `Flow_Bytes_s` | Flow bytes per second |
| 10 | `Bwd_IAT_Total` | Total backward inter-arrival time |
| 11 | `Max_Packet_Length` | Maximum packet length |
| 12 | `Min_Packet_Length` | Minimum packet length |
| 13 | `Flow_Packets_s` | Flow packets per second |
| 14 | `Total_Fwd_Packets` | Total forward packets |
| 15 | `PSH_Flag_Count` | TCP Push flag count |

---

## 🧠 XAI Components

| Component | Location | Description |
|-----------|----------|-------------|
| SHAP Waterfall Plot | Predict page | Per-sample feature contribution decomposition |
| Feature Contribution Chart | Predict page | Bar chart of SHAP values sorted by magnitude |
| Top Contributing Features | Predict page | Table with feature, value, SHAP value, direction |
| Human-Readable Analysis | Predict page | Natural language behavioral indicators |
| Class Probabilities | Predict page | Animated confidence bars per class |
| SHAP Summary Plot | Visualizations page | Global feature importance distribution |
| Class-wise SHAP | Visualizations page | Separate SHAP for DoS, Probe, Unauthorized Access |
| Feature Importance | Visualizations page | Averaged across 8 federated clients |
| Confusion Matrix | Visualizations page | Model performance visualization |
| PCA / t-SNE | Visualizations page | Dimensionality reduction visualizations |

---

## 🛠 Tech Stack

| Layer | Technology |
|-------|-----------|
| ML Framework | XGBoost 2.1 |
| Explainability | SHAP 0.46 |
| Backend | FastAPI + Uvicorn |
| Frontend | React 18 + Vite 5 |
| Routing | React Router 6 |
| Styling | Custom CSS (Glassmorphism dark theme) |
| Fonts | Inter + JetBrains Mono (Google Fonts) |
| Dataset | CICIDS2017 (UNB, Canada) |

---

## 📝 License

This project is for academic/educational purposes (CNS Final Project).
