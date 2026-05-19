# FedXAI-IDS - How to Run the Project Properly

## Project Structure

```
FEDXAI-IDS/
├── backend/                    # FastAPI backend server
│   ├── main.py                # Main API application
│   ├── requirements.txt        # Python dependencies
│   ├── models/                # Pre-trained federated models
│   │   ├── federated_xgb_client_*.joblib  (x8 client models)
│   │   ├── aggregation_weights.joblib
│   │   ├── label_encoder.joblib
│   │   └── feature_columns.joblib
│   └── venv/                  # Virtual environment
├── frontend/                  # React frontend
│   ├── src/
│   ├── package.json
│   └── vite.config.js
└── fedxai-without-malware.ipynb  # Jupyter notebook for analysis
```

## Quick Start (Full Stack)

### Step 1: Start the Backend

```bash
cd backend
.\venv\Scripts\Activate.ps1          # Activate virtual environment (PowerShell)
# or on Unix: source venv/bin/activate

uvicorn main:app --reload --host 0.0.0.0 --port 8000
```

**Expected Output:**

```
INFO:     Uvicorn running on http://0.0.0.0:8000
INFO:     Application startup complete
Loaded 8 federated models successfully!
Classes: ['DoS', 'Probe', 'Unauthorized_Access']
Features: [list of 79 features]
```

**Access Points:**

- API: http://localhost:8000/api/
- API Docs (Swagger): http://localhost:8000/docs
- Alternative Docs (ReDoc): http://localhost:8000/redoc

### Step 2: Start the Frontend (in a new terminal)

```bash
cd frontend
npm install                # Install dependencies (first time only)
npm run dev               # Start Vite dev server
```

**Expected Output:**

```
VITE v4.x.x  ready in xxx ms
➜  Local:   http://localhost:5173/
```

Then open http://localhost:5173 in your browser.

---

## API Endpoints

### Health Check

```bash
curl http://localhost:8000/api/health
```

### Get Feature List

```bash
curl http://localhost:8000/api/features
```

### Make a Prediction (JSON format)

```bash
curl -X POST http://localhost:8000/api/predict \
  -H "Content-Type: application/json" \
  -d '{"values": [1.0, 2.0, 3.0, ..., 79 values total...]}'
```

### Make a Prediction (Text format)

```bash
curl -X POST http://localhost:8000/api/predict/text \
  -H "Content-Type: application/json" \
  -d '{"text": "1.0,2.0,3.0,...comma or space separated..."}'
```

### Get Visualizations

```bash
curl http://localhost:8000/api/visualizations
```

---

## Development vs Production

### Development (with hot reload)

```bash
cd backend
uvicorn main:app --reload
```

### Production

```bash
cd backend
uvicorn main:app --host 0.0.0.0 --port 8000 --workers 4
```

---

## Troubleshooting

### 1. "ModuleNotFoundError: No module named 'fastapi'"

**Solution:** Ensure venv is activated and dependencies are installed:

```bash
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### 2. "WARNING: Models not loaded!"

**Solution:** Check that all model files exist in `backend/models/`:

- federated_xgb_client_0.joblib through federated_xgb_client_7.joblib
- aggregation_weights.joblib
- label_encoder.joblib
- feature_columns.joblib

### 3. Port 8000 already in use

**Solution:** Use a different port:

```bash
uvicorn main:app --port 8001
```

### 4. Frontend can't connect to backend

**Solution:** Check CORS is enabled (it is by default in main.py) and API is running on correct port

---

## Key Features

### 🔒 Federated Learning

- 8 distributed XGBoost models
- Weighted aggregation for predictions
- Privacy-preserving inference

### 🤖 Explainable AI (XAI)

- SHAP analysis for each prediction
- Waterfall plots showing feature contributions
- Human-readable attack explanations

### 📊 Visualizations

- 14 pre-computed analysis plots
- Feature importance rankings
- PCA and t-SNE projections
- Confusion matrix and correlation heatmap

### 🚀 Real-time Detection

- Sub-100ms inference time
- Network traffic classification
- Multi-class attack detection

---

## Expected Classes

The model detects three attack types:

1. **DoS** - Denial of Service attacks
2. **Probe** - Network scanning/reconnaissance
3. **Unauthorized_Access** - Intrusion attempts

---

## Configuration

Edit `backend/main.py` to customize:

- `NUM_CLIENTS`: Number of federated models (default: 8)
- `CORS` settings: Enable/disable cross-origin requests
- `Port`: Change from 8000
- `Host`: Bind to specific IP (default: 0.0.0.0)

---

## Performance Notes

- **Model Size**: ~500MB (all 8 models)
- **Prediction Latency**: 50-150ms
- **Memory Usage**: ~2GB when running
- **CPU**: Single core sufficient for inference
- **GPU**: Not required (CPU inference is fast enough)

---

## Support

For issues or questions:

1. Check the Swagger docs at http://localhost:8000/docs
2. Review visualization metadata at http://localhost:8000/api/visualizations
3. Check backend logs for detailed error messages
