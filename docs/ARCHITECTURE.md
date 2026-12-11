# TrustMesh architecture

TrustMesh — A Federated, Explainable AI-Powered Cybersecurity and Threat Intelligence Platform.

```mermaid
flowchart LR
  subgraph Sources
    A[network_agent/sniffer.py<br/>Scapy capture, flow features] -- "POST /api/monitoring/events<br/>mode=live | scripted_demo" --> API
    R[Dataset replay<br/>SIMULATED] --> API
    U[Analyst UI<br/>React + Vite] -- "/api/*" --> API
    C[CSV upload] --> API
  end
  subgraph API[FastAPI backend]
    M[main.py + routers]
    E[core.engine<br/>one pipeline]
    AG[core.aggregation<br/>weighted, uniform,<br/>median, trimmed mean]
    X[core.explain<br/>ensemble permutation SHAP<br/>client TreeSHAP]
    RK[core.risk + core.mitre]
    S[(SQLite<br/>alerts, incidents,<br/>notes, actions, audit)]
    MM[monitoring_manager<br/>sessions]
    M --> E --> AG
    E --> X
    E --> RK --> S
    M --> MM
  end
  subgraph Artifacts[Read-only artifacts]
    MD[backend/models<br/>8 XGBoost clients<br/>weights, label encoder, features]
    EX[experiments/results<br/>JSON / CSV]
  end
  AG --> MD
  M --> EX
  RUN[scripts/run_experiments.py] --> EX
```

## Prediction pipeline (core/engine.py)

Every entry point (manual detection, what-if, monitoring event, replay, CSV) goes through `Engine.predict`:

1. **Client probabilities.** `predict_proba` of each of the 8 clients gives P with shape (8, n, 4).
2. **Aggregation.** `aggregate(P, strategy, weights, active)` combines the available clients. With all clients and the default `weighted` strategy, the result is bit-identical to the original implementation (regression-tested).
3. **Consensus.** Per-client votes, agreement with the ensemble, and the dissenting clients.
4. **Explanation.** Permutation SHAP of `f(x) = aggregate(client_probs(x))`, the same function as step 2, against a fixed 40-flow background. The test suite verifies that `base + sum(contributions) == displayed probability`.
5. **Alert** (non-normal predictions only, and only when requested):
   - the risk score, with each component recorded;
   - severity, plus a review flag when confidence is below 0.6 or client agreement below 0.75;
   - MITRE mapping, noting which listed evidence features appear among the top SHAP features.

   The alert is stored with its `source` and a `simulated` flag.

## Data integrity rules

- **Model files are never written.** `backend/models/*` is opened read-only. Weight edits go to `backend/data/aggregation_weights_override.json`, and a SHA-256 test fails if any protected file changes.
- **Simulated inputs stay labelled.** Monitoring sessions have a `mode` (`live`, `replay` or `scripted_demo`), and every stored prediction and alert carries `simulated`. The agent sends template events only when `DEMO_SCRIPTED_MODE=True`, and then with `mode=scripted_demo`.
- **No path-traversal downloads.** Research files are served only from `experiments/results` with a `.json`/`.csv` whitelist.

## Frontend

React 18 + react-router 6, no UI or chart libraries.
- `api.js` holds a fetch wrapper and the `useApi` (loading, error, polling) and `useAction` hooks.
- `components/charts.jsx` has the SVG charts: bar, column, stacked, line with crosshair, heatmap and waterfall, each with a hover tooltip.

The class colours are a categorical palette validated for colour-vision deficiency against the dark surface (`#111C2E`). Severity uses the reserved status colours, always together with an icon and a text label.

Pages: Security Overview, Live Monitoring, Incident Management, Threat Detection, Explainable AI, Trust Center (tabs A–F), Federated Network, Research & Experiments, Models & Performance, System Information.
