# TrustMesh

**TrustMesh — A Federated, Explainable AI-Powered Cybersecurity and Threat Intelligence Platform**

*Collaborative Intelligence. Explainable Security. Trusted Decisions.*

TrustMesh brings four capabilities together in one local platform:

- **Federated learning:** eight independently trained XGBoost clients, combined by a server-side aggregation rule.
- **Explainable AI:** SHAP explanations computed on the exact federated decision that is shown.
- **Network intrusion detection:** flows classified as DDoS, DoS, Port Scanning or Normal Traffic.
- **Security operations:** risk-scored alerts, MITRE ATT&CK context, incident management, threat hunting and model-health monitoring.

It also supports reproducible research experiments on federated behaviour.

TrustMesh scores network flows with **eight independently trained XGBoost clients** whose class probabilities are combined by a server-side aggregation rule. It explains every prediction on the exact function that produced it, turns threats into risk-scored alerts with MITRE ATT&CK context, and gives analysts an incident workflow with human-approved response recommendations. A **Federated Intelligence & Trust Center** shows how far the federated decision can be trusted: client consensus, divergence, explanation agreement, aggregation robustness and what-if analysis.

> **Honest scope, read first**
> - **Aggregation is probability-level soft voting (an ensemble), not FedAvg.** No model parameters are averaged.
> - **The deployed 4-class models were trained outside this repository.** The training code in `fedxai-without-malware.ipynb` / `code.txt` produces a *different*, 3-class model. **No verified test-set metric exists for the deployed models**, and the earlier "99%+" claim has been withdrawn. What *is* measured here is documented in [docs/EXPERIMENTS.md](docs/EXPERIMENTS.md).
> - **No differential privacy is implemented**, and no privacy guarantee is claimed.
> - **Simulated inputs are always labelled.** Dataset replay, Attack Scenario Lab runs and the agent's optional scripted demo templates are flagged `SIMULATED` in the API, the database and the UI.
> - **Production and experimental models are separate.** All product predictions use the 8 frozen production clients in `backend/models/`; experimental clients in `experiments/models/` are used only for the research experiments.

## Contents
- [Features](#features)
- [Quick start (macOS)](#quick-start-macos)
- [Manual installation](#manual-installation)
- [Demonstration workflow](#demonstration-workflow)
- [Repository layout](#repository-layout)
- [Testing](#testing)
- [Known limitations](#known-limitations)
- [Naming note](#naming-note)
- Further documentation: [Architecture](docs/ARCHITECTURE.md) · [API](docs/API.md) · [Experiments & results](docs/EXPERIMENTS.md) · Screenshots and the E2E click-through log: [docs/screenshots/](docs/screenshots/)

## Features

| Area | What it does |
|---|---|
| Federated detection | 8 frozen XGBoost clients; aggregation by weighted (original), uniform, median or trimmed-mean soft voting; configurable client availability |
| Explainable AI | Permutation SHAP on the *aggregated ensemble* probability (same strategy and clients as the displayed prediction; additivity verified per request) plus exact client-level TreeSHAP for comparison |
| Trust Center | Client consensus, evidence-based client health indicators (no invented score), cross-client SHAP rank agreement (Kendall τ), aggregation playground, what-if simulator, research insights |
| Security intelligence | Transparent rule-based risk score, severity bands, analyst-review flag on uncertain predictions, class-level MITRE ATT&CK mapping with observed evidence features |
| Incident management | SQLite store: alerts (acknowledge, dismiss, re-open), incidents (validated status transitions, assignee, severity, resolution), notes, playbook actions that need approval, append-only audit log |
| Monitoring | Network agent (Scapy) sends measured flow features to the API; simulated dataset replay; batch CSV analysis; configurable explanation at ingest (`always` / `threats` / `none` = on demand) |
| Attack Scenario Lab | Deterministic SYNTHETIC scenarios (DDoS flood, DoS exhaustion, port scan, multi-stage, normal baseline) with intensity and feature profiles; step-wise playback (start, pause, resume, reset); expected vs predicted timeline, client votes, risk, latency, on-demand SHAP. No traffic is generated |
| Threat Hunting & Forensics | Search stored alerts by text, class, severity, confidence, time, input type and incident link; investigation view (features, probabilities, consensus, SHAP, ATT&CK evidence, notes, audit); JSON/CSV report and CSV hunt export |
| Model Health & Drift | PSI and KS drift per feature against a reference dataset, prediction-mix drift, client availability and divergence, prediction and explanation latency, computed from the logged scored events |
| Research | Reproducible runner: IID vs Dirichlet non-IID clients, aggregation comparison, label-flip poisoning, client dropout, disagreement-as-trust-signal, production robustness and latency; JSON/CSV outputs downloadable from the UI |
| Integrity | SHA-256 manifest of the protected model files, 22 artifact consistency checks, regression tests against recorded baseline predictions |

## Quick start (macOS)

Requirements: **Python ≥ 3.11** (numpy 2.3; tested with 3.12.7), **Node.js ≥ 18** (tested with 20.20), Google Chrome or Safari.

```bash
./start_macos.sh
```

This creates `backend/venv` if needed, installs dependencies, starts the API on http://127.0.0.1:8000 (docs at `/docs`) and the UI on http://127.0.0.1:5173. Press Ctrl+C to stop both.

## Manual installation

```bash
# Backend
cd backend
python3.12 -m venv venv
./venv/bin/pip install -r requirements-dev.txt        # runtime + pytest/httpx
./venv/bin/python -m uvicorn main:app --host 127.0.0.1 --port 8000

# Frontend (second terminal)
cd frontend
npm install
npm run dev                                           # http://127.0.0.1:5173 (proxies /api to :8000)

# Optional: live capture agent (third terminal, needs root)
cd network_agent
sudo ../backend/venv/bin/python sniffer.py            # set NETWORK_INTERFACE in config.py, e.g. "lo0"

# Optional: regenerate research results (~30 s on Apple Silicon)
cd backend
./venv/bin/python scripts/validate_local_dataset.py
./venv/bin/python scripts/run_experiments.py
```

Windows launchers (`start_backend.*`, `start_demo.*`) from the original project are still present.

Runtime state (SQLite database, weight overrides) is written to `backend/data/`, which is gitignored. Set `FEDXAI_DATA_DIR` to use another location.

## Demonstration workflow

1. **Security Overview.** Start here: alert counts, severities, incidents and model integrity, all read live from the backend.
2. **Threat Detection.** Load the *DDoS* reference flow and click **Analyse flow**. You get the ensemble decision, class probabilities, the explanation waterfall, all 8 client votes, and a new alert with its risk components and MITRE technique.
3. **Trust Center:**
   - **A · Client Consensus:** per-client probability vectors, and whether clients agree on *why*.
   - **D · Aggregation Playground:** click clients to make them unavailable; compare all four strategies side by side.
   - **E · What-if Simulator:** the preloaded example changes one feature (`Init_Win_bytes_backward`) of a Normal flow and shows the decision, risk and client votes change.
   - **C · Federated Explainability:** Kendall τ heatmap and consensus feature ranking.
4. **Live Monitoring.** Start a **simulated replay** of `local_dataset` (shown with SIMULATED banners). Watch events, alerts and accuracy against the dataset labels stream in. For genuine traffic, run the agent (see above).
5. **Incident Management.** Filter to *simulated only* or *genuine only*, select alerts, create an incident, add a note, approve and complete a recommended action, then resolve with a summary. The audit trail records each step.
6. **Research & Experiments.** IID vs non-IID, poisoning, dropout and dataset validation, each with downloadable raw results.
7. **Attack Scenario Lab.** Pick *Multi-stage intrusion*, intensity *high*, then press **Start** (Pause and Resume work mid-run). Click an event in the timeline to see its expected vs predicted class, client votes, risk and latency, and press **Explain this event**.
8. **Threat Hunting.** Filter to *Simulated only* and class *DDoS*, open an alert, compute its explanation, re-score its consensus, add a forensic note (for alerts in an incident), and download the JSON or CSV report.
9. **Model Health & Drift.** Compare recent events with the `attack_examples` reference: per-feature PSI with warnings, prediction-mix drift, client availability and divergence, and latency.
10. **Models & Performance.** Measured metrics and confusion matrices on the two local labelled sets, with their limitations, plus artifact validation and the SHA-256 manifest.

## Repository layout

```
backend/
  main.py                  FastAPI app: prediction, models, federation analysis, legacy monitoring routes
  core/                    framework-independent logic
    artifacts.py           read-only model loading, validation, weight overrides
    aggregation.py         soft-voting strategies, dropout simulation
    engine.py              single prediction -> explanation -> alert pipeline
    explain.py             ensemble permutation SHAP, client TreeSHAP
    metrics.py             metric suite, calibration, client contributions
    experiments.py         partitions, training, disagreement analysis, rank consistency
    risk.py / mitre.py     risk policy, ATT&CK mappings, playbooks
    incidents.py           SQLite SOC store
    datasets.py            local labelled data + provenance notes
    scenarios.py           deterministic synthetic scenario generator (Attack Scenario Lab)
    drift.py               PSI / KS drift statistics
  routers/                 soc.py, trust.py, research.py, monitoring_events.py, scenarios.py, hunt.py, observatory.py
  monitoring_manager.py    monitoring sessions (live / replay / scripted_demo)
  scripts/                 record_baseline.py, validate_local_dataset.py, run_experiments.py
  tests/                   106 tests (pytest)
  models/                  8 frozen client models + metadata  (PROTECTED, never written)
frontend/src/
  App.jsx, api.js, index.css
  components/              ui.jsx, charts.jsx (dependency-free SVG charts), domain.jsx
  pages/                   13 pages (Overview, Monitoring, Incidents, Threat Hunting, Detection, XAI,
                           Attack Scenario Lab, Trust Center, Federated Network, Research, Models,
                           Model Health & Drift, System)
network_agent/             sniffer.py, flow_features.py, config.py
experiments/results/       experiment outputs (JSON/CSV);  experiments/models/: experimental clients
docs/                      ARCHITECTURE.md, API.md, EXPERIMENTS.md
```

## Testing

```bash
cd backend && ./venv/bin/python -m pytest -q        # 106 tests
cd frontend && npm run build                         # production build
```

The tests cover:
- **Artifact protection:** byte-level hashes and model loading.
- **Regression:** predictions match the recorded baseline exactly.
- **Aggregation:** strategy maths, normalisation and dropout.
- **Explanations:** additivity, and correspondence to the displayed prediction.
- **Workflow and APIs:** incident lifecycle and transitions, risk and MITRE, monitoring ingestion, replay, CSV upload, Trust Center and research endpoints.
- **Utilities:** the feature extractor and the experiment partitioners.

Tests run with an isolated temporary data directory.

## Security & deployment scope

**TrustMesh is a local demonstration and research system. It is not a production-secured deployment.**

- **No authentication or authorisation.** Anyone who can reach the API can read and modify alerts, incidents and weights. The launcher binds both servers to `127.0.0.1`; do not bind to `0.0.0.0` or expose the ports.
- **CORS** is restricted to `http://127.0.0.1:5173` and `http://localhost:5173`, with no credentials. Override with `FEDXAI_CORS_ORIGINS` only for trusted local setups.
- **No autonomous response.** Playbook actions are recommendations. Approving or completing one only records the analyst's decision in the audit log; the system never blocks, isolates or changes anything.
- **Persistence.** SQLite in `backend/data/fedxai.db` (WAL mode). Each unit of work runs in one transaction that commits on success, rolls back on error and closes its connection. The audit table is append-only by convention: no endpoint updates or deletes audit rows.
- **Exports** contain a single investigation (alert, its incident, notes, audit, and related-alert summaries) or a whitelisted set of alert columns. CSV cells that start with `= + - @` are prefixed with `'` to prevent spreadsheet formula injection. Research downloads are limited to `experiments/results/*.json|csv`.
- **Live capture** requires root and was not run during development verification. The agent sends only extracted flow statistics, never payloads.

## Risk scoring (transparent policy)

```
risk = min(100, 100 × class_severity × confidence + recurrence_points)
class_severity    DDoS 0.70 · DoS 0.65 · Port Scanning 0.45 · Normal 0
recurrence_points = 15 × (1 − exp(−R / 3))                       # bounded, at most 15
R = Σ over prior same-class alerts in the last 30 min of  weight × exp(−age / 300 s)
    weight 1.00 same flow   (identical feature fingerprint or the same flow key)
           0.25 same source (a different flow from the same source address)
           0    unrelated   (a replay session or scenario run is context only, never identity)
bands: critical ≥ 80 · high ≥ 60 · medium ≥ 35 · low > 0
```

- **Corroboration needed for "critical".** A single confident detection is at most *high*. Critical requires corroboration: repeated identical flows, or sustained activity from one source.
- **Time decay.** Recurrence fades with a 5-minute time constant.
- **Scenario sources.** Scenario Lab sources are scoped to their run.
- **Review flag.** An analyst-review flag marks uncertain predictions (confidence < 0.6 or client agreement < 75%) without changing the score.

## Known limitations

- **Unverified production performance.** Production model performance on an independent test set is unknown, and the original training code for the deployed models is not available. On the local captured dataset the ensemble scores 65.8% accuracy (DDoS rows are predicted as DoS; see below), and on the 40 reference flows 100% (possibly seen during training).
- **Weak local dataset.** It is largely synthetic: 77% of its rows were generated from the sniffer's hardcoded templates, and its DoS and DDoS rows share one template. Experiments on it describe federated *behaviour*, not detection performance.
- **Feature extraction.** The live feature extractor approximates CICFlowMeter and has not been validated against reference pcaps. Expect a training/serving mismatch on live traffic.
- **CICIDS2017 artefacts.** Explanations are dominated by `Init_Win_bytes_backward`, a known CICIDS2017 shortcut feature (see docs/EXPERIMENTS.md). Treat it as a dataset artefact, not a causal signature.
- **Explanation cost and approximation.** Ensemble explanations are seeded sampling estimates (additivity exact) and take about 0.5 s per flow. Replay and the Scenario Lab therefore default to on-demand explanations, and prediction and explanation latency are recorded separately.
- **Scenario Lab inputs are synthetic.** The vectors are derived from 40 reference flows, so a 100% match rate shows only that the models recognise perturbed versions of those flows; it is not evidence of detection performance. Intensity scaling leaves the dominant `Init_Win_bytes_backward` unchanged.
- **Drift statistics on a small reference.** The `attack_examples` reference has 40 rows, so PSI bins are coarse. Drift does not prove that accuracy has fallen.
- **In-memory state.** Monitoring sessions and scenario runs live in memory and are lost on restart; alerts, incidents and scored events persist in SQLite.
- **No authentication.** The API has no authentication or authorisation (local research deployment). Do not expose it to untrusted networks.
- **Old-format model files.** The production models are pickles written by an older XGBoost; loading emits a serialisation warning. Predictions are regression-tested.
- **No differential privacy** and no secure aggregation.

## Naming note

TrustMesh was previously developed under the working name **FedXAI-IDS**. A few technical identifiers deliberately keep the old prefix, because renaming them would break existing environments or stored data:
- the environment variables `FEDXAI_DATA_DIR` and `FEDXAI_CORS_ORIGINS`;
- the SQLite file `backend/data/fedxai.db`;
- the browser storage key `fedxai.actor`;
- the npm package name `fedxai-ids-frontend`;
- the historical training notebook `fedxai-without-malware.ipynb`;
- the repository folder name.

The screenshots in `docs/screenshots/` were captured during the final verification run, before the rename, so they show the former name in the sidebar. They are kept unaltered as evidence of that run.
