# TrustMesh API reference

Base URL: `http://127.0.0.1:8000`. Interactive OpenAPI docs are at `/docs`. All bodies are JSON unless marked as a file upload.

Errors use `{"detail": "..."}` with these status codes:
- **400**: invalid input.
- **404**: not found.
- **409**: invalid state transition.
- **503**: models not loaded.

## Prediction

| Method | Path | Notes |
|---|---|---|
| POST | `/api/predict` | `{values[15], strategy?, active_clients?, explain=true, client_explanations=false, include_plots=false, record_alert=true, source="manual"}` |
| POST | `/api/predict/text` | the same options, with `text` instead of `values` (comma- or space-separated) |
| POST | `/api/predict/file` | file upload: a text file with 15 values; query `strategy`, `record_alert` |

The response keeps the original fields (`predicted_class`, `confidence`, `class_probabilities`, `reasons`, `shap_plots`, `feature_values`) and adds:
- `aggregation`: strategy, active clients, agreement and dissenting clients.
- `client_predictions`: one entry per client.
- `explanation`: the ensemble SHAP explanation.
- `alert`: the created alert, or null.
- `heuristic_indicators`: the static-threshold indicators.
- `timing_ms`.

`strategy` is one of `weighted` (default, the original behaviour), `uniform`, `median` or `trimmed_mean`.

## Models & federation

| Method | Path | Notes |
|---|---|---|
| GET | `/api/health`, `/api/features` | |
| GET | `/api/models/status` | per-client weights, `weights_source` |
| GET | `/api/models/validation` | 22 integrity checks, SHA-256 manifest, original vs current weights |
| POST | `/api/models/reload` | reload from disk |
| POST | `/api/models/weights` | `{weights[8], save_to_disk}`: validated and normalised; persists to an override file, never to the original |
| DELETE | `/api/models/weights` | restore the original weights and delete the override |
| GET | `/api/federation/strategies`, `/api/federation/datasets` | |
| POST | `/api/federation/evaluate` | `{dataset, strategy, active_clients? \| dropout_rate+trials+seed}`: full metric suite or seeded dropout trials |
| GET | `/api/federation/contributions` | per-client agreement, JS divergence, leave-one-out deltas |

## Trust Center

| Method | Path | Notes |
|---|---|---|
| POST | `/api/trust/consensus` | `{values, strategy, active_clients, explain, client_explanations}`: the prediction plus all four strategies side by side plus the risk; **no alert recorded** |
| POST | `/api/trust/what-if` | `{baseline[15], modified[15], strategy?, active_clients?}`: both predictions, probability and risk deltas, and which clients changed their vote |
| GET | `/api/trust/clients` | evidence-based health indicators per client and dataset, with explicit flag rules (no trust score) |
| GET | `/api/trust/explainability` | cross-client SHAP and gain rank consistency (from the experiment results) |

## SOC

| Method | Path | Notes |
|---|---|---|
| GET | `/api/alerts` | filters: `status, severity, predicted_class, source, simulated, limit, offset` |
| GET | `/api/alerts/{id}` | |
| POST | `/api/alerts/{id}/acknowledge` \| `/dismiss` \| `/reopen` | `{actor, reason}`; dismiss requires a reason |
| POST/GET | `/api/incidents` | create `{title, alert_ids[], severity?, assignee?, summary?, actor}`; playbook actions are proposed automatically |
| GET/PATCH | `/api/incidents/{id}` | PATCH `{actor, status?, assignee?, severity?, resolution?, summary?}`; transitions are validated, and resolve or close requires a resolution |
| POST | `/api/incidents/{id}/notes` | `{author, body}` |
| POST | `/api/incidents/{id}/actions/{action_id}` | `{decision: approve\|reject\|complete, actor, note}`; recorded only, never executed |
| GET | `/api/audit` | `entity_type, entity_id, limit` |
| GET | `/api/soc/overview` | counts, per-minute timeline, MTTA/MTTR, top open alerts |
| GET | `/api/soc/policy`, `/api/mitre/mappings` | risk policy, transitions, ATT&CK mappings, playbooks |

Incident statuses and their allowed transitions:
- `open` → `investigating`, `resolved`, `closed`
- `investigating` → `contained`, `resolved`, `open`
- `contained` → `resolved`, `investigating`
- `resolved` → `closed`, `investigating`
- `closed` → `investigating`

## Monitoring

| Method | Path | Notes |
|---|---|---|
| GET | `/api/monitoring/interfaces` | |
| POST | `/api/monitoring/start?interface=` | opens a live session waiting for agent events |
| POST | `/api/monitoring/stop?session_id=` | |
| GET | `/api/monitoring/status[?session_id=]` | includes `mode`, `simulated`, `agent_connected`, replay progress and observed accuracy |
| GET | `/api/monitoring/flows`, `/api/monitoring/predictions` | |
| POST | `/api/monitoring/events` | agent ingestion `{flows[{features, flow_info, flow_key}], mode: live\|scripted_demo, interface, packets_seen, session_id?}` |
| POST | `/api/monitoring/replay/start` | `{dataset, rate_per_s, loop, shuffle, seed, limit}`: **SIMULATED** |
| POST | `/api/monitoring/csv` | file upload; query `record_alerts`, `label_column`; returns predictions and, if labelled, metrics |

## Attack Scenario Lab (synthetic; no traffic generated)

| Method | Path | Notes |
|---|---|---|
| GET | `/api/scenarios` | catalog: scenarios, phases, intensities, profiles |
| POST | `/api/scenarios/runs` | `{scenario, intensity, profile, seed, strategy, record_alerts}`: creates a deterministic run (in memory) |
| POST | `/api/scenarios/runs/{id}/step` | `{count}`: scores the next events through the real pipeline (explain=none); the client drives playback |
| GET / DELETE | `/api/scenarios/runs/{id}` | full results and per-phase detection summary / reset |
| POST | `/api/scenarios/runs/{id}/events/{i}/explain` | on-demand ensemble explanation of one event |

## Threat Hunting & Forensics

| Method | Path | Notes |
|---|---|---|
| GET | `/api/alerts` | extra filters: `min_confidence, max_confidence, min_risk, since, until, q, has_incident` |
| POST | `/api/alerts/{id}/explain` | `{actor}`: on-demand explanation from the stored features, strategy and clients; stored and audited. Returns 409 if the current models no longer reproduce the stored output |
| GET | `/api/hunt/investigation/{id}` | alert, incident (notes, actions, audit), alert audit, related alerts |
| GET | `/api/hunt/report/{id}?format=json\|csv` | downloadable investigation report |
| GET | `/api/hunt/export` | CSV of a hunt query (same filters as `/api/alerts`) |

## Model Health & Drift

| Method | Path | Notes |
|---|---|---|
| GET | `/api/observatory/drift` | `reference=attack_examples\|local_dataset, window, inputs=all\|genuine\|simulated, source`: per-feature PSI and KS with histograms, prediction-mix PSI, client availability and divergence, latency percentiles, per-minute timeline, warnings. Returns `sufficient=false` below 20 events |

Every scored event (manual detection with alert recording, live agent, replay, Scenario Lab) is logged in the `events` table. That log is the observatory's data source.

## Research & system

| Method | Path | Notes |
|---|---|---|
| GET | `/api/research/summary` | summary, config, dataset validation, partitions |
| GET | `/api/research/files`, `/api/research/files/{name}` | raw JSON/CSV results |
| GET | `/api/system/info` | versions, provenance, storage paths, stated limitations |
| GET | `/api/visualizations` | historical static figures (with a provenance note) |
