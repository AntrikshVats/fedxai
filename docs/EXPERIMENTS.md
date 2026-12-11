# TrustMesh: experiment methodology and results

All numbers below were produced by the scripts in `backend/scripts/` on an Apple Silicon Mac (macOS, Python 3.12.7, xgboost 3.0.2, scikit-learn 1.6.1, shap 0.51.0). The raw outputs are in `experiments/results/` and can be downloaded from the UI. The full run takes about 30 s:

```bash
cd backend
./venv/bin/python scripts/record_baseline.py          # baseline predictions + artifact hashes (Phase 0)
./venv/bin/python scripts/validate_local_dataset.py   # -> experiments/results/dataset_validation.json
./venv/bin/python scripts/run_experiments.py          # -> experiments/results/*.json|csv
```

## 1. Two kinds of model, never mixed

| | Production clients | Experimental clients |
|---|---|---|
| Origin | 8 frozen XGBoost models in `backend/models/` (trained outside this repo, 300 trees, depth 8) | Trained by `run_experiments.py`, stored in `experiments/models/` |
| Used for | All predictions, alerts and explanations in the product | Federated-behaviour experiments only |
| Retrained / modified | Never | Yes, per partition and seed |

## 2. Data available locally

| Set | Rows | Provenance | Use |
|---|---|---|---|
| `attack_examples.txt` | 40 (10 per class) | CICIDS2017-style rows; undocumented origin, possibly seen in training | Sanity check, SHAP background |
| `dataset_tools/dataset.csv` | 1,778 | Local captures from the project's own extractor | Experiments (with caveats) |

### Validation of `dataset.csv` (`dataset_validation.json`)

- **Class distribution:** DDoS 608, Normal 409, PortScan 383, DoS 378. Labels map to the model classes as Normal → Normal Traffic and PortScan → Port Scanning.
- **Value quality:** no missing, infinite or negative values.
- **Duplicates:** 216 exact duplicate rows, all Normal, with no conflicting labels. 1,562 unique rows remain.
- **Capture structure:** each class is one contiguous block, consistent with one capture session per class.
- **Template-generated attack rows:** 1,369 of 1,778 rows (77%) labelled DoS, DDoS or PortScan match the sniffer's hardcoded feature templates within ±5% (uniform random noise around fixed values). Most features are constant within each attack class.
- **DoS/DDoS ambiguity:** rows labelled DDoS match the **DoS** template, so the DoS and DDoS labels cannot be separated from the features. The accuracy ceiling for any 4-class classifier is therefore 78.7%.
- **Conclusion:** the data is not suitable for performance claims. It is usable for controlled experiments on federated behaviour, provided results are labelled as such and a 3-class view with DoS and DDoS merged is reported alongside.

### Production ensemble on local data (`baseline.json`, `/api/federation/evaluate`)

| Data | Accuracy | Macro-F1 | MCC | ECE |
|---|---|---|---|---|
| attack_examples (40) | 1.000 | 1.000 | 1.000 | 0.0001 |
| local_dataset (1,778) | 0.658 | 0.639 | 0.666 | 0.343 |

- **local_dataset:** all 608 local "DDoS" rows are predicted as DoS, which is consistent with them carrying the DoS template. The ensemble is strongly over-confident on this out-of-distribution data (ECE 0.34).
- **Production clients behave alike:** all four strategies give the same accuracy (0.658), and dropping any single client changes accuracy by 0.000. The clients were trained on IID shares, so aggregation choice and client availability make no practical difference for the production ensemble.

## 3. Protocol for the experimental clients

- **Preprocessing:** exact duplicates removed (1,778 → 1,562 rows). No scaling (tree models), no feature selection; the 15 production features are used.
- **Independent test set:** a per-class temporal holdout puts the last 25% of each class's capture block in the test set: 1,172 train / 390 test rows. The same test set is used for every seed, and nothing is fitted on it.
- **Clients:** 8 clients, each an XGBoost with `max_depth=4, eta=0.1, 50 rounds, multi:softprob, num_class=4`. These hyperparameters were fixed a priori; no tuning was done. A client that lacks a class still outputs 4 probabilities.
- **Partitions:** IID, and Dirichlet label skew (Hsu et al., 2019) with α ∈ {1.0, 0.5, 0.1} and at least 10 samples per client.
- **Seeds:** 0, 1 and 2 (partition, model and dropout RNGs). Results are reported as mean ± std over seeds.
- **Aggregation rules:** `weighted` (proportional to client training size), `uniform`, `median` and `trimmed_mean` (k = 1).
- **Baselines:** a centralised model with the same hyperparameters, and "local only" (the mean of the 8 clients evaluated alone).
- **Metrics:** accuracy, balanced accuracy, macro and weighted F1, MCC, per-class precision, recall, F1 and FPR, the confusion matrix, log-loss, Brier score, ECE, the 3-class DoS-family view, attack recall, client agreement, JS divergence, and AUROC of disagreement and of low confidence for predicting ensemble errors.

## 4. Results (experimental clients; not IDS performance)

### IID vs non-IID (macro-F1, 4-class, mean over 3 seeds)

| Partition | Weighted | Uniform | Median | Trimmed mean | Local only | Client agreement (uniform) |
|---|---|---|---|---|---|---|
| IID | 0.711 | 0.711 | 0.735 | 0.719 | 0.747 | 0.804 |
| Dir α=1.0 | 0.710 | 0.718 | 0.722 | 0.721 | 0.721 | 0.781 |
| Dir α=0.5 | 0.703 | 0.743 | 0.745 | 0.742 | 0.620 | 0.698 |
| Dir α=0.1 | 0.497 (±0.309) | 0.678 | 0.610 | 0.677 | 0.297 | 0.459 |

The centralised model reaches macro-F1 0.739 (accuracy 0.731). In the 3-class view, with DoS and DDoS merged, accuracy is 1.000 for IID through α=0.5 and 0.86–0.97 at α=0.1.

- **Federation helps under skew:** it matters most when local data is heterogeneous. At α=0.1, single clients average macro-F1 0.297, while uniform voting reaches 0.678.
- **Size-weighting fails under extreme skew:** it is the worst and least stable rule at α=0.1, because large clients that lack classes dominate the vote.
- **Agreement tracks heterogeneity:** client agreement falls monotonically as heterogeneity increases.
- **Remaining error is label ambiguity:** most 4-class error is the DoS/DDoS template ambiguity, not federation.

### Label-flip poisoning (IID; k clients relabel every training flow as Normal)

| k malicious | Weighted / Uniform attack recall | Trimmed mean | Median |
|---|---|---|---|
| 0–2 | 1.000 | 1.000 | 1.000 |
| 3 | 0.600 | 0.677 | **1.000** |

At 3 of 8 malicious clients, mean-based voting loses 40% of attacks, while the coordinate-wise median keeps all of them. This is consistent with the median's breakdown point: it holds while corrupted clients are a strict minority.

### Client dropout (Dirichlet α=0.5; macro-F1 mean / worst trial, 30 trials × 3 seeds)

| Dropout rate | Uniform | Weighted |
|---|---|---|
| 0% | 0.743 / 0.743 | 0.703 / 0.703 |
| 25% | 0.717 / 0.659 | 0.699 / 0.592 |
| 50% | 0.705 / 0.605 | 0.665 / 0.447 |
| 75% | 0.650 / 0.448 | 0.620 / 0.341 |

Under IID, dropout has almost no effect (macro-F1 stays between 0.71 and 0.75). Under skew, worst-case performance degrades sharply as the surviving clients may lack whole classes.

### Disagreement as a trust signal (uniform voting; AUROC for flagging ensemble errors)

| Partition | Disagreement score | Low confidence |
|---|---|---|
| IID | 0.762 | 0.784 |
| Dir α=1.0 | 0.757 | 0.757 |
| Dir α=0.5 | 0.761 | 0.751 |
| Dir α=0.1 | 0.466 | 0.514 |

Disagreement carries roughly the same information as ensemble confidence and becomes uninformative under extreme skew. Because most errors here come from the DoS/DDoS ambiguity, these AUROCs measure how well disagreement locates that ambiguity. In the product, disagreement is used only as a triage cue: it sets the alert's `needs_review` flag, and it is not a trust score.

## 5. Production-model studies (frozen; no retraining)

- **Cross-client explanation consistency:** client TreeSHAP (log-odds), mean |φ| on the 40 reference flows, pairwise Kendall τ-b:
  - SHAP ranking: mean τ 0.951, min 0.905.
  - Gain importance: mean τ 0.956.
  - Features in every client's top 5: Init_Win_bytes_backward, Bwd_Packets_s, Packet_Length_Mean, Fwd_Header_Length.

  High agreement is expected from IID-trained clients.
- **Simulated corrupted client outputs** (the first k clients report 100% Normal at inference time):
  - With up to 3 of 8 corrupted clients, every rule keeps accuracy and attack recall unchanged (1.000 on attack_examples, 0.658 on local_dataset), because the honest clients are highly confident.
  - At 4 of 8 (no honest majority), uniform, median and trimmed mean all collapse to attack recall 0.
  - "Weighted" keeps 0.77 only because the stored weights are not exactly equal and break the tie. This is not a robustness property.
- **Latency (Apple Silicon):**

  | Operation | Median time |
  |---|---|
  | Ensemble, single flow | 4.1 ms |
  | Ensemble, batch of 1,778 flows | 50.6 ms (0.03 ms/flow) |
  | Single client, single flow | 0.41 ms |
  | Ensemble SHAP explanation | about 520 ms |

## 6. Shortcut-feature caveat

Ensemble explanations are dominated by `Init_Win_bytes_backward` (for the DoS reference flow it raises the DoS probability by about 64 percentage points). Recent work reports that a depth-3 tree on the backward initial TCP window alone reaches AUC 0.985 on CICIDS2017, and documents labelling and feature-extraction errors in the dataset. Explanations of these models should therefore be read as evidence of what the models learned, not as causal attack signatures.

## 7. Relation to existing work (literature check)

The individual ingredients already exist in prior work:
- **SHAP in federated IDS, including cross-client consistency:** Fed-SHAP builds a shared SHAP background for consistent explanations; XAI FL-IDS tracks client- and server-level SHAP across 10 clients.
- **Disagreement- and trust-aware aggregation:** a federated LLM-based IDS uses semantic disagreement as an uncertainty signal; TAFIC-Edge builds trust from detection quality, calibration and disagreement; uncertainty-weighted federated distillation down-weights unreliable client predictions.
- **Robust aggregation:** reputation-based schemes are compared against Krum, Trimmed Mean and Bulyan.

**We therefore do not claim novelty.** The contribution of this repository is an integrated, reproducible *measurement* framework. It applies these ideas to a probability-level XGBoost ensemble and reports them together, with the limitations above: disagreement, explanation rank agreement, dropout sensitivity, robustness of the aggregation rule, and calibration. Whether such a combination offers a reliable trust signal needs a real, non-synthetic dataset to establish; on the data available here, disagreement was no better than ensemble confidence.

References found during the check (not exhaustively reviewed):
- Fed-SHAP (IIT-CNR): https://iris.cnr.it/handle/20.500.14243/583389
- XAI FL-IDS: https://arxiv.org/abs/2605.19448
- Explainable federated IDS for connected vehicles (Electronics 2025): https://eprints.whiterose.ac.uk/id/eprint/235667/1/electronics-14-04508.pdf
- Federated XAI IDS (Future Internet 2025): https://ideas.repec.org/a/gam/jftint/v17y2025i6p234-d1664804.html
- Tri-LLM federated IDS with disagreement and trust-aware aggregation: https://arxiv.org/abs/2602.00219
- Hybrid reputation aggregation: https://arxiv.org/html/2509.18044v1
- TAFIC-Edge: https://submission-hk.aconf.org/hk/2026/06/paper_1200792_vgmmphzlpdfilube_v1.pdf
- Who to Trust? Aggregating client predictions in federated distillation: https://arxiv.org/pdf/2509.15147
- CICIDS2017 shortcut features (preprint): https://www.preprints.org/manuscript/202610.1120
- Engelen et al., CICIDS2017 pipeline errors: https://lirias.kuleuven.be/retrieve/713070
- Hsu, Qi & Brown (2019), *Measuring the Effects of Non-Identical Data Distribution for Federated Visual Classification* (Dirichlet partitioning).

## 8. Threats to validity

- **Synthetic test data:** the test data is mostly template-generated, and the 40 reference flows may overlap the production training data.
- **Small scale:** the test set has 390 rows and there are 3 seeds, so standard deviations are reported but not confidence intervals.
- **Fixed hyperparameters:** a different configuration might change the absolute numbers (not the qualitative trends reported).
- **Stale figures:** static figures under `backend/static/visualizations` come from the unpublished original run and cannot be regenerated here.
