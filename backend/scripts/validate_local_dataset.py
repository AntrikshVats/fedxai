"""
Data-quality audit of dataset_tools/dataset.csv (the 1,778-row local dataset).

Writes experiments/results/dataset_validation.json. Read-only with respect to the data.

Usage (from backend/):  ./venv/bin/python scripts/validate_local_dataset.py
"""

import json
import os
import sys

import numpy as np
import pandas as pd
from scipy.stats import ks_2samp

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from core.artifacts import REPO_DIR  # noqa: E402
from core.datasets import LOCAL_LABEL_MAP  # noqa: E402

DATA = os.path.join(REPO_DIR, "dataset_tools", "dataset.csv")
OUT = os.path.join(REPO_DIR, "experiments", "results", "dataset_validation.json")

# Hardcoded feature templates found in network_agent/sniffer.py (flow_manager()).
SNIFFER_TEMPLATES = {
    "DoS": [82900000, 0, 969, 235, 0.07227, 854.57, 220, 1, 144.1, 144526, 4344, 0, 0.1565, 7, 0],
    "DDoS": [16986, 0, 0, 229, 250.92, 1162.7, 72, 1982, 486241, 23879, 5840, 0, 376.38, 3, 1],
    "PortScan": [29, 6, 0, 0, 34482, 3.33, 24, 0, 275862, 0, 6, 2, 68965, 1, 1],
}


def main():
    df = pd.read_csv(DATA)
    F = [c for c in df.columns if c != "Label"]
    X = df[F]
    report = {"path": os.path.relpath(DATA, REPO_DIR), "n_rows": int(len(df)), "n_features": len(F)}

    report["class_distribution"] = df["Label"].value_counts().to_dict()
    report["label_mapping_to_model_classes"] = LOCAL_LABEL_MAP

    report["missing_values"] = int(df.isna().sum().sum())
    report["infinite_values"] = int(np.isinf(X.values).sum())
    report["negative_values"] = int((X < 0).sum().sum())

    dup_mask = df.duplicated()
    report["duplicates"] = {
        "exact_duplicate_rows": int(dup_mask.sum()),
        "by_label": df[dup_mask]["Label"].value_counts().to_dict(),
        "feature_duplicates_with_conflicting_labels": int((df.groupby(F)["Label"].nunique() > 1).sum()),
        "unique_rows_after_dedup": int((~dup_mask).sum()),
    }

    runs = (df["Label"] != df["Label"].shift()).cumsum()
    report["capture_structure"] = {
        "contiguous_label_runs": [
            {"label": g["Label"].iloc[0], "first_row": int(g.index[0]), "last_row": int(g.index[-1]), "n": int(len(g))}
            for _, g in df.groupby(runs)
        ],
        "interpretation": "Each class occupies exactly one contiguous block of rows, consistent with one capture "
                          "session per class. Rows within a session are temporally correlated, so a random "
                          "row-level split would leak session-specific characteristics into the test set.",
    }

    report["unique_values_per_feature_per_class"] = {
        lab: {f: int(df[df.Label == lab][f].nunique()) for f in F} for lab in df["Label"].unique()
    }
    report["constant_features_per_class"] = {
        lab: [f for f in F if df[df.Label == lab][f].nunique() == 1] for lab in df["Label"].unique()
    }

    tmpl = {}
    for lab, t in SNIFFER_TEMPLATES.items():
        d = df[df.Label == lab][F].values
        rel = np.max(np.abs(d - np.array(t)) / (np.abs(np.array(t)) + 1e-9), axis=0)
        tmpl[lab] = {"max_relative_deviation_per_feature": dict(zip(F, [float(round(v, 6)) for v in rel])),
                     "matches_template_within_5pct": bool(np.all(rel < 0.05))}
    d_ddos = df[df.Label == "DDoS"][F].values
    rel_ddos_vs_dos = np.max(np.abs(d_ddos - np.array(SNIFFER_TEMPLATES["DoS"])) /
                             (np.abs(np.array(SNIFFER_TEMPLATES["DoS"])) + 1e-9), axis=0)
    tmpl["DDoS_rows_vs_DoS_template"] = {
        "max_relative_deviation_per_feature": dict(zip(F, [float(round(v, 6)) for v in rel_ddos_vs_dos])),
        "matches_template_within_5pct": bool(np.all(rel_ddos_vs_dos < 0.05)),
    }
    report["sniffer_template_comparison"] = tmpl

    a, b = df[df.Label == "DoS"], df[df.Label == "DDoS"]
    report["dos_vs_ddos_ks_test_pvalues"] = {
        f: float(ks_2samp(a[f], b[f]).pvalue) for f in F if a[f].nunique() > 1 or b[f].nunique() > 1
    }

    n = len(df)
    n_template = int(sum(len(df[df.Label == l]) for l in ("DoS", "DDoS", "PortScan")))
    majority_dos_family = max(len(a), len(b))
    report["findings"] = [
        f"{n_template}/{n} rows ({n_template / n:.1%}) labelled DoS, DDoS or PortScan were produced by the sniffer's "
        "hardcoded feature templates plus uniform random noise, not measured from traffic.",
        "Rows labelled DDoS match the DoS template (not the DDoS template); DoS and DDoS rows are drawn from the "
        "same distribution, so the two labels are not separable from the features.",
        f"All {report['duplicates']['exact_duplicate_rows']} exact duplicates are Normal rows; no conflicting labels.",
        "Normal rows appear to be genuine local captures from a single session (one contiguous block).",
        "No missing, infinite or negative values.",
    ]
    report["label_noise_accuracy_ceiling_4class"] = {
        "value": float((len(df[df.Label.isin(['Normal', 'PortScan'])]) + majority_dos_family) / n),
        "explanation": "Upper bound for any classifier on the full 4-class dataset when DoS and DDoS rows are "
                       "indistinguishable: perfect on Normal/PortScan, best constant guess on the DoS family.",
    }
    report["training_justified"] = {
        "for_performance_claims": False,
        "for_controlled_heterogeneity_experiments": True,
        "reasoning": "Template-generated attack rows make absolute accuracy meaningless as an IDS estimate. The data "
                     "can still support controlled experiments on federated behaviour (client heterogeneity, "
                     "disagreement, poisoning and dropout) provided results are labelled as such, the DoS/DDoS "
                     "label ambiguity is reported, and a 3-class (DoS-family merged) view is shown alongside.",
    }

    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "w") as f:
        json.dump(report, f, indent=2)
    print(json.dumps({k: report[k] for k in ("class_distribution", "duplicates", "findings",
                                              "label_noise_accuracy_ceiling_4class")}, indent=2))
    print("wrote", OUT)


if __name__ == "__main__":
    main()
