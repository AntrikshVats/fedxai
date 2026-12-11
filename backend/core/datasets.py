"""
Locally available labelled data. No large external dataset is downloaded.

Two sources exist in the repository:

* attack_examples  (attack_examples.txt, 40 rows, 10 per class)
  CICIDS2017-style flow records. Provenance is undocumented; they may have been
  part of the original training data, so results on them are a SANITY CHECK,
  not an estimate of generalisation.

* local_dataset    (dataset_tools/dataset.csv, 1,778 rows)
  Flows captured on a local machine with the project's own feature extractor
  (network_agent/flow_features.py) while running the demo attack scripts.
  The extractor approximates, but does not replicate, CICFlowMeter, so this
  set is OUT-OF-DISTRIBUTION for the frozen models (domain shift).
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Dict, List

import pandas as pd

from .artifacts import REPO_DIR

LOCAL_LABEL_MAP = {
    "DDoS": "DDoS",
    "DoS": "DoS",
    "Normal": "Normal Traffic",
    "PortScan": "Port Scanning",
}

DATASETS: Dict[str, Dict] = {
    "attack_examples": {
        "path": os.path.join(REPO_DIR, "attack_examples.txt"),
        "label_col": "Attack_Type",
        "label_map": None,
        "description": "40 CICIDS2017-style reference flows (10/class). Undocumented provenance; "
                       "possibly seen in training. Sanity check only.",
    },
    "local_dataset": {
        "path": os.path.join(REPO_DIR, "dataset_tools", "dataset.csv"),
        "label_col": "Label",
        "label_map": LOCAL_LABEL_MAP,
        "description": "1,778 flows captured locally with the project's own feature extractor during "
                       "simulated attacks. Out-of-distribution for the frozen models.",
    },
}


@dataclass
class LabelledData:
    name: str
    X: pd.DataFrame
    y: List[str]
    description: str


def load(name: str, features: List[str]) -> LabelledData:
    if name not in DATASETS:
        raise ValueError(f"Unknown dataset '{name}'. Options: {list(DATASETS)}")
    spec = DATASETS[name]
    df = pd.read_csv(spec["path"])
    missing = [f for f in features if f not in df.columns]
    if missing:
        raise ValueError(f"Dataset {name} missing features: {missing}")
    labels = df[spec["label_col"]].astype(str).str.strip().tolist()
    if spec["label_map"]:
        labels = [spec["label_map"][l] for l in labels]
    X = df[features].apply(pd.to_numeric, errors="coerce").astype(float)
    return LabelledData(name, X, labels, spec["description"])
