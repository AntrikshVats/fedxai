"""
Single prediction pipeline used by every entry point (manual prediction, what-if
simulator, monitoring events, replay). Guarantees that the explanation, the
alert and the displayed prediction all come from the same aggregated function.
"""

from __future__ import annotations

import threading
import time
from typing import Dict, List, Optional, Sequence

import numpy as np
import pandas as pd

from . import aggregation, artifacts, datasets, mitre, risk
from .explain import EnsembleExplainer, class_aware_reasons, to_feature_records
from .metrics import js_divergence

ALERT_SOURCES = {
    "manual": {"simulated": False, "description": "Analyst-submitted flow features"},
    "live": {"simulated": False, "description": "Network agent: features extracted from captured packets"},
    "csv_upload": {"simulated": False, "description": "Flows uploaded by an analyst from a CSV file"},
    "replay": {"simulated": True, "description": "SIMULATED: replay of stored dataset rows"},
    "scripted_demo": {"simulated": True, "description": "SIMULATED: hardcoded demo templates (not measured traffic)"},
    "scenario_lab": {"simulated": True, "description": "SIMULATED: deterministic synthetic scenario (Attack Scenario Lab)"},
}

# When to compute the (expensive, ~0.5 s) ensemble explanation at scoring time.
#   always   every event            (manual analysis)
#   threats  non-normal events only (live agent default)
#   none     never at ingest; alerts are explained on demand (replay / scenario default)
EXPLAIN_MODES = ("always", "threats", "none")


class Engine:
    def __init__(self, bundle: artifacts.ModelBundle):
        self.bundle = bundle
        bg = datasets.load("attack_examples", bundle.features).X
        self.explainer = EnsembleExplainer(bg, max_evals=400, seed=0)
        self.background_description = "attack_examples.txt (40 reference flows, 10 per class)"
        self._store = None
        self._store_lock = threading.Lock()

    # ------------------------------------------------------------ basics
    @property
    def classes(self) -> List[str]:
        return self.bundle.classes

    @property
    def features(self) -> List[str]:
        return self.bundle.features

    @property
    def weights(self) -> np.ndarray:
        return self.bundle.weights

    @property
    def store(self):
        from .incidents import Store
        with self._store_lock:
            if self._store is None:
                self._store = Store()
            return self._store

    def reset_store(self):
        with self._store_lock:
            self._store = None

    def client_probs(self, X: pd.DataFrame) -> np.ndarray:
        return aggregation.client_probabilities(self.bundle.models, X)

    def ensemble_fn(self, strategy: str, active: Optional[np.ndarray]):
        return lambda X: aggregation.aggregate(self.client_probs(X), strategy, self.weights, active=active)

    # ------------------------------------------------------------ prediction
    def predict(self, X: pd.DataFrame, strategy: str = aggregation.DEFAULT_STRATEGY,
                active: Optional[np.ndarray] = None, explain: bool = True,
                client_explanations: bool = False) -> Dict:
        t0 = time.perf_counter()
        P = self.client_probs(X)
        probs = aggregation.aggregate(P, strategy, self.weights, active=active)
        t_pred = (time.perf_counter() - t0) * 1000
        idx = int(probs[0].argmax())
        label = self.classes[idx]
        n = len(self.bundle.models)
        active_ids = list(range(n)) if active is None else [int(i) for i in np.flatnonzero(active)]

        clients = []
        for i in range(n):
            ci = int(P[i, 0].argmax())
            clients.append({
                "client_id": i, "active": i in active_ids, "weight": float(self.weights[i]),
                "predicted_class": self.classes[ci], "confidence": float(P[i, 0, ci]),
                "probabilities": {c: float(P[i, 0, k]) for k, c in enumerate(self.classes)},
                "agrees_with_ensemble": ci == idx,
            })
        act = [c for c in clients if c["active"]]
        agreement = float(np.mean([c["agrees_with_ensemble"] for c in act]))
        mean_jsd = float(np.mean([js_divergence(P[i, :1], probs[:1])[0] for i in active_ids]))
        out = {
            "predicted_class": label,
            "predicted_index": idx,
            "confidence": float(probs[0, idx]),
            "class_probabilities": {c: float(probs[0, k]) for k, c in enumerate(self.classes)},
            "aggregation": {
                "strategy": strategy, "description": aggregation.STRATEGIES[strategy],
                "active_clients": active_ids, "n_active": len(active_ids),
                "probability_sum": float(probs[0].sum()), "client_agreement": agreement,
                "dissenting_clients": [c["client_id"] for c in act if not c["agrees_with_ensemble"]],
                "mean_js_divergence": mean_jsd,
                "method": "probability-level ensemble (soft voting); not FedAvg",
            },
            "client_predictions": clients,
            "feature_values": {f: float(X.iloc[0][f]) for f in self.features},
            "timing_ms": {"prediction": t_pred},
        }
        if explain:
            t1 = time.perf_counter()
            out["explanation"] = self.explain(X, strategy, active, idx, client_explanations)
            out["timing_ms"]["explanation"] = (time.perf_counter() - t1) * 1000
        return out

    def explain(self, X: pd.DataFrame, strategy: str, active: Optional[np.ndarray], class_idx: int,
                client_explanations: bool = False) -> Dict:
        r = self.explainer.explain_ensemble(self.ensemble_fn(strategy, active), X, self.classes)
        row = X.iloc[0].values
        vals = r["values"]
        expl = {
            "type": "ensemble",
            "method": "Permutation SHAP on the aggregated ensemble probability function "
                      "(same strategy and active clients as the prediction)",
            "output_space": "probability",
            "exactness": "Additivity exact (base + sum = model output); individual values are seeded "
                         "permutation estimates of Shapley values.",
            "background": self.background_description,
            "predicted_class": self.classes[class_idx],
            "base_value": float(r["base_values"][class_idx]),
            "model_output": float(r["model_output"][class_idx]),
            "additivity_max_error": r["additivity_max_error"],
            "contributions": to_feature_records(vals, row, self.features, class_idx),
            "all_classes": {c: {"base_value": float(r["base_values"][k]),
                                "values": {f: float(vals[j, k]) for j, f in enumerate(self.features)}}
                            for k, c in enumerate(self.classes)},
            "reasons": class_aware_reasons(vals, row, self.features, class_idx, self.classes[class_idx]),
            "max_evals": r["max_evals"], "seed": r["seed"],
        }
        if client_explanations:
            per_client = []
            for i, m in enumerate(self.bundle.models):
                sv = self.explainer.client_shap(i, m, X)[0][:, class_idx]
                order = np.argsort(-np.abs(sv))
                per_client.append({"client_id": i,
                                   "top_features": [{"feature": self.features[j], "shap_log_odds": float(sv[j])}
                                                    for j in order[:5]],
                                   "values": {self.features[j]: float(sv[j]) for j in range(len(self.features))}})
            expl["client_level"] = {
                "method": "Exact TreeSHAP per client in raw log-odds space (explains each client, not the ensemble)",
                "clients": per_client,
            }
        return expl

    def compare_strategies(self, X: pd.DataFrame, active: Optional[np.ndarray] = None) -> Dict:
        P = self.client_probs(X)
        out = {}
        for s in aggregation.STRATEGIES:
            p = aggregation.aggregate(P, s, self.weights, active=active)[0]
            k = int(p.argmax())
            out[s] = {"predicted_class": self.classes[k], "confidence": float(p[k]),
                      "class_probabilities": {c: float(p[j]) for j, c in enumerate(self.classes)},
                      "description": aggregation.STRATEGIES[s]}
        return out

    # ------------------------------------------------------------ alerts
    def fingerprint(self, feature_values: Dict) -> str:
        """Identity of an individual flow: hash of its feature vector (6 significant digits)."""
        import hashlib
        key = ",".join(f"{float(feature_values[f]):.6g}" for f in self.features)
        return hashlib.sha1(key.encode()).hexdigest()[:16]

    def record_alert(self, pred: Dict, source: str, flow_key: str = None, flow_info: str = None,
                     session_id: str = None, source_id: str = None) -> Optional[Dict]:
        """Create an alert for a genuine (or explicitly simulated) non-normal prediction.

        Identity levels used by the risk policy: flow (fingerprint / flow_key), source (source_id).
        The session or scenario run is context only and never links events by itself."""
        if source not in ALERT_SOURCES:
            raise ValueError(f"unknown alert source {source}")
        cls = pred["predicted_class"]
        if cls == artifacts.NORMAL_CLASS:
            return None
        fp = self.fingerprint(pred["feature_values"])
        priors = self.store.recent_related(cls, fp, flow_key, source_id, risk.RECURRENCE_WINDOW_MIN)
        r = risk.score(cls, pred["confidence"], pred["aggregation"]["client_agreement"], risk.recurrence(priors))
        top = []
        if pred.get("explanation"):
            top = [c["feature"] for c in pred["explanation"]["contributions"][:5]]
        expl = None
        if pred.get("explanation"):
            e = pred["explanation"]
            expl = {"type": e["type"], "method": e["method"], "base_value": e["base_value"],
                    "model_output": e["model_output"], "contributions": e["contributions"], "reasons": e["reasons"]}
        return self.store.create_alert({
            "source": source, "simulated": ALERT_SOURCES[source]["simulated"], "session_id": session_id,
            "flow_key": flow_key, "flow_info": flow_info, "predicted_class": cls,
            "confidence": pred["confidence"], "client_agreement": pred["aggregation"]["client_agreement"],
            "risk_score": r["score"], "severity": r["severity"], "needs_review": r["needs_review"],
            "probabilities": pred["class_probabilities"], "features": pred["feature_values"],
            "explanation": expl, "risk": r, "mitre": mitre.mapping_for(cls, top or None),
            "aggregation": pred["aggregation"],
            "explanation_status": "computed" if expl else "on_demand",
            "timing": pred.get("timing_ms"),
            "flow_fingerprint": fp, "source_id": source_id,
        })

    # ------------------------------------------------------------ unified event scoring
    def score_event(self, X: pd.DataFrame, source: str, flow_key: str = None, flow_info: str = None,
                    session_id: str = None, explain: str = "threats", record_alert: bool = True,
                    source_id: str = None,
                    strategy: str = aggregation.DEFAULT_STRATEGY, active: Optional[np.ndarray] = None) -> Dict:
        """Predict -> (optional) explain -> (optional) alert -> log event. Latencies are kept separate."""
        if explain not in EXPLAIN_MODES:
            raise ValueError(f"explain must be one of {EXPLAIN_MODES}")
        pred = self.predict(X, strategy, active, explain=False)
        if explain == "always" or (explain == "threats" and pred["predicted_class"] != artifacts.NORMAL_CLASS):
            t = time.perf_counter()
            pred["explanation"] = self.explain(X, strategy, active, pred["predicted_index"])
            pred["timing_ms"]["explanation"] = (time.perf_counter() - t) * 1000
        alert = self.record_alert(pred, source, flow_key, flow_info, session_id, source_id) if record_alert else None
        self.store.record_event({
            "source": source, "simulated": ALERT_SOURCES[source]["simulated"], "session_id": session_id,
            "flow_key": flow_key, "predicted_class": pred["predicted_class"], "confidence": pred["confidence"],
            "client_agreement": pred["aggregation"]["client_agreement"],
            "mean_js_divergence": pred["aggregation"]["mean_js_divergence"],
            "active_clients": pred["aggregation"]["active_clients"], "strategy": strategy,
            "features": pred["feature_values"], "probabilities": pred["class_probabilities"],
            "prediction_ms": pred["timing_ms"]["prediction"],
            "explanation_ms": pred["timing_ms"].get("explanation"),
            "alert_id": alert["id"] if alert else None,
        })
        pred["alert"] = alert
        return pred

    def explain_alert(self, alert_id: int, actor: str = "analyst") -> Dict:
        """On-demand ensemble explanation of a stored alert, using its stored features, strategy and clients."""
        a = self.store.get_alert(alert_id)
        X = pd.DataFrame([[a["features"][f] for f in self.features]], columns=self.features).astype(float)
        agg = a.get("aggregation") or {}
        strategy = agg.get("strategy", aggregation.DEFAULT_STRATEGY)
        ids = agg.get("active_clients")
        active = None if ids is None or len(ids) == len(self.bundle.models) else \
            np.array([i in set(ids) for i in range(len(self.bundle.models))])
        idx = self.classes.index(a["predicted_class"])
        t = time.perf_counter()
        e = self.explain(X, strategy, active, idx)
        ms = (time.perf_counter() - t) * 1000
        if abs(e["model_output"] - a["confidence"]) > 1e-6:
            raise RuntimeError("Recomputed ensemble output does not match the stored alert (models or weights changed); "
                               "explanation not stored.")
        expl = {"type": e["type"], "method": e["method"], "base_value": e["base_value"],
                "model_output": e["model_output"], "contributions": e["contributions"], "reasons": e["reasons"]}
        top = [c["feature"] for c in e["contributions"][:5]]
        return self.store.set_alert_explanation(alert_id, expl, mitre.mapping_for(a["predicted_class"], top), actor, ms)
