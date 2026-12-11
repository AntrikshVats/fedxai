"""
Transparent, rule-based alert risk scoring (a documented triage POLICY, not a learned model).

    risk = min(100, base + recurrence_points)

    base              = 100 * class_severity * confidence
    class_severity    : DDoS 0.70, DoS 0.65, Port Scanning 0.45, Normal Traffic 0
    confidence        : ensemble probability of the predicted class

    recurrence_points = RECURRENCE_MAX_POINTS * (1 - exp(-R / RECURRENCE_SCALE))      (bounded: at most 15)
    R                 = sum over prior alerts of the SAME class in the last 30 minutes of
                        relation_weight * exp(-age_seconds / RECURRENCE_TAU_S)
    relation_weight   : 1.00  same flow     (identical feature fingerprint, or the same flow key,
                                             e.g. a live 5-tuple re-scored)
                        0.25  same source   (different flow from the same source address)
                        0     anything else (unrelated events never inflate each other; a replay
                                             session or scenario run is context only, not identity)

Severity bands: critical >= 80, high >= 60, medium >= 35, low > 0, none = 0.

Consequences (by construction):
* a single confident detection is at most "high" (DDoS 70, DoS 65, Port Scanning 45);
* "critical" requires corroboration: repeated identical flows, or sustained activity from one
  source (with no decay, roughly 14+ recent alerts of the class from that source for DDoS);
* recurrence decays with a 5-minute time constant, so old activity stops counting.

A separate `needs_review` flag (it does not change the score) is raised when the prediction is
uncertain: ensemble confidence < 0.60, or fewer than 75% of active clients agree with the ensemble.
"""

import math
from typing import Dict, Iterable, Optional, Tuple

CLASS_SEVERITY = {"DDoS": 0.70, "DoS": 0.65, "Port Scanning": 0.45, "Normal Traffic": 0.0}
BANDS = [(80, "critical"), (60, "high"), (35, "medium"), (0.0001, "low")]
RECURRENCE_MAX_POINTS = 15.0
RECURRENCE_SCALE = 3.0
RECURRENCE_TAU_S = 300.0
RECURRENCE_WINDOW_MIN = 30
RELATION_WEIGHTS = {"same_flow": 1.0, "same_source": 0.25}
CONFIDENCE_REVIEW, AGREEMENT_REVIEW = 0.60, 0.75


def severity_band(score: float) -> str:
    for threshold, name in BANDS:
        if score >= threshold:
            return name
    return "none"


def recurrence(priors: Iterable[Tuple[float, str]]) -> Dict:
    """priors: (age_seconds, relation) for prior same-class alerts inside the window."""
    r, counts = 0.0, {"same_flow": 0, "same_source": 0}
    for age, rel in priors:
        w = RELATION_WEIGHTS.get(rel, 0.0)
        if w <= 0:
            continue
        counts[rel] += 1
        r += w * math.exp(-max(age, 0.0) / RECURRENCE_TAU_S)
    pts = RECURRENCE_MAX_POINTS * (1.0 - math.exp(-r / RECURRENCE_SCALE))
    return {"decayed_weight": r, "points": pts, "prior_same_flow": counts["same_flow"],
            "prior_same_source": counts["same_source"]}


def score(predicted_class: str, confidence: float, client_agreement: float = 1.0,
          rec: Optional[Dict] = None) -> Dict:
    sev = CLASS_SEVERITY.get(predicted_class, 0.5)
    base = 100.0 * sev * float(confidence)
    rec = rec or recurrence([])
    points = rec["points"] if sev > 0 else 0.0
    value = min(100.0, base + points)
    reasons = []
    if confidence < CONFIDENCE_REVIEW:
        reasons.append(f"ensemble confidence {confidence:.2f} < {CONFIDENCE_REVIEW}")
    if client_agreement < AGREEMENT_REVIEW:
        reasons.append(f"client agreement {client_agreement:.2f} < {AGREEMENT_REVIEW}")
    return {
        "score": round(value, 1),
        "severity": severity_band(value),
        "components": {
            "class_severity": sev, "confidence": float(confidence), "base": round(base, 2),
            "recurrence_points": round(points, 2), "recurrence_weight": round(rec["decayed_weight"], 3),
            "prior_same_flow": rec["prior_same_flow"], "prior_same_source": rec["prior_same_source"],
        },
        "needs_review": bool(reasons) and sev > 0,
        "review_reasons": reasons,
        "policy": "rule-based triage policy (see core/risk.py); not a learned model",
    }
