"""
Attack Scenario Lab: deterministic, clearly labelled SYNTHETIC feature sequences.

Nothing here generates network traffic. A scenario is a sequence of 15-feature
vectors derived from the reference flows in attack_examples.txt:

  vector = reference_flow(profile) * intensity_scaling * (1 + jitter)

* profile    : which of the 10 reference flows of the phase's class is used
* intensity  : scales rate/volume features (bytes/s, packets/s, packet counts)
* jitter     : +-3% multiplicative noise from a seeded RNG (fully reproducible)
* source     : one documentation-range address per phase (198.18.0.0/15, RFC 2544); never contacted

The scaled vectors are hypothetical inputs. Whether the frozen models still
recognise them is exactly what the lab measures; the expected class is the
scenario's design label, not a guarantee.
"""

from __future__ import annotations

from typing import Dict, List

import numpy as np

from . import datasets

SCENARIOS: Dict[str, Dict] = {
    "ddos_flood": {"name": "DDoS flood", "description": "Baseline traffic, a distributed volumetric flood, then recovery.",
                   "phases": [("baseline", "Normal Traffic", 4), ("flood", "DDoS", 12), ("recovery", "Normal Traffic", 4)]},
    "dos_exhaustion": {"name": "DoS service exhaustion", "description": "Baseline, a single-source service-exhaustion attack (Slowloris/Hulk-like flow statistics), recovery.",
                       "phases": [("baseline", "Normal Traffic", 4), ("exhaustion", "DoS", 12), ("recovery", "Normal Traffic", 4)]},
    "port_scan": {"name": "Port scan sweep", "description": "Baseline, a reconnaissance sweep across ports, recovery.",
                  "phases": [("baseline", "Normal Traffic", 4), ("scan", "Port Scanning", 12), ("recovery", "Normal Traffic", 4)]},
    "multi_stage": {"name": "Multi-stage intrusion", "composed": True,
                    "description": "Reconnaissance followed by DoS and then DDoS impact phases.",
                    "phases": [("baseline", "Normal Traffic", 3), ("recon", "Port Scanning", 6), ("dos", "DoS", 6),
                               ("ddos", "DDoS", 6), ("recovery", "Normal Traffic", 3)]},
    "normal_baseline": {"name": "Normal baseline", "description": "Benign traffic only (false-positive check).",
                        "phases": [("baseline", "Normal Traffic", 20)]},
}

INTENSITIES = {"low": 0.5, "medium": 1.0, "high": 2.0}
RATE_FEATURES = ["Flow_Bytes_s", "Flow_Packets_s", "Bwd_Packets_s", "Total_Fwd_Packets"]
JITTER = 0.03
# Integer protocol fields are not jittered (a TCP window or header length does not vary by +-3%).
INTEGER_FIELDS = ["Bwd_Packet_Length_Min", "Init_Win_bytes_backward", "Fwd_Header_Length", "Max_Packet_Length",
                  "Min_Packet_Length", "Total_Fwd_Packets", "PSH_Flag_Count"]


def catalog(features: List[str]) -> Dict:
    ref = datasets.load("attack_examples", features)
    profiles = {}
    for cls in sorted(set(ref.y)):
        rows = [i for i, l in enumerate(ref.y) if l == cls]
        profiles[cls] = [{"profile": k, "reference_row": r} for k, r in enumerate(rows)]
    return {
        "scenarios": [{"id": k, "name": v["name"], "description": v["description"], "composed": v.get("composed", False),
                       "phases": [{"phase": p, "expected_class": c, "events": n} for p, c, n in v["phases"]],
                       "n_events": sum(n for _, _, n in v["phases"])} for k, v in SCENARIOS.items()],
        "intensities": INTENSITIES,
        "rate_features": RATE_FEATURES,
        "jitter": JITTER,
        "unjittered_integer_fields": INTEGER_FIELDS,
        "profiles_per_class": {c: len(v) for c, v in profiles.items()},
        "notice": "SYNTHETIC: feature vectors derived from reference flows; no packets are sent anywhere.",
        "composed_note": "A composed scenario is a sequence of the four supported classes. The classifier has no "
                         "'multi-stage' class: every event is classified independently into one of DDoS, DoS, "
                         "Normal Traffic or Port Scanning.",
    }


def generate(scenario: str, intensity: str, profile: int, seed: int, features: List[str]) -> List[Dict]:
    if scenario not in SCENARIOS:
        raise ValueError(f"unknown scenario {scenario}")
    if intensity not in INTENSITIES:
        raise ValueError(f"unknown intensity {intensity}")
    ref = datasets.load("attack_examples", features)
    by_class = {}
    for i, l in enumerate(ref.y):
        by_class.setdefault(l, []).append(i)
    if not 0 <= profile < min(len(v) for v in by_class.values()):
        raise ValueError("profile out of range")
    rng = np.random.default_rng(seed)
    scale = np.array([INTENSITIES[intensity] if f in RATE_FEATURES else 1.0 for f in features])
    int_mask = np.array([f in INTEGER_FIELDS for f in features])
    events, t = [], 0
    for phase_idx, (phase, cls, n) in enumerate(SCENARIOS[scenario]["phases"]):
        rows = by_class[cls]
        for k in range(n):
            # attack phases use the chosen profile; benign phases rotate through the normal flows
            r = rows[profile] if cls != "Normal Traffic" else rows[(profile + k) % len(rows)]
            base = ref.X.iloc[r].values.astype(float)
            s = scale if cls != "Normal Traffic" else np.ones_like(scale)
            jit = rng.uniform(-JITTER, JITTER, size=len(base)) * ~int_mask
            v = base * s * (1 + jit)
            v = np.where(int_mask, np.round(v), v)
            v = np.where(base == 0, 0.0, v)                      # keep structural zeros
            v = np.where(np.isin(base, [-1.0]), -1.0, v)          # keep 'not observed' sentinels
            events.append({"index": t, "phase": phase, "expected_class": cls, "reference_row": int(r),
                           "features": [float(x) for x in v],
                           "synthetic_source": f"198.18.{phase_idx}.10"})
            t += 1
    return events
