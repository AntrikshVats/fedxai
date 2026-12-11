"""
MITRE ATT&CK mapping (Enterprise matrix) and analyst playbooks.

Mappings are CLASS-LEVEL: the detector predicts a traffic class, not a specific
adversary procedure, so a mapping states which technique the detected behaviour
is consistent with. Each mapping carries its rationale and the flow features
that constitute supporting evidence.

Response actions are RECOMMENDATIONS ONLY. This system never executes network
or host actions; an analyst must approve and carry out every action.
"""

from typing import Dict, List

MITRE_MAPPINGS: Dict[str, List[Dict]] = {
    "Port Scanning": [{
        "tactic_id": "TA0007", "tactic": "Discovery",
        "technique_id": "T1046", "technique": "Network Service Discovery",
        "url": "https://attack.mitre.org/techniques/T1046/",
        "rationale": "Port scanning enumerates listening services on remote hosts, which is the behaviour T1046 describes.",
        "evidence_features": ["Total_Fwd_Packets", "Packet_Length_Mean", "Flow_Packets_s", "PSH_Flag_Count",
                              "Bwd_Packet_Length_Min"],
        "confidence": "class-level",
    }],
    "DoS": [{
        "tactic_id": "TA0040", "tactic": "Impact",
        "technique_id": "T1499", "technique": "Endpoint Denial of Service",
        "sub_technique_id": "T1499.002", "sub_technique": "Service Exhaustion Flood",
        "url": "https://attack.mitre.org/techniques/T1499/002/",
        "rationale": "CICIDS2017 DoS traffic (Hulk, GoldenEye, Slowloris, Slowhttptest) targets an application "
                     "service (HTTP) to exhaust its resources, matching Service Exhaustion Flood.",
        "evidence_features": ["Flow_IAT_Max", "Bwd_IAT_Total", "Active_Min", "Flow_Bytes_s", "Init_Win_bytes_backward"],
        "confidence": "class-level",
    }],
    "DDoS": [{
        "tactic_id": "TA0040", "tactic": "Impact",
        "technique_id": "T1498", "technique": "Network Denial of Service",
        "sub_technique_id": "T1498.001", "sub_technique": "Direct Network Flood",
        "url": "https://attack.mitre.org/techniques/T1498/001/",
        "rationale": "Distributed high-volume traffic aimed at degrading availability of the target network/service "
                     "is consistent with Direct Network Flood.",
        "evidence_features": ["Flow_Bytes_s", "Flow_Packets_s", "Bwd_Packets_s", "Packet_Length_Mean"],
        "confidence": "class-level",
    }],
    "Normal Traffic": [],
}

PLAYBOOKS: Dict[str, List[Dict]] = {
    "Port Scanning": [
        {"action_id": "verify_source", "title": "Verify whether the source host is an authorised scanner (asset inventory / change calendar)"},
        {"action_id": "review_exposed_services", "title": "Review which scanned ports are exposed and whether they should be"},
        {"action_id": "consider_block_source", "title": "Consider a temporary firewall rule for the source IP (requires change approval)"},
        {"action_id": "watch_followup", "title": "Watch the source for follow-up exploitation or authentication attempts"},
    ],
    "DoS": [
        {"action_id": "confirm_service_impact", "title": "Confirm service impact (latency, error rate, connection table usage)"},
        {"action_id": "rate_limit", "title": "Consider connection/rate limiting or timeout tuning on the targeted service"},
        {"action_id": "consider_block_source", "title": "Consider blocking the offending source address (requires change approval)"},
        {"action_id": "preserve_evidence", "title": "Preserve flow records and server logs for the incident window"},
    ],
    "DDoS": [
        {"action_id": "confirm_service_impact", "title": "Confirm service and upstream link impact"},
        {"action_id": "engage_upstream", "title": "Consider engaging the ISP / DDoS mitigation provider"},
        {"action_id": "rate_limit", "title": "Consider rate limiting / geo or ASN filtering at the edge (requires approval)"},
        {"action_id": "preserve_evidence", "title": "Preserve flow records for the incident window"},
    ],
    "Normal Traffic": [],
}

AUTOMATION_POLICY = ("Recommendations only. TrustMesh performs no autonomous blocking, isolation or other "
                     "disruptive response; every action requires an analyst decision recorded in the audit log.")


def mapping_for(class_name: str, top_features: List[str] = None) -> List[Dict]:
    """Mappings for a class, annotated with which evidence features were actually among the
    top SHAP contributors of this prediction."""
    out = []
    for m in MITRE_MAPPINGS.get(class_name, []):
        rec = dict(m)
        if top_features is not None:
            rec["observed_evidence"] = [f for f in m["evidence_features"] if f in top_features]
        out.append(rec)
    return out
