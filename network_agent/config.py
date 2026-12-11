# Configuration for the TrustMesh Network Agent

# Backend event-ingestion endpoint (the agent sends extracted flow features; the backend runs
# the federated ensemble, explanation, risk scoring and alerting).
BACKEND_EVENTS_URL = "http://127.0.0.1:8000/api/monitoring/events"
BACKEND_HEALTH_URL = "http://127.0.0.1:8000/api/health"

# Network interface to sniff on. None = Scapy default interface.
# macOS loopback: "lo0"   Linux loopback: "lo"   Windows Npcap loopback: "\\Device\\NPF_Loopback"
NETWORK_INTERFACE = None

# Flow expiration timeout (seconds since the last packet).
FLOW_TIMEOUT = 5.0

# CICFlowMeter activity timeout used to split a flow into active/idle periods (seconds).
ACTIVITY_TIMEOUT = 5.0

# Minimum packets before a flow is scored, and seconds between re-scoring the same flow.
MIN_PACKETS = 5
RESCORE_INTERVAL = 5.0

# SCRIPTED DEMO MODE (default OFF).
# When True, the agent ALSO emits hardcoded feature templates (copied from attack_examples.txt)
# when it sees port-scan bursts or floods on ports 5000/5001. These events are NOT measured
# traffic: they are sent with mode="scripted_demo" and are shown as SIMULATED everywhere.
DEMO_SCRIPTED_MODE = False

# Legacy: print predictions of the separately trained single model in dataset_tools/ to the
# console (never sent to the backend; does not affect alerts).
USE_LOCAL_MODEL = False
LOCAL_MODEL_PATH = "../dataset_tools/custom_model.json"
LOCAL_LABEL_MAP_PATH = "../dataset_tools/custom_model_labels.json"

VERBOSE = True
