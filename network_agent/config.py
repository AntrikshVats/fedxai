# Configuration for Network Agent

# The URL of the FastAPI backend prediction endpoint
BACKEND_URL = "http://127.0.0.1:8000/api/predict"

# Use custom local model trained on local traffic directly in the network agent
USE_LOCAL_MODEL = True
LOCAL_MODEL_PATH = "../dataset_tools/custom_model.json"
LOCAL_LABEL_MAP_PATH = "../dataset_tools/custom_model_labels.json"

# Network interface to sniff on. 
# If None, Scapy will use the default interface (usually the active Wi-Fi or Ethernet).
# Example: "eth0" or "Wi-Fi"
NETWORK_INTERFACE = "\\Device\\NPF_Loopback"

# Flow Expiration Timeout (in seconds)
# How long to wait since the last packet before considering a flow "complete"
FLOW_TIMEOUT = 5.0

# Print verbose logs to the console
VERBOSE = True
