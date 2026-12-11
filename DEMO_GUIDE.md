# TrustMesh demonstration guide

*Collaborative Intelligence. Explainable Security. Trusted Decisions.*

The full walkthrough is in [README.md → Demonstration workflow](README.md#demonstration-workflow).

## Launch (macOS)

```bash
./start_macos.sh                       # API :8000 + UI :5173
```

## Optional: genuine live traffic

```bash
# network_agent/config.py: NETWORK_INTERFACE = "lo0"   (local demo traffic)
cd network_agent && sudo ../backend/venv/bin/python sniffer.py
cd demo_server && python app.py        # target web server on :5000 (Flask)
python demo_server/port_scan.py        # generate traffic against localhost only
```

The agent sends **measured** flow features to the API. The live feature extractor approximates CICFlowMeter and is not validated, so live predictions may disagree with what the traffic "is". That is an honest limitation, not a bug to hide.

`DEMO_SCRIPTED_MODE = True` in `network_agent/config.py` additionally sends the old hardcoded templates for scan or flood bursts. Those events are labelled **SIMULATED** in every view. The attack scripts target 127.0.0.1 only; never point them at systems you do not own.

## No root? Use the simulated replay

Live Monitoring → Dataset replay. Rows of `dataset_tools/dataset.csv` are streamed through the real pipeline, and every event, alert and page carries a SIMULATED marker.
