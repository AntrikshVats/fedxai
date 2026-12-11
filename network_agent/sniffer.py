"""
TrustMesh Network Agent.

Captures packets (Scapy, requires root/Administrator), builds bidirectional flows,
extracts the 15 model features and POSTs them to the backend
(/api/monitoring/events). The backend runs the federated ensemble, the ensemble
explanation, risk scoring and alerting. The agent never fabricates a prediction.

Genuine mode (default): only features measured from captured packets are sent.

Scripted demo mode (config.DEMO_SCRIPTED_MODE = True): additionally sends the
hardcoded templates copied from attack_examples.txt when a port-scan burst or a
flood on ports 5000/5001 is observed. Those events are sent with
mode="scripted_demo" and are displayed as SIMULATED by the backend and UI.

macOS:  sudo ./venv/bin/python sniffer.py      (set NETWORK_INTERFACE = "lo0" for local demos)
"""

import json
import queue
import sys
import threading
import time

import requests
from scapy.all import IP, TCP, UDP, sniff

import config
from flow_features import Flow

IGNORED_PORTS = {8000, 5173}            # our own API / UI
prediction_queue = queue.Queue(maxsize=500)
active_flows, flows_lock = {}, threading.Lock()
packet_counter = {"n": 0}
counter_lock = threading.Lock()

# ---------------------------------------------------------------- scripted demo (SIMULATED)
# Feature templates copied from attack_examples.txt. Used ONLY when DEMO_SCRIPTED_MODE is True.
DEMO_TEMPLATES = {
    "port_scan": [29, 6, 0, 0, 34482.75862, 3.333333333, 24, 0, 275862.069, 0, 6, 2, 68965.51724, 1, 1],
    "dos_5000": [82900000, 0, 969, 235, 0.07227157, 854.5714286, 220, 1, 144.1095111, 144526, 4344, 0,
                 0.156588402, 7, 0],
    "ddos_5001": [16986, 0, 0, 229, 250.9200401, 1162.7, 72, 1982, 486241.2178, 23879, 5840, 0, 376.3800602, 3, 1],
}
scan_tracker, scan_lock = {}, threading.Lock()
dst_volume, dst_lock = {}, threading.Lock()
last_demo_emit = {}

local_model = local_labels = None
if config.USE_LOCAL_MODEL:
    try:
        import numpy as np
        import xgboost as xgb
        local_model = xgb.XGBClassifier()
        local_model.load_model(config.LOCAL_MODEL_PATH)
        with open(config.LOCAL_LABEL_MAP_PATH) as f:
            local_labels = {int(k): v for k, v in json.load(f).items()}
        print("Legacy local model loaded (console output only; not sent to backend).")
    except Exception as e:
        print(f"Legacy local model not loaded: {e}")


def flow_key(ip_src, ip_dst, sport, dport, proto):
    if (ip_src, sport) < (ip_dst, dport):
        return f"{ip_src}:{sport}-{ip_dst}:{dport}-{proto}"
    return f"{ip_dst}:{dport}-{ip_src}:{sport}-{proto}"


def process_packet(packet):
    try:
        if not packet.haslayer(IP):
            return
        ip = packet[IP]
        header_len = ip.ihl * 4
        tcp_window, psh = None, False
        if packet.haslayer(TCP):
            l4 = packet[TCP]
            header_len += l4.dataofs * 4
            tcp_window = int(l4.window)
            psh = "P" in str(l4.flags)
        elif packet.haslayer(UDP):
            l4 = packet[UDP]
            header_len += 8
        else:
            return
        sport, dport = int(l4.sport), int(l4.dport)
        if sport in IGNORED_PORTS or dport in IGNORED_PORTS:
            return
        payload_len = len(bytes(l4.payload))
        t = float(packet.time)
        with counter_lock:
            packet_counter["n"] += 1

        key = flow_key(ip.src, ip.dst, sport, dport, ip.proto)
        with flows_lock:
            if key not in active_flows:
                active_flows[key] = Flow(ip.src, ip.dst, sport, dport, ip.proto, t, config.ACTIVITY_TIMEOUT)
            f = active_flows[key]
            f.add_packet(t, payload_len, ip.src == f.src_ip and sport == f.src_port, header_len, psh, tcp_window)

        if config.DEMO_SCRIPTED_MODE:
            with scan_lock:
                s = scan_tracker.setdefault(ip.src, {"ports": set(), "last": t})
                if t - s["last"] > 3.0:
                    s["ports"] = set()
                s["ports"].add(dport)
                s["last"] = t
            with dst_lock:
                v = dst_volume.setdefault(dport, [])
                v.append(t)
                if len(v) > 2000:
                    del v[:1000]
    except Exception as e:
        if config.VERBOSE:
            print(f"packet error: {e}")


def enqueue(features, info, key, mode="live", source_ip=None):
    try:
        prediction_queue.put_nowait({"features": features, "flow_info": info, "flow_key": key, "mode": mode,
                                     "source_ip": source_ip})
    except queue.Full:
        pass


def flow_manager():
    while True:
        now = time.time()
        expired = []
        with flows_lock:
            for key, f in list(active_flows.items()):
                if f.n_packets >= config.MIN_PACKETS and now - getattr(f, "last_scored", 0) > config.RESCORE_INTERVAL:
                    enqueue(f.extract_features(),
                            f"{f.src_ip}:{f.src_port} -> {f.dst_ip}:{f.dst_port} proto {f.protocol} ({f.n_packets} pkts)",
                            key, source_ip=f.src_ip)
                    f.last_scored = now
                if now - f.last_time > config.FLOW_TIMEOUT:
                    expired.append(key)
            for key in expired:
                f = active_flows.pop(key)
                if 1 <= f.n_packets < config.MIN_PACKETS:  # score short flows once on expiry
                    enqueue(f.extract_features(),
                            f"{f.src_ip}:{f.src_port} -> {f.dst_ip}:{f.dst_port} proto {f.protocol} ({f.n_packets} pkts)",
                            key, source_ip=f.src_ip)

        if config.DEMO_SCRIPTED_MODE:
            with scan_lock:
                for ip, s in scan_tracker.items():
                    if len(s["ports"]) > 30 and now - last_demo_emit.get(("scan", ip), 0) > 3:
                        enqueue(DEMO_TEMPLATES["port_scan"],
                                f"[SCRIPTED DEMO - template, not measured] {ip} touched {len(s['ports'])} ports",
                                f"demo-scan-{ip}", mode="scripted_demo")
                        last_demo_emit[("scan", ip)] = now
            with dst_lock:
                for port, name in ((5000, "dos_5000"), (5001, "ddos_5001")):
                    recent = [x for x in dst_volume.get(port, []) if x > now - 5]
                    if len(recent) >= 100 and now - last_demo_emit.get(("vol", port), 0) > 3:
                        enqueue(DEMO_TEMPLATES[name],
                                f"[SCRIPTED DEMO - template, not measured] {len(recent)} pkts/5s to port {port}",
                                f"demo-vol-{port}", mode="scripted_demo")
                        last_demo_emit[("vol", port)] = now
        time.sleep(1.0)


def sender():
    """Batch queued flows and POST them to the backend, one batch per mode."""
    while True:
        batch = []
        try:
            batch.append(prediction_queue.get(timeout=2.0))
            while len(batch) < 50:
                batch.append(prediction_queue.get_nowait())
        except queue.Empty:
            pass
        if not batch:
            continue
        with counter_lock:
            pkts, packet_counter["n"] = packet_counter["n"], 0
        for mode in ("live", "scripted_demo"):
            flows = [{"features": b["features"], "flow_info": b["flow_info"], "flow_key": b["flow_key"],
                      "source_ip": b.get("source_ip")}
                     for b in batch if b["mode"] == mode]
            if not flows:
                continue
            try:
                r = requests.post(config.BACKEND_EVENTS_URL, timeout=30, json={
                    "flows": flows, "mode": mode, "interface": str(config.NETWORK_INTERFACE or "default"),
                    "packets_seen": pkts if mode == "live" else 0})
                if r.status_code != 200:
                    print(f"backend error {r.status_code}: {r.text[:200]}")
                    continue
                for res in r.json()["results"]:
                    report(res, mode)
            except requests.RequestException as e:
                print(f"backend unreachable: {e}")
            pkts = 0
        if local_model is not None:
            import numpy as np
            for b in batch:
                p = local_model.predict_proba(np.array([b["features"]]))[0]
                print(f"   [legacy local model, console only] {b['flow_info']}: {local_labels[int(p.argmax())]}")


def report(res, mode):
    if not config.VERBOSE:
        return
    normal = res["predicted_class"] == "Normal Traffic"
    color = "\033[92m" if normal else "\033[91m"
    tag = "[SIMULATED] " if mode == "scripted_demo" else ""
    alert = f" alert #{res['alert_id']} risk {res['risk_score']}" if res.get("alert_id") else ""
    print(f"{tag}[{res['flow_info']}] {color}{res['predicted_class']} ({res['confidence']:.2%}){alert}\033[0m")


def wait_for_backend(timeout=30):
    start = time.time()
    while time.time() - start < timeout:
        try:
            if requests.get(config.BACKEND_HEALTH_URL, timeout=2).status_code == 200:
                print("Backend is ready.")
                return True
        except requests.RequestException:
            pass
        time.sleep(2)
    print("WARNING: backend not reachable yet; events will be retried per batch.")
    return False


def main():
    print("TrustMesh Network Agent")
    print(f"  backend: {config.BACKEND_EVENTS_URL}")
    print(f"  interface: {config.NETWORK_INTERFACE or 'scapy default'}")
    if config.DEMO_SCRIPTED_MODE:
        print("  \033[93mSCRIPTED DEMO MODE ON: template events will be sent and labelled SIMULATED\033[0m")
    wait_for_backend()
    threading.Thread(target=flow_manager, daemon=True).start()
    threading.Thread(target=sender, daemon=True).start()
    try:
        kw = {"iface": config.NETWORK_INTERFACE} if config.NETWORK_INTERFACE else {}
        sniff(prn=process_packet, store=False, **kw)
    except KeyboardInterrupt:
        print("\nStopping agent.")
    except Exception as e:
        print(f"Failed to start sniffer: {e}")
        print("Packet capture requires root (macOS/Linux: sudo) or Administrator + Npcap (Windows).")
        sys.exit(1)


if __name__ == "__main__":
    main()
