"""
Monitoring Manager - monitoring sessions and the events that feed them.

Session modes
  live           receives flow features POSTed by network_agent/sniffer.py
                 (packet capture needs root, so capture runs in the agent, not the API)
  replay         SIMULATED: streams rows of a stored dataset through the real pipeline
  scripted_demo  SIMULATED: events from the agent's optional hardcoded demo templates

Every prediction stored here was produced by the real federated pipeline; the
`simulated` flag records whether its INPUT was measured traffic or not.
"""

import threading
import time
from collections import Counter, deque
from datetime import datetime, timezone
from typing import Callable, Dict, List, Optional

# Canonical model label is "Normal Traffic"; tolerate legacy spellings.
NORMAL_LABELS = {"Normal Traffic", "Normal_Traffic", "Normal"}
MODES = {"live": False, "replay": True, "scripted_demo": True}  # mode -> simulated


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


class MonitoringSession:
    """Represents a single monitoring session"""

    def __init__(self, interface: str, session_id: str, mode: str = "live"):
        if mode not in MODES:
            raise ValueError(f"unknown mode {mode}")
        self.interface = interface
        self.session_id = session_id
        self.mode = mode
        self.simulated = MODES[mode]
        self.is_active = False
        self.start_time = None
        self.stop_time = None
        self.flows = {}
        self.predictions = []
        self.packet_count = 0
        self.event_count = 0
        self.threat_count = 0
        self.class_counts = Counter()
        self.last_event_at = None
        self.replay_info = None
        self.replay_correct = 0
        self.replay_labelled = 0
        self.rate_window = deque(maxlen=600)
        self.lock = threading.Lock()
        self._stop_event = threading.Event()

    def start(self):
        self.is_active = True
        self.start_time = datetime.now()
        self.flows = {}
        self.predictions = []
        self.packet_count = 0
        self.threat_count = 0
        self._stop_event.clear()

    def stop(self):
        self.is_active = False
        self.stop_time = datetime.now()
        self._stop_event.set()

    def add_packet(self, n: int = 1):
        with self.lock:
            self.packet_count += n

    def add_flow(self, flow_key: str, flow_info: dict):
        with self.lock:
            self.flows[flow_key] = {**flow_info, "detected_at": _now()}
            if len(self.flows) > 500:
                for k in list(self.flows)[:100]:
                    del self.flows[k]

    def add_prediction(self, prediction: dict):
        with self.lock:
            prediction.setdefault("timestamp", _now())
            prediction["simulated"] = self.simulated
            prediction["mode"] = self.mode
            self.predictions.append(prediction)
            if len(self.predictions) > 500:
                self.predictions = self.predictions[-500:]
            self.event_count += 1
            self.last_event_at = time.time()
            self.rate_window.append(self.last_event_at)
            cls = prediction.get("predicted_class")
            self.class_counts[cls] += 1
            if cls not in NORMAL_LABELS:
                self.threat_count += 1
            if prediction.get("true_label") is not None:
                self.replay_labelled += 1
                self.replay_correct += int(prediction["true_label"] == cls)

    def get_status(self) -> dict:
        with self.lock:
            uptime = None
            if self.start_time:
                end = datetime.now() if self.is_active else (self.stop_time or datetime.now())
                uptime = (end - self.start_time).total_seconds()
            recent = [t for t in self.rate_window if t >= time.time() - 60]
            return {
                "session_id": self.session_id,
                "interface": self.interface,
                "mode": self.mode,
                "simulated": self.simulated,
                "is_active": self.is_active,
                "start_time": self.start_time.isoformat() if self.start_time else None,
                "uptime_seconds": uptime,
                "packet_count": self.packet_count,
                "event_count": self.event_count,
                "threat_count": self.threat_count,
                "active_flows": len(self.flows),
                "predictions_count": len(self.predictions),
                "class_counts": dict(self.class_counts),
                "events_last_minute": len(recent),
                "agent_connected": (self.mode != "replay" and self.last_event_at is not None
                                    and time.time() - self.last_event_at < 15),
                "last_event_at": self.last_event_at,
                "replay": None if self.replay_info is None else {
                    **self.replay_info,
                    "labelled_events": self.replay_labelled,
                    "observed_accuracy": (self.replay_correct / self.replay_labelled) if self.replay_labelled else None,
                },
            }

    def get_flows(self) -> dict:
        with self.lock:
            return dict(self.flows)

    def get_predictions(self, limit: int = 20) -> list:
        with self.lock:
            return self.predictions[-limit:]

    # -------------------------------------------------------------- replay
    def run_replay(self, rows: List[Dict], process: Callable[[Dict], Dict], rate_per_s: float, loop: bool):
        """Background thread: stream rows through `process` (the real pipeline)."""
        self.replay_info = {"total_rows": len(rows), "rate_per_s": rate_per_s, "loop": loop, "position": 0}

        def worker():
            i = 0
            while not self._stop_event.is_set():
                if i >= len(rows):
                    if not loop:
                        break
                    i = 0
                try:
                    pred = process(rows[i])
                    self.add_prediction(pred)
                except Exception as e:  # keep the session alive, surface the error
                    self.add_prediction({"predicted_class": "ERROR", "error": str(e), "confidence": 0.0})
                i += 1
                self.replay_info["position"] = i
                self._stop_event.wait(1.0 / max(rate_per_s, 0.1))
            self.stop()

        threading.Thread(target=worker, daemon=True, name=f"replay-{self.session_id}").start()


class MonitoringManager:
    """Manages multiple monitoring sessions"""

    def __init__(self):
        self.sessions: Dict[str, MonitoringSession] = {}
        self.lock = threading.Lock()

    def create_session(self, interface: str, session_id: str = None, mode: str = "live") -> MonitoringSession:
        if session_id is None:
            session_id = f"{mode}_{interface}_{int(time.time() * 1000)}".replace(" ", "_")
        with self.lock:
            for sid, session in list(self.sessions.items()):
                if session.interface == interface and session.is_active and session.mode == mode:
                    session.stop()
            session = MonitoringSession(interface, session_id, mode)
            self.sessions[session_id] = session
            return session

    def get_session(self, session_id: str) -> Optional[MonitoringSession]:
        with self.lock:
            return self.sessions.get(session_id)

    def get_active_session(self, interface: str = None, mode: str = None) -> Optional[MonitoringSession]:
        with self.lock:
            for session in reversed(list(self.sessions.values())):
                if session.is_active and (interface is None or session.interface == interface) \
                        and (mode is None or session.mode == mode):
                    return session
        return None

    def stop_session(self, session_id: str) -> bool:
        with self.lock:
            session = self.sessions.get(session_id)
        if session:
            session.stop()
            return True
        return False

    def get_all_sessions(self) -> list:
        with self.lock:
            sessions = list(self.sessions.values())
        return [s.get_status() for s in sessions]

    def get_session_status(self, session_id: str) -> Optional[dict]:
        with self.lock:
            session = self.sessions.get(session_id)
        return session.get_status() if session else None


# Global monitoring manager instance
monitoring_manager = MonitoringManager()
