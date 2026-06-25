"""
Monitoring Manager - Manages network interface monitoring sessions
Tracks active flows and provides real-time monitoring status
"""

import threading
import time
from typing import Dict, List, Optional
from datetime import datetime
import json

class MonitoringSession:
    """Represents a single monitoring session on a network interface"""
    
    def __init__(self, interface: str, session_id: str):
        self.interface = interface
        self.session_id = session_id
        self.is_active = False
        self.start_time = None
        self.flows = {}  # Track detected flows: {flow_key: {info}}
        self.predictions = []  # Store recent predictions
        self.packet_count = 0
        self.threat_count = 0
        self.lock = threading.Lock()
    
    def start(self):
        """Start the monitoring session"""
        self.is_active = True
        self.start_time = datetime.now()
        self.flows = {}
        self.predictions = []
        self.packet_count = 0
        self.threat_count = 0
    
    def stop(self):
        """Stop the monitoring session"""
        self.is_active = False
    
    def add_packet(self):
        """Record a packet received"""
        with self.lock:
            self.packet_count += 1
    
    def add_flow(self, flow_key: str, flow_info: dict):
        """Add or update a flow"""
        with self.lock:
            self.flows[flow_key] = {
                **flow_info,
                "detected_at": datetime.now().isoformat()
            }
    
    def add_prediction(self, prediction: dict):
        """Add a prediction result"""
        with self.lock:
            prediction["timestamp"] = datetime.now().isoformat()
            self.predictions.append(prediction)
            # Keep only last 100 predictions
            if len(self.predictions) > 100:
                self.predictions = self.predictions[-100:]
            
            # Increment threat count if not normal
            if prediction.get("predicted_class") != "Normal_Traffic":
                self.threat_count += 1
    
    def get_status(self) -> dict:
        """Get current session status"""
        with self.lock:
            uptime = None
            if self.start_time:
                uptime = (datetime.now() - self.start_time).total_seconds()
            
            return {
                "session_id": self.session_id,
                "interface": self.interface,
                "is_active": self.is_active,
                "start_time": self.start_time.isoformat() if self.start_time else None,
                "uptime_seconds": uptime,
                "packet_count": self.packet_count,
                "threat_count": self.threat_count,
                "active_flows": len(self.flows),
                "predictions_count": len(self.predictions)
            }
    
    def get_flows(self) -> dict:
        """Get all tracked flows"""
        with self.lock:
            return dict(self.flows)
    
    def get_predictions(self, limit: int = 20) -> list:
        """Get recent predictions"""
        with self.lock:
            return self.predictions[-limit:]


class MonitoringManager:
    """Manages multiple monitoring sessions"""
    
    def __init__(self):
        self.sessions: Dict[str, MonitoringSession] = {}
        self.lock = threading.Lock()
    
    def create_session(self, interface: str, session_id: str = None) -> MonitoringSession:
        """Create a new monitoring session"""
        if session_id is None:
            session_id = f"{interface}_{int(time.time())}"
        
        with self.lock:
            # Stop any existing session on this interface
            for sid, session in list(self.sessions.items()):
                if session.interface == interface and session.is_active:
                    session.stop()
            
            # Create new session
            session = MonitoringSession(interface, session_id)
            self.sessions[session_id] = session
            return session
    
    def get_session(self, session_id: str) -> Optional[MonitoringSession]:
        """Get a monitoring session by ID"""
        with self.lock:
            return self.sessions.get(session_id)
    
    def get_active_session(self, interface: str = None) -> Optional[MonitoringSession]:
        """Get the active session for an interface, or any active session if interface is None"""
        with self.lock:
            for session in self.sessions.values():
                if session.is_active:
                    if interface is None or session.interface == interface:
                        return session
        return None
    
    def stop_session(self, session_id: str) -> bool:
        """Stop a monitoring session"""
        with self.lock:
            session = self.sessions.get(session_id)
            if session:
                session.stop()
                return True
        return False
    
    def get_all_sessions(self) -> list:
        """Get info about all sessions"""
        with self.lock:
            return [s.get_status() for s in self.sessions.values()]
    
    def get_session_status(self, session_id: str) -> Optional[dict]:
        """Get status of a specific session"""
        with self.lock:
            session = self.sessions.get(session_id)
            if session:
                return session.get_status()
        return None


# Global monitoring manager instance
monitoring_manager = MonitoringManager()
