"""
Persistent SOC store (SQLite, Python standard library only).

Entities: alerts, incidents, investigation notes, response actions (human-approved
recommendations) and an append-only audit log. Every state change writes an audit row.
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional

from . import mitre

ALERT_STATUSES = ["new", "acknowledged", "escalated", "dismissed"]
INCIDENT_STATUSES = ["open", "investigating", "contained", "resolved", "closed"]
INCIDENT_TRANSITIONS = {
    "open": {"investigating", "resolved", "closed"},
    "investigating": {"contained", "resolved", "open"},
    "contained": {"resolved", "investigating"},
    "resolved": {"closed", "investigating"},
    "closed": {"investigating"},  # re-open
}
SEVERITIES = ["low", "medium", "high", "critical"]
ACTION_DECISIONS = {"approve": "approved", "reject": "rejected", "complete": "completed"}

SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  created_at TEXT NOT NULL,
  source TEXT NOT NULL,
  simulated INTEGER NOT NULL DEFAULT 0,
  session_id TEXT,
  flow_key TEXT,
  flow_info TEXT,
  predicted_class TEXT NOT NULL,
  confidence REAL NOT NULL,
  client_agreement REAL,
  risk_score REAL NOT NULL,
  severity TEXT NOT NULL,
  needs_review INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'new',
  probabilities TEXT,
  features TEXT,
  explanation TEXT,
  risk TEXT,
  mitre TEXT,
  aggregation TEXT,
  incident_id INTEGER,
  acknowledged_by TEXT,
  acknowledged_at TEXT
);
CREATE TABLE IF NOT EXISTS incidents (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  title TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'open',
  severity TEXT NOT NULL,
  assignee TEXT,
  summary TEXT,
  resolution TEXT,
  resolved_at TEXT,
  created_by TEXT
);
CREATE TABLE IF NOT EXISTS notes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  incident_id INTEGER NOT NULL,
  author TEXT NOT NULL,
  body TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS response_actions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  incident_id INTEGER NOT NULL,
  action_id TEXT NOT NULL,
  title TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'proposed',
  decided_by TEXT,
  decided_at TEXT,
  note TEXT
);
CREATE TABLE IF NOT EXISTS audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  created_at TEXT NOT NULL,
  entity_type TEXT NOT NULL,
  entity_id INTEGER NOT NULL,
  action TEXT NOT NULL,
  actor TEXT NOT NULL,
  detail TEXT
);
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  created_at TEXT NOT NULL,
  source TEXT NOT NULL,
  simulated INTEGER NOT NULL DEFAULT 0,
  session_id TEXT,
  flow_key TEXT,
  predicted_class TEXT NOT NULL,
  confidence REAL NOT NULL,
  client_agreement REAL,
  mean_js_divergence REAL,
  active_clients TEXT,
  strategy TEXT,
  features TEXT,
  probabilities TEXT,
  prediction_ms REAL,
  explanation_ms REAL,
  alert_id INTEGER
);
CREATE INDEX IF NOT EXISTS idx_events_created ON events(created_at);
CREATE INDEX IF NOT EXISTS idx_alerts_created ON alerts(created_at);
CREATE INDEX IF NOT EXISTS idx_alerts_flow ON alerts(flow_key, predicted_class, created_at);
"""

JSON_COLS = {"probabilities", "features", "explanation", "risk", "mitre", "aggregation", "detail", "timing", "active_clients"}
# Columns added after the first release; created on start-up if an older database is opened.
ALERT_MIGRATIONS = {"explanation_status": "TEXT", "timing": "TEXT", "flow_fingerprint": "TEXT", "source_id": "TEXT"}


class NotFound(Exception):
    pass


class InvalidTransition(Exception):
    pass


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def default_db_path() -> str:
    from .artifacts import BACKEND_DIR
    d = os.environ.get("FEDXAI_DATA_DIR", os.path.join(BACKEND_DIR, "data"))
    return os.path.join(d, "fedxai.db")


class Store:
    def __init__(self, path: Optional[str] = None):
        self.path = path or default_db_path()
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        self._lock = threading.RLock()
        with self._conn() as c:
            c.execute("PRAGMA journal_mode=WAL")   # concurrent readers while the API writes
            c.executescript(SCHEMA)
            have = {r[1] for r in c.execute("PRAGMA table_info(alerts)").fetchall()}
            for col, typ in ALERT_MIGRATIONS.items():
                if col not in have:
                    c.execute(f"ALTER TABLE alerts ADD COLUMN {col} {typ}")
            c.execute("CREATE INDEX IF NOT EXISTS idx_alerts_recur ON alerts(predicted_class, created_at)")

    @contextmanager
    def _conn(self):
        """One connection per unit of work: commit on success, roll back on any error, always close."""
        c = sqlite3.connect(self.path, timeout=10, check_same_thread=False)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA busy_timeout=10000")
        try:
            yield c
            c.commit()
        except BaseException:
            c.rollback()
            raise
        finally:
            c.close()

    @staticmethod
    def _row(r) -> Dict:
        d = dict(r)
        for k in list(d):
            if k in JSON_COLS and d[k] is not None:
                d[k] = json.loads(d[k])
            if k in ("simulated", "needs_review"):
                d[k] = bool(d[k])
        return d

    def _audit(self, c, entity_type, entity_id, action, actor, detail=None):
        c.execute("INSERT INTO audit(created_at, entity_type, entity_id, action, actor, detail) VALUES (?,?,?,?,?,?)",
                  (now(), entity_type, entity_id, action, actor, json.dumps(detail) if detail is not None else None))

    # ------------------------------------------------------------ alerts
    def recent_related(self, predicted_class: str, flow_fingerprint: Optional[str], flow_key: Optional[str],
                       source_id: Optional[str], window_min: int) -> List[tuple]:
        """Prior same-class alerts in the window, as (age_seconds, relation) with relation
        'same_flow' (same fingerprint or flow key) or 'same_source' (same source, different flow)."""
        if not (flow_fingerprint or flow_key or source_id):
            return []
        t_now = datetime.now(timezone.utc)
        since = (t_now - timedelta(minutes=window_min)).isoformat(timespec="milliseconds")
        cond, args = [], []
        for col, v in (("flow_fingerprint", flow_fingerprint), ("flow_key", flow_key), ("source_id", source_id)):
            if v:
                cond.append(f"{col}=?"); args.append(v)
        with self._conn() as c:
            rows = c.execute(f"SELECT created_at, flow_fingerprint, flow_key, source_id FROM alerts "
                             f"WHERE predicted_class=? AND created_at>=? AND ({' OR '.join(cond)})",
                             [predicted_class, since] + args).fetchall()
        out = []
        for r in rows:
            age = (t_now - datetime.fromisoformat(r["created_at"])).total_seconds()
            same_flow = (flow_fingerprint and r["flow_fingerprint"] == flow_fingerprint) or \
                        (flow_key and r["flow_key"] == flow_key)
            out.append((age, "same_flow" if same_flow else "same_source"))
        return out

    def create_alert(self, a: Dict, actor: str = "system") -> Dict:
        cols = ["created_at", "source", "simulated", "session_id", "flow_key", "flow_info", "predicted_class",
                "confidence", "client_agreement", "risk_score", "severity", "needs_review", "status",
                "probabilities", "features", "explanation", "risk", "mitre", "aggregation",
                "explanation_status", "timing", "flow_fingerprint", "source_id"]
        rec = {"created_at": now(), "status": "new", **a}
        vals = [json.dumps(rec.get(k)) if k in JSON_COLS else rec.get(k) for k in cols]
        vals[cols.index("simulated")] = int(bool(rec.get("simulated")))
        vals[cols.index("needs_review")] = int(bool(rec.get("needs_review")))
        with self._lock, self._conn() as c:
            cur = c.execute(f"INSERT INTO alerts({','.join(cols)}) VALUES ({','.join('?' * len(cols))})", vals)
            aid = cur.lastrowid
            self._audit(c, "alert", aid, "created", actor,
                        {"source": rec.get("source"), "class": rec["predicted_class"], "risk": rec["risk_score"]})
        return self.get_alert(aid)

    def get_alert(self, alert_id: int) -> Dict:
        with self._conn() as c:
            r = c.execute("SELECT * FROM alerts WHERE id=?", (alert_id,)).fetchone()
        if not r:
            raise NotFound(f"alert {alert_id}")
        return self._row(r)

    def list_alerts(self, status=None, severity=None, predicted_class=None, source=None,
                    simulated: Optional[bool] = None, incident_id=None, limit=200, offset=0,
                    min_confidence=None, max_confidence=None, min_risk=None, since=None, until=None,
                    q=None, has_incident: Optional[bool] = None) -> Dict:
        where, args = [], []
        for col, op, val in (("confidence", ">=", min_confidence), ("confidence", "<=", max_confidence),
                             ("risk_score", ">=", min_risk), ("created_at", ">=", since), ("created_at", "<=", until)):
            if val is not None:
                where.append(f"{col} {op} ?"); args.append(val)
        if q:
            like = f"%{q}%"
            where.append("(flow_info LIKE ? OR flow_key LIKE ? OR session_id LIKE ? OR CAST(id AS TEXT) = ?)")
            args += [like, like, like, q.lstrip('#')]
        if has_incident is not None:
            where.append("incident_id IS NOT NULL" if has_incident else "incident_id IS NULL")
        for col, val in (("status", status), ("severity", severity), ("predicted_class", predicted_class),
                         ("source", source), ("incident_id", incident_id)):
            if val is not None:
                where.append(f"{col}=?"); args.append(val)
        if simulated is not None:
            where.append("simulated=?"); args.append(int(simulated))
        w = ("WHERE " + " AND ".join(where)) if where else ""
        with self._conn() as c:
            total = c.execute(f"SELECT COUNT(*) FROM alerts {w}", args).fetchone()[0]
            rows = c.execute(f"SELECT * FROM alerts {w} ORDER BY id DESC LIMIT ? OFFSET ?",
                             args + [limit, offset]).fetchall()
        return {"total": total, "items": [self._row(r) for r in rows]}

    def set_alert_status(self, alert_id: int, status: str, actor: str, reason: str = None) -> Dict:
        if status not in ALERT_STATUSES:
            raise InvalidTransition(f"unknown alert status {status}")
        a = self.get_alert(alert_id)
        with self._lock, self._conn() as c:
            if status == "acknowledged":
                c.execute("UPDATE alerts SET status=?, acknowledged_by=?, acknowledged_at=? WHERE id=?",
                          (status, actor, now(), alert_id))
            else:
                c.execute("UPDATE alerts SET status=? WHERE id=?", (status, alert_id))
            self._audit(c, "alert", alert_id, f"status:{a['status']}->{status}", actor, {"reason": reason})
        return self.get_alert(alert_id)

    def set_alert_explanation(self, alert_id: int, explanation: Dict, mitre_list: List[Dict], actor: str,
                              explanation_ms: float) -> Dict:
        a = self.get_alert(alert_id)
        timing = dict(a.get("timing") or {}, explanation_ms=explanation_ms, explanation_mode="on_demand")
        with self._lock, self._conn() as c:
            c.execute("UPDATE alerts SET explanation=?, mitre=?, explanation_status='computed', timing=? WHERE id=?",
                      (json.dumps(explanation), json.dumps(mitre_list), json.dumps(timing), alert_id))
            self._audit(c, "alert", alert_id, "explanation_computed", actor, {"explanation_ms": round(explanation_ms, 1)})
        return self.get_alert(alert_id)

    # ------------------------------------------------------------ scored events (all predictions, incl. normal)
    def record_event(self, e: Dict) -> int:
        cols = ["created_at", "source", "simulated", "session_id", "flow_key", "predicted_class", "confidence",
                "client_agreement", "mean_js_divergence", "active_clients", "strategy", "features", "probabilities",
                "prediction_ms", "explanation_ms", "alert_id"]
        rec = {"created_at": now(), **e}
        vals = [json.dumps(rec.get(k)) if k in JSON_COLS else rec.get(k) for k in cols]
        vals[cols.index("simulated")] = int(bool(rec.get("simulated")))
        with self._lock, self._conn() as c:
            return c.execute(f"INSERT INTO events({','.join(cols)}) VALUES ({','.join('?' * len(cols))})", vals).lastrowid

    def event_counts(self) -> Dict:
        with self._conn() as c:
            rows = c.execute("SELECT source, simulated, COUNT(*) FROM events GROUP BY source, simulated").fetchall()
        by_source = {r[0]: r[2] for r in rows}
        sim = sum(r[2] for r in rows if r[1])
        total = sum(r[2] for r in rows)
        return {"total": total, "simulated": sim, "genuine": total - sim, "by_source": by_source}

    def list_events(self, limit=1000, source=None, simulated: Optional[bool] = None, since=None) -> List[Dict]:
        where, args = [], []
        if source:
            where.append("source=?"); args.append(source)
        if simulated is not None:
            where.append("simulated=?"); args.append(int(simulated))
        if since:
            where.append("created_at>=?"); args.append(since)
        w = ("WHERE " + " AND ".join(where)) if where else ""
        with self._conn() as c:
            rows = c.execute(f"SELECT * FROM events {w} ORDER BY id DESC LIMIT ?", args + [limit]).fetchall()
        return [self._row(r) for r in rows]

    # ------------------------------------------------------------ incidents
    def create_incident(self, title: str, alert_ids: List[int], actor: str, severity: str = None,
                        assignee: str = None, summary: str = None) -> Dict:
        alerts = [self.get_alert(i) for i in alert_ids]
        if severity is None:
            ranks = [SEVERITIES.index(a["severity"]) for a in alerts if a["severity"] in SEVERITIES]
            severity = SEVERITIES[max(ranks)] if ranks else "medium"
        if severity not in SEVERITIES:
            raise InvalidTransition(f"unknown severity {severity}")
        ts = now()
        with self._lock, self._conn() as c:
            cur = c.execute("INSERT INTO incidents(title, created_at, updated_at, status, severity, assignee, summary, created_by)"
                            " VALUES (?,?,?,?,?,?,?,?)", (title, ts, ts, "open", severity, assignee, summary, actor))
            iid = cur.lastrowid
            classes = []
            for a in alerts:
                c.execute("UPDATE alerts SET incident_id=?, status='escalated' WHERE id=?", (iid, a["id"]))
                self._audit(c, "alert", a["id"], f"status:{a['status']}->escalated", actor, {"incident_id": iid})
                classes.append(a["predicted_class"])
            seen = set()
            for cls in classes:
                for p in mitre.PLAYBOOKS.get(cls, []):
                    if p["action_id"] in seen:
                        continue
                    seen.add(p["action_id"])
                    c.execute("INSERT INTO response_actions(incident_id, action_id, title, status) VALUES (?,?,?,?)",
                              (iid, p["action_id"], p["title"], "proposed"))
            self._audit(c, "incident", iid, "created", actor,
                        {"alert_ids": alert_ids, "severity": severity, "assignee": assignee})
        return self.get_incident(iid)

    def get_incident(self, incident_id: int) -> Dict:
        with self._conn() as c:
            r = c.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
            if not r:
                raise NotFound(f"incident {incident_id}")
            inc = self._row(r)
            inc["alerts"] = [self._row(x) for x in c.execute(
                "SELECT * FROM alerts WHERE incident_id=? ORDER BY id", (incident_id,)).fetchall()]
            inc["notes"] = [dict(x) for x in c.execute(
                "SELECT * FROM notes WHERE incident_id=? ORDER BY id", (incident_id,)).fetchall()]
            inc["actions"] = [dict(x) for x in c.execute(
                "SELECT * FROM response_actions WHERE incident_id=? ORDER BY id", (incident_id,)).fetchall()]
            inc["audit"] = [self._row(x) for x in c.execute(
                "SELECT * FROM audit WHERE (entity_type='incident' AND entity_id=?) OR "
                "(entity_type='alert' AND entity_id IN (SELECT id FROM alerts WHERE incident_id=?)) ORDER BY id",
                (incident_id, incident_id)).fetchall()]
        inc["mitre"] = []
        seen = set()
        for a in inc["alerts"]:
            for m in (a.get("mitre") or []):
                key = m.get("sub_technique_id") or m["technique_id"]
                if key not in seen:
                    seen.add(key); inc["mitre"].append(m)
        inc["automation_policy"] = mitre.AUTOMATION_POLICY
        return inc

    def list_incidents(self, status=None, severity=None, limit=200) -> List[Dict]:
        where, args = [], []
        if status:
            where.append("i.status=?"); args.append(status)
        if severity:
            where.append("i.severity=?"); args.append(severity)
        w = ("WHERE " + " AND ".join(where)) if where else ""
        with self._conn() as c:
            rows = c.execute(f"SELECT i.*, (SELECT COUNT(*) FROM alerts a WHERE a.incident_id=i.id) AS alert_count "
                             f"FROM incidents i {w} ORDER BY i.id DESC LIMIT ?", args + [limit]).fetchall()
        return [self._row(r) for r in rows]

    def update_incident(self, incident_id: int, actor: str, status: str = None, assignee: str = None,
                        severity: str = None, resolution: str = None, summary: str = None) -> Dict:
        inc = self.get_incident(incident_id)
        sets, args, changes = [], [], {}
        if status is not None and status != inc["status"]:
            if status not in INCIDENT_STATUSES:
                raise InvalidTransition(f"unknown status {status}")
            if status not in INCIDENT_TRANSITIONS[inc["status"]]:
                raise InvalidTransition(f"cannot move incident from {inc['status']} to {status}")
            if status in ("resolved", "closed") and not (resolution or inc["resolution"]):
                raise InvalidTransition("a resolution summary is required to resolve or close an incident")
            sets.append("status=?"); args.append(status); changes["status"] = [inc["status"], status]
            if status == "resolved":
                sets.append("resolved_at=?"); args.append(now())
        if severity is not None and severity != inc["severity"]:
            if severity not in SEVERITIES:
                raise InvalidTransition(f"unknown severity {severity}")
            sets.append("severity=?"); args.append(severity); changes["severity"] = [inc["severity"], severity]
        for col, val in (("assignee", assignee), ("resolution", resolution), ("summary", summary)):
            if val is not None and val != inc[col]:
                sets.append(f"{col}=?"); args.append(val); changes[col] = [inc[col], val]
        if not sets:
            return inc
        sets.append("updated_at=?"); args.append(now())
        with self._lock, self._conn() as c:
            c.execute(f"UPDATE incidents SET {', '.join(sets)} WHERE id=?", args + [incident_id])
            self._audit(c, "incident", incident_id, "updated", actor, changes)
        return self.get_incident(incident_id)

    def add_note(self, incident_id: int, author: str, body: str) -> Dict:
        self.get_incident(incident_id)
        if not body.strip():
            raise InvalidTransition("note body is empty")
        with self._lock, self._conn() as c:
            c.execute("INSERT INTO notes(incident_id, author, body, created_at) VALUES (?,?,?,?)",
                      (incident_id, author, body.strip(), now()))
            c.execute("UPDATE incidents SET updated_at=? WHERE id=?", (now(), incident_id))
            self._audit(c, "incident", incident_id, "note_added", author, {"length": len(body)})
        return self.get_incident(incident_id)

    def decide_action(self, incident_id: int, action_row_id: int, decision: str, actor: str, note: str = None) -> Dict:
        if decision not in ACTION_DECISIONS:
            raise InvalidTransition(f"decision must be one of {list(ACTION_DECISIONS)}")
        inc = self.get_incident(incident_id)
        act = next((a for a in inc["actions"] if a["id"] == action_row_id), None)
        if act is None:
            raise NotFound(f"action {action_row_id}")
        new = ACTION_DECISIONS[decision]
        allowed = {"proposed": {"approved", "rejected"}, "approved": {"completed", "rejected"},
                   "rejected": {"approved"}, "completed": set()}
        if new not in allowed[act["status"]]:
            raise InvalidTransition(f"cannot move action from {act['status']} to {new}")
        with self._lock, self._conn() as c:
            c.execute("UPDATE response_actions SET status=?, decided_by=?, decided_at=?, note=? WHERE id=?",
                      (new, actor, now(), note, action_row_id))
            self._audit(c, "incident", incident_id, f"action:{act['action_id']}:{act['status']}->{new}", actor,
                        {"note": note, "executed_by_system": False})
        return self.get_incident(incident_id)

    def audit_log(self, entity_type=None, entity_id=None, limit=200) -> List[Dict]:
        where, args = [], []
        if entity_type:
            where.append("entity_type=?"); args.append(entity_type)
        if entity_id is not None:
            where.append("entity_id=?"); args.append(entity_id)
        w = ("WHERE " + " AND ".join(where)) if where else ""
        with self._conn() as c:
            rows = c.execute(f"SELECT * FROM audit {w} ORDER BY id DESC LIMIT ?", args + [limit]).fetchall()
        return [self._row(r) for r in rows]

    # ------------------------------------------------------------ overview
    def overview(self, hours: int = 24) -> Dict:
        since = (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat(timespec="milliseconds")
        with self._conn() as c:
            q = lambda sql, a=(): c.execute(sql, a).fetchall()
            by_sev = {r[0]: r[1] for r in q("SELECT severity, COUNT(*) FROM alerts GROUP BY severity")}
            by_status = {r[0]: r[1] for r in q("SELECT status, COUNT(*) FROM alerts GROUP BY status")}
            by_class = {r[0]: r[1] for r in q("SELECT predicted_class, COUNT(*) FROM alerts GROUP BY predicted_class")}
            by_source = {r[0]: r[1] for r in q("SELECT source, COUNT(*) FROM alerts GROUP BY source")}
            simulated = q("SELECT COUNT(*) FROM alerts WHERE simulated=1")[0][0]
            total = q("SELECT COUNT(*) FROM alerts")[0][0]
            timeline = [{"bucket": r[0], "count": r[1], "max_risk": r[2]} for r in q(
                "SELECT substr(created_at,1,16) AS b, COUNT(*), MAX(risk_score) FROM alerts WHERE created_at>=? "
                "GROUP BY b ORDER BY b", (since,))]
            inc_status = {r[0]: r[1] for r in q("SELECT status, COUNT(*) FROM incidents GROUP BY status")}
            mtta = q("SELECT AVG((julianday(acknowledged_at)-julianday(created_at))*86400.0) FROM alerts "
                     "WHERE acknowledged_at IS NOT NULL")[0][0]
            mttr = q("SELECT AVG((julianday(resolved_at)-julianday(created_at))*86400.0) FROM incidents "
                     "WHERE resolved_at IS NOT NULL")[0][0]
            top = [self._row(r) for r in q("SELECT * FROM alerts WHERE status IN ('new','acknowledged') "
                                           "ORDER BY risk_score DESC, id DESC LIMIT 8")]
        return {
            "alerts_total": total, "alerts_simulated": simulated, "alerts_by_severity": by_sev,
            "alerts_by_status": by_status, "alerts_by_class": by_class, "alerts_by_source": by_source,
            "timeline_per_minute": timeline, "incidents_by_status": inc_status,
            "mean_time_to_acknowledge_s": mtta, "mean_time_to_resolve_s": mttr, "top_open_alerts": top,
        }
