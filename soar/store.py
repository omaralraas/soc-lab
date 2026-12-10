"""SQLite case store: cases, alerts, artifacts (IOCs + enrichment), timeline, approvals."""
from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import STATE

SCHEMA = """
CREATE TABLE IF NOT EXISTS cases (
    id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT, severity TEXT, status TEXT DEFAULT 'New',
    disposition TEXT DEFAULT '', score INTEGER DEFAULT 0, group_key TEXT, playbook TEXT,
    assignee TEXT DEFAULT '', created TEXT, updated TEXT, techniques TEXT DEFAULT '[]', summary TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT, case_id INTEGER, source TEXT, title TEXT, severity TEXT,
    time TEXT, body TEXT);
CREATE TABLE IF NOT EXISTS artifacts (
    id INTEGER PRIMARY KEY AUTOINCREMENT, case_id INTEGER, type TEXT, value TEXT, verdict TEXT DEFAULT '',
    enrichment TEXT DEFAULT '{}', UNIQUE(case_id, type, value));
CREATE TABLE IF NOT EXISTS timeline (
    id INTEGER PRIMARY KEY AUTOINCREMENT, case_id INTEGER, ts TEXT, actor TEXT, kind TEXT, message TEXT,
    data TEXT DEFAULT '{}');
CREATE TABLE IF NOT EXISTS approvals (
    id INTEGER PRIMARY KEY AUTOINCREMENT, case_id INTEGER, step TEXT, message TEXT, state TEXT DEFAULT 'pending',
    resume TEXT, created TEXT, decided TEXT DEFAULT '');
"""


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Store:
    def __init__(self, path: Path | None = None):
        self.path = path or STATE / "soar.db"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        with self.conn() as c:
            c.executescript(SCHEMA)

    @contextmanager
    def conn(self):
        with self._lock:
            c = sqlite3.connect(self.path)
            c.row_factory = sqlite3.Row
            try:
                yield c
                c.commit()
            finally:
                c.close()

    # ------------------------------------------------------------------ cases
    def find_open_case(self, group_key: str, window_hours: int = 24) -> int | None:
        if not group_key:
            return None
        since = (datetime.now(timezone.utc) - timedelta(hours=window_hours)).isoformat()
        with self.conn() as c:
            r = c.execute("SELECT id FROM cases WHERE group_key=? AND status NOT IN ('Closed') AND created>=? "
                          "ORDER BY id DESC LIMIT 1", (group_key, since)).fetchone()
        return r["id"] if r else None

    def create_case(self, title, severity, group_key, playbook, techniques) -> int:
        with self.conn() as c:
            cur = c.execute("INSERT INTO cases(title,severity,group_key,playbook,created,updated,techniques) "
                            "VALUES(?,?,?,?,?,?,?)", (title, severity, group_key, playbook, now(), now(),
                                                     json.dumps(techniques)))
            return cur.lastrowid

    def update_case(self, case_id: int, **fields) -> None:
        if not fields:
            return
        fields["updated"] = now()
        if "techniques" in fields and not isinstance(fields["techniques"], str):
            fields["techniques"] = json.dumps(fields["techniques"])
        cols = ", ".join(f"{k}=?" for k in fields)
        with self.conn() as c:
            c.execute(f"UPDATE cases SET {cols} WHERE id=?", (*fields.values(), case_id))  # noqa: S608 - fixed column names

    def case(self, case_id: int) -> dict | None:
        with self.conn() as c:
            r = c.execute("SELECT * FROM cases WHERE id=?", (case_id,)).fetchone()
            if not r:
                return None
            d = dict(r)
            d["techniques"] = json.loads(d["techniques"] or "[]")
            d["alerts"] = [dict(a) | {"body": json.loads(a["body"])} for a in
                           c.execute("SELECT * FROM alerts WHERE case_id=? ORDER BY id", (case_id,))]
            d["artifacts"] = [dict(a) | {"enrichment": json.loads(a["enrichment"])} for a in
                              c.execute("SELECT * FROM artifacts WHERE case_id=? ORDER BY type, value", (case_id,))]
            d["timeline"] = [dict(t) | {"data": json.loads(t["data"])} for t in
                             c.execute("SELECT * FROM timeline WHERE case_id=? ORDER BY id", (case_id,))]
            d["approvals"] = [dict(a) for a in c.execute("SELECT * FROM approvals WHERE case_id=? ORDER BY id", (case_id,))]
        return d

    def cases(self) -> list[dict]:
        with self.conn() as c:
            rows = c.execute("SELECT c.*, (SELECT COUNT(*) FROM alerts a WHERE a.case_id=c.id) AS n_alerts, "
                             "(SELECT COUNT(*) FROM approvals p WHERE p.case_id=c.id AND p.state='pending') AS pending "
                             "FROM cases c ORDER BY c.id DESC").fetchall()
        return [dict(r) for r in rows]

    # ------------------------------------------------------------------ children
    def add_alert(self, case_id: int, alert) -> None:
        with self.conn() as c:
            c.execute("INSERT INTO alerts(case_id,source,title,severity,time,body) VALUES(?,?,?,?,?,?)",
                      (case_id, alert.source, alert.title, alert.severity, alert.time, json.dumps(alert.to_dict())))

    def add_artifact(self, case_id: int, type_: str, value: str) -> None:
        with self.conn() as c:
            c.execute("INSERT OR IGNORE INTO artifacts(case_id,type,value) VALUES(?,?,?)", (case_id, type_, value))

    def enrich_artifact(self, case_id: int, type_: str, value: str, verdict: str, enrichment: dict) -> None:
        with self.conn() as c:
            c.execute("INSERT OR IGNORE INTO artifacts(case_id,type,value) VALUES(?,?,?)", (case_id, type_, value))
            old = c.execute("SELECT enrichment, verdict FROM artifacts WHERE case_id=? AND type=? AND value=?",
                            (case_id, type_, value)).fetchone()
            merged = json.loads(old["enrichment"] or "{}") | enrichment
            rank = ["", "benign", "unknown", "suspicious", "malicious"]
            v = verdict if rank.index(verdict if verdict in rank else "") >= rank.index(old["verdict"] or "") else old["verdict"]
            c.execute("UPDATE artifacts SET enrichment=?, verdict=? WHERE case_id=? AND type=? AND value=?",
                      (json.dumps(merged), v, case_id, type_, value))

    def log(self, case_id: int, actor: str, kind: str, message: str, data: dict | None = None) -> None:
        with self.conn() as c:
            c.execute("INSERT INTO timeline(case_id,ts,actor,kind,message,data) VALUES(?,?,?,?,?,?)",
                      (case_id, now(), actor, kind, message, json.dumps(data or {}, default=str)))

    def request_approval(self, case_id: int, step: str, message: str, resume: dict) -> int:
        with self.conn() as c:
            cur = c.execute("INSERT INTO approvals(case_id,step,message,resume,created) VALUES(?,?,?,?,?)",
                            (case_id, step, message, json.dumps(resume, default=str), now()))
            return cur.lastrowid

    def decide_approval(self, approval_id: int, approve: bool) -> dict | None:
        with self.conn() as c:
            r = c.execute("SELECT * FROM approvals WHERE id=? AND state='pending'", (approval_id,)).fetchone()
            if not r:
                return None
            c.execute("UPDATE approvals SET state=?, decided=? WHERE id=?",
                      ("approved" if approve else "rejected", now(), approval_id))
            return dict(r) | {"resume": json.loads(r["resume"])}
