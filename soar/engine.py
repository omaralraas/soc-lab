"""Playbook engine: match an alert to a playbook, group it into a case, run the steps.

Playbook YAML (see soar/playbooks/):

    name: endpoint-compromise
    title: Endpoint compromise triage
    trigger:
      sources: [splunk, sentinel]            # optional
      title_any: [LSASS, comsvcs]           # case-insensitive substrings of the alert title
      techniques_any: [T1003.001]           # optional
      min_severity: medium                  # optional
    priority: 50                            # highest matching playbook wins
    group_by: host                          # host | ip | user | title: alerts sharing it join one open case
    steps:
      - id: ti
        action: enrich_ti
      - id: approve
        action: require_approval
        when: "ctx.score >= 70"             # Jinja2 expression (sandboxed)
        with: {message: "Isolate {{ alert.hosts[0] }}?"}
      - id: isolate
        action: contain_host
        foreach: "alert.hosts"              # run once per item; `item` is available in templates
        with: {host: "{{ item }}"}
"""
from __future__ import annotations

from pathlib import Path

import yaml
from jinja2.sandbox import SandboxedEnvironment

from . import PLAYBOOKS
from .actions import ACTIONS, Pause
from .models import NORMALISERS, SEVERITIES, Alert
from .store import Store

_env = SandboxedEnvironment()
_env.tests["internal"] = lambda ip: str(ip).startswith("10.")
_env.tests["external"] = lambda ip: not str(ip).startswith("10.")


def load_playbooks(folder: Path = PLAYBOOKS) -> list[dict]:
    pbs = []
    for p in sorted(folder.glob("*.yml")):
        pb = yaml.safe_load(p.read_text(encoding="utf-8"))
        pb["_file"] = p.name
        for s in pb.get("steps", []):
            if s["action"] not in ACTIONS:
                raise ValueError(f"{p.name}: unknown action {s['action']!r} (known: {sorted(ACTIONS)})")
        pbs.append(pb)
    return pbs


def _render(value, names: dict):
    if isinstance(value, str):
        return _env.from_string(value).render(**names) if "{{" in value or "{%" in value else value
    if isinstance(value, list):
        return [_render(v, names) for v in value]
    if isinstance(value, dict):
        return {k: _render(v, names) for k, v in value.items()}
    return value


def _expr(text: str, names: dict):
    return _env.compile_expression(text)(**names)


class Run:
    def __init__(self, engine, playbook, case_id, alert: Alert, ctx=None, approved=()):
        self.engine, self.store, self.playbook = engine, engine.store, playbook
        self.case_id, self.alert = case_id, alert
        self.ctx = ctx or {"steps": {}, "score": 0}
        self.approved = set(approved)
        self.step_id = ""

    def log(self, message, kind="playbook", data=None):
        self.store.log(self.case_id, f"playbook:{self.playbook['name']}", kind, message, data)

    def names(self, **extra):
        return {"alert": self.alert.to_dict(), "ctx": self.ctx, "steps": self.ctx["steps"],
                "case": {"id": self.case_id}, **extra}


class Engine:
    def __init__(self, store: Store | None = None, playbooks: list[dict] | None = None):
        self.store = store or Store()
        self.playbooks = playbooks if playbooks is not None else load_playbooks()

    def match(self, alert: Alert) -> dict | None:
        best = None
        for pb in self.playbooks:
            t = pb.get("trigger", {})
            if t.get("sources") and alert.source not in t["sources"]:
                continue
            if t.get("min_severity") and alert.sev_rank < SEVERITIES.index(t["min_severity"]):
                continue
            title_ok = not t.get("title_any") or any(s.lower() in alert.title.lower() for s in t["title_any"])
            tech_ok = not t.get("techniques_any") or bool(set(t["techniques_any"]) & set(alert.techniques))
            if t.get("title_any") and t.get("techniques_any"):
                ok = title_ok or tech_ok
            else:
                ok = title_ok and tech_ok
            if ok and (best is None or pb.get("priority", 0) > best.get("priority", 0)):
                best = pb
        return best

    @staticmethod
    def group_key(pb: dict, alert: Alert) -> str:
        by = pb.get("group_by", "title")
        pick = {"host": alert.hosts, "ip": [i for i in alert.ips if not i.startswith("10.")] or alert.ips,
                "user": alert.users}.get(by)
        if pick:
            return f"{pb['name']}:{by}:{pick[0]}"
        return f"{pb['name']}:title:{alert.title}"

    def handle(self, source: str, payload: dict) -> int:
        alert = NORMALISERS.get(source, NORMALISERS["generic"])(payload)
        pb = self.match(alert) or {"name": "triage-only", "steps": [{"id": "iocs", "action": "extract_iocs"},
                                                                    {"id": "ti", "action": "enrich_ti"}]}
        key = self.group_key(pb, alert)
        case_id = self.store.find_open_case(key)
        new = case_id is None
        if new:
            case_id = self.store.create_case(alert.title, alert.severity, key, pb["name"], alert.techniques)
        else:
            c = self.store.case(case_id)
            techs = sorted(set(c["techniques"]) | set(alert.techniques))
            sev = max(c["severity"], alert.severity, key=lambda s: SEVERITIES.index(s) if s in SEVERITIES else 2)
            self.store.update_case(case_id, techniques=techs, severity=sev)
        self.store.add_alert(case_id, alert)
        self.store.log(case_id, "soar", "alert", f"{'New case from' if new else 'Correlated into case:'} "
                                                 f"{source} alert '{alert.title}' ({alert.severity})")
        prior = [] if new else [a for a in self.store.case(case_id)["alerts"][:-1]]
        escalates = not new and alert.sev_rank > max(
            (SEVERITIES.index(a["severity"]) for a in prior if a["severity"] in SEVERITIES), default=0)
        human_involved = not new and bool(self.store.case(case_id)["approvals"])
        if new or (escalates and not human_involved):
            if escalates:
                self.store.log(case_id, "soar", "alert", f"Severity escalated to {alert.severity}: re-running the playbook")
            self.run(pb, case_id, alert)
        else:  # correlated alert: enrich its new IOCs, but don't repeat the response steps
            self.run(pb, case_id, alert, enrich_only=True)
        return case_id

    ENRICH = {"extract_iocs", "enrich_ti", "enrich_asset", "enrich_identity"}

    def run(self, pb: dict, case_id: int, alert: Alert, start_after: str | None = None, ctx=None, approved=(),
            enrich_only: bool = False):
        r = Run(self, pb, case_id, alert, ctx, approved)
        steps = pb.get("steps", [])
        if enrich_only:
            steps = [s for s in steps if s["action"] in self.ENRICH]
        if start_after:
            idx = next(i for i, s in enumerate(steps) if s["id"] == start_after)
            steps = steps[idx:]
        elif not ctx:
            r.log(f"Running playbook '{pb.get('title', pb['name'])}'")
        for step in steps:
            r.step_id = step["id"]
            names = r.names()
            if step.get("when") and not _expr(step["when"], names):
                r.log(f"skip {step['id']} (condition false: {step['when']})", kind="skip")
                continue
            items = [None]
            if step.get("foreach"):
                items = list(_expr(step["foreach"], names) or [])
                if not items:
                    r.log(f"skip {step['id']} (nothing in {step['foreach']})", kind="skip")
                    continue
            results = []
            try:
                for item in items:
                    params = _render(step.get("with", {}), r.names(item=item))
                    results.append(ACTIONS[step["action"]](r, **params))
            except Pause:
                return
            except Exception as e:  # noqa: BLE001 - a failing step is logged; the case keeps going if allowed
                r.log(f"step {step['id']} failed: {type(e).__name__}: {str(e)[:300]}", kind="error")
                if step.get("on_error", "stop") != "continue":
                    self.store.update_case(case_id, status="Needs analyst")
                    return
                continue
            r.ctx["steps"][step["id"]] = results[0] if len(results) == 1 else results
        c = self.store.case(case_id)
        if c and c["status"] in ("New", "Awaiting approval") and not any(
                a["state"] == "pending" for a in c["approvals"]):
            self.store.update_case(case_id, status="In progress")
        r.log("Enrichment of correlated alert finished" if enrich_only else "Playbook finished")

    def decide(self, approval_id: int, approve: bool, analyst: str = "analyst") -> int | None:
        rec = self.store.decide_approval(approval_id, approve)
        if not rec:
            return None
        case_id = rec["case_id"]
        self.store.log(case_id, analyst, "approval", f"{'APPROVED' if approve else 'REJECTED'}: {rec['message']}")
        if not approve:
            self.store.update_case(case_id, status="In progress")
            return case_id
        res = rec["resume"]
        pb = next((p for p in self.playbooks if p["name"] == res["playbook"]), None)
        if pb:
            alert = Alert(**res["alert"])
            self.run(pb, case_id, alert, start_after=res["step"], ctx=res["ctx"],
                     approved=set(res.get("approved", [])) | {res["step"]})
        return case_id
