"""Playbook actions. Each takes a Run plus keyword params and returns a JSON-able result.

Response actions (contain_host, block_ip, disable_user, purge_email...) are SIMULATED: they log
the exact API call a real SOAR would make and record the change in soar/state/, so you can
practise the workflow safely. Swap the body for a real API call when you go to production.
"""
from __future__ import annotations

import ipaddress
import json
import os
from datetime import datetime, timezone

from . import STATE


class Pause(Exception):
    """Raised by require_approval: the playbook stops until an analyst approves."""


ACTIONS = {}


def action(name):
    def deco(fn):
        ACTIONS[name] = fn
        return fn
    return deco


def _intel():
    from labctl.scenario import intel
    return intel


def _state_json(name: str, default):
    p = STATE / name
    return json.loads(p.read_text()) if p.exists() else default


def _save_state_json(name: str, data) -> None:
    STATE.mkdir(parents=True, exist_ok=True)
    (STATE / name).write_text(json.dumps(data, indent=2))


CORPORATE_NET = ipaddress.ip_network("10.0.0.0/8")


def ip_kind(ip: str) -> str:
    """internal = the company LAN. Note: Python's is_private is True for the RFC 5737 documentation
    ranges the lab's attackers use, so it must not be used to decide what is "ours"."""
    a = ipaddress.ip_address(ip)
    if a in CORPORATE_NET:
        return "internal"
    if a.is_loopback or a.is_link_local or a.is_multicast or a.is_unspecified:
        return "special"
    return "external"


# ----------------------------------------------------------------------------- enrichment
@action("extract_iocs")
def extract_iocs(run, **_):
    a = run.alert
    counts = {}
    for t, values in (("host", a.hosts), ("user", a.users), ("ip", a.ips), ("domain", a.domains),
                      ("sha256", a.hashes)):
        for v in values:
            run.store.add_artifact(run.case_id, t, v)
        counts[t] = len(values)
    run.log(f"Extracted IOCs: {counts}")
    return counts


@action("enrich_ti")
def enrich_ti(run, **_):
    ti = {r["indicator"].lower(): r for r in _intel().threat_intel()}
    hits = []
    for t, values in (("ip", run.alert.ips), ("domain", run.alert.domains), ("sha256", run.alert.hashes)):
        for v in values:
            r = ti.get(v.lower())
            if t == "ip" and not r:
                kind = ip_kind(v)
                run.store.enrich_artifact(run.case_id, t, v, "benign" if kind == "internal" else "unknown",
                                          {"ip_kind": kind})
                continue
            if r:
                verdict = "malicious" if int(r["confidence"]) >= 70 else "suspicious"
                run.store.enrich_artifact(run.case_id, t, v, verdict, {"ti": r})
                hits.append({"type": t, "value": v, "threat": r["threat"], "confidence": int(r["confidence"]),
                             "verdict": verdict})
            else:
                run.store.enrich_artifact(run.case_id, t, v, "unknown", {"ti": None})
    run.ctx["ti_hits"] = hits
    run.log(f"Threat intel: {len(hits)} hit(s)" + (": " + ", ".join(f"{h['value']} = {h['threat']}" for h in hits) if hits else ""))
    return {"hits": hits}


@action("enrich_asset")
def enrich_asset(run, **_):
    assets = {a["host"].upper(): a for a in _intel().assets()} | {a["ip"]: a for a in _intel().assets()}
    found = []
    for v in run.alert.hosts + [ip for ip in run.alert.ips if ip.startswith("10.")]:
        a = assets.get(v.upper() if not v[0].isdigit() else v)
        if a:
            run.store.enrich_artifact(run.case_id, "host" if not v[0].isdigit() else "ip", v, "", {"asset": a})
            found.append(a)
    crit = max((["low", "medium", "high", "critical"].index(a["criticality"]) for a in found), default=-1)
    run.ctx["asset_criticality"] = ["low", "medium", "high", "critical"][crit] if crit >= 0 else "unknown"
    run.log("Assets: " + (", ".join(f"{a['host']} ({a['role']}, {a['criticality']}, owner {a['owner'] or '-'})"
                                     for a in found) or "none known"))
    return {"assets": found}


@action("enrich_identity")
def enrich_identity(run, **_):
    ids = {}
    for i in _intel().identities():
        ids[i["user"].lower()] = i
        ids[i["upn"].lower()] = i
    found = []
    for u in run.alert.users:
        i = ids.get(u.lower())
        run.store.enrich_artifact(run.case_id, "user", u, "", {"identity": i} if i else {"identity": "not in directory"})
        if i:
            found.append(i)
    run.ctx["privileged_user"] = any(i["privileged"] == "true" for i in found)
    run.log("Identities: " + (", ".join(f"{i['user']} ({i['department']}{', PRIVILEGED' if i['privileged'] == 'true' else ''})"
                                         for i in found) or "none in directory"))
    return {"identities": found}


# ----------------------------------------------------------------------------- SIEM pivots
@action("query_splunk")
def query_splunk(run, spl: str, earliest: str = "0", name: str = "", max_rows: int = 20, **_):
    from labctl.engines import Splunk
    rows = Splunk().search(spl, earliest=earliest)
    run.log(f"Splunk {name or 'query'}: {len(rows)} row(s)", kind="query", data={"spl": spl, "rows": rows[:max_rows]})
    return {"count": len(rows), "rows": rows[:max_rows]}


@action("query_kql")
def query_kql(run, kql: str, name: str = "", max_rows: int = 20, **_):
    from labctl.engines import Kusto
    rows = Kusto().query(kql)
    run.log(f"KQL {name or 'query'}: {len(rows)} row(s)", kind="query", data={"kql": kql, "rows": rows[:max_rows]})
    return {"count": len(rows), "rows": rows[:max_rows]}


# ----------------------------------------------------------------------------- decisions
@action("score")
def score(run, add: dict | None = None, **_):
    base = {"informational": 10, "low": 20, "medium": 40, "high": 60, "critical": 75}[run.alert.severity]
    s, why = base, [f"base {base} ({run.alert.severity})"]
    if any(h["verdict"] == "malicious" for h in run.ctx.get("ti_hits", [])):
        s += 25
        why.append("+25 threat-intel match")
    crit = run.ctx.get("asset_criticality")
    if crit in ("high", "critical"):
        s += 10 if crit == "high" else 20
        why.append(f"+{10 if crit == 'high' else 20} {crit} asset")
    if run.ctx.get("privileged_user"):
        s += 15
        why.append("+15 privileged account")
    for label, pts in (add or {}).items():
        if pts:
            s += int(pts)
            why.append(f"+{int(pts)} {label}")
    s = min(100, s)
    sev = "critical" if s >= 80 else "high" if s >= 60 else "medium" if s >= 40 else "low"
    from .models import SEVERITIES
    if SEVERITIES.index(run.alert.severity) > SEVERITIES.index(sev):  # never below the alert's own severity
        sev = run.alert.severity
    run.ctx["score"] = s
    run.store.update_case(run.case_id, score=s, severity=sev)
    run.log(f"Risk score {s} -> {sev}: " + ", ".join(why))
    return {"score": s, "severity": sev, "why": why}


@action("set_status")
def set_status(run, status: str, **_):
    run.store.update_case(run.case_id, status=status)
    run.log(f"Status -> {status}")
    return {"status": status}


@action("assign")
def assign(run, to: str, **_):
    run.store.update_case(run.case_id, assignee=to)
    run.log(f"Assigned to {to}")
    return {"assignee": to}


@action("require_approval")
def require_approval(run, message: str, **_):
    if run.step_id in run.approved:
        run.log(f"Approval for '{run.step_id}' granted - continuing")
        return {"approved": True}
    aid = run.store.request_approval(run.case_id, run.step_id, message,
                                     {"playbook": run.playbook["name"], "step": run.step_id, "ctx": run.ctx,
                                      "alert": run.alert.to_dict(), "approved": list(run.approved)})
    run.store.update_case(run.case_id, status="Awaiting approval")
    run.log(f"Waiting for analyst approval #{aid}: {message}", kind="approval")
    raise Pause()


@action("close_case")
def close_case(run, disposition: str = "True Positive", **_):
    run.store.update_case(run.case_id, status="Closed", disposition=disposition)
    run.log(f"Case closed: {disposition}")
    return {"disposition": disposition}


# ----------------------------------------------------------------------------- response (simulated)
def _record(name: str, key: str, entry: dict) -> None:
    data = _state_json(name, {})
    data[key] = entry | {"time": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    _save_state_json(name, data)


@action("contain_host")
def contain_host(run, host: str, **_):
    _record("containment.json", host, {"case": run.case_id, "action": "isolate"})
    run.log(f"[SIMULATED] Isolated {host} - real call: POST https://api.securitycenter.microsoft.com/api/machines/"
            f"<machineId of {host}>/isolate {{\"IsolationType\":\"Full\"}}", kind="response")
    return {"isolated": host}


@action("block_ip")
def block_ip(run, ip: str, **_):
    if ip_kind(ip) != "external":
        run.log(f"Refusing to block internal address {ip}", kind="response")
        return {"blocked": None}
    _record("blocklist.json", ip, {"case": run.case_id, "type": "ip"})
    rules = STATE / "soar-blocklist.rules"
    sid = 9100000 + int(ipaddress.ip_address(ip)) % 99999
    line = f'drop ip {ip} any -> $HOME_NET any (msg:"SOAR block {ip} (case {run.case_id})"; sid:{sid}; rev:1;)\n'
    if not rules.exists() or line not in rules.read_text():
        with rules.open("a") as f:
            f.write(line)
    run.log(f"[SIMULATED] Blocked {ip} at the firewall; Suricata drop rule appended to soar/state/soar-blocklist.rules",
            kind="response")
    return {"blocked": ip}


@action("block_domain")
def block_domain(run, domain: str, **_):
    _record("blocklist.json", domain, {"case": run.case_id, "type": "domain"})
    run.log(f"[SIMULATED] Sinkholed {domain} on the corporate DNS resolver (DC01)", kind="response")
    return {"blocked": domain}


@action("disable_user")
def disable_user(run, user: str, **_):
    _record("disabled_users.json", user, {"case": run.case_id})
    run.log(f"[SIMULATED] Disabled {user} - real calls: AD Disable-ADAccount -Identity {user.split('@')[0]}; "
            f"Graph PATCH /v1.0/users/{user} {{\"accountEnabled\": false}}", kind="response")
    return {"disabled": user}


@action("revoke_sessions")
def revoke_sessions(run, user: str, **_):
    run.log(f"[SIMULATED] Revoked sign-in sessions - real call: Graph POST /v1.0/users/{user}/revokeSignInSessions",
            kind="response")
    return {"revoked": user}


@action("reset_password")
def reset_password(run, user: str, **_):
    run.log(f"[SIMULATED] Forced password reset for {user} at next sign-in", kind="response")
    return {"reset": user}


@action("purge_email")
def purge_email(run, sha256: str = "", sender: str = "", **_):
    run.log(f"[SIMULATED] Soft-deleted matching messages from all mailboxes (sender={sender or '-'}, "
            f"attachment sha256={sha256[:16] or '-'}...) - real: Defender XDR 'Soft delete' / New-ComplianceSearchAction -Purge",
            kind="response")
    return {"purged": True}


@action("notify")
def notify(run, message: str, **_):
    url = os.environ.get("SOAR_NOTIFY_WEBHOOK")
    sent = False
    if url:
        import requests
        try:
            requests.post(url, json={"text": f"[SOC Lab case {run.case_id}] {message}"}, timeout=5)
            sent = True
        except requests.RequestException:
            pass
    run.log(f"Notification{' sent' if sent else ' (set SOAR_NOTIFY_WEBHOOK for Slack/Teams)'}: {message}", kind="notify")
    return {"sent": sent}


@action("ai_summary")
def ai_summary(run, **_):
    if os.environ.get("SOAR_AI_SUMMARY") != "1":
        run.log("AI summary: click 'AI summary' on the case page (or set SOAR_AI_SUMMARY=1 to run it automatically)",
                kind="skip")
        return {"summary": None}
    try:
        from ai.assistant import summarize_case
        text = summarize_case(run.store.case(run.case_id))
    except Exception as e:  # noqa: BLE001 - AI is optional
        run.log(f"AI summary skipped ({type(e).__name__}: {str(e)[:120]})")
        return {"summary": None}
    run.store.update_case(run.case_id, summary=text)
    run.log("AI summary added to the case", kind="ai")
    return {"summary": text}
