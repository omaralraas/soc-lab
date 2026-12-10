"""Normalise alerts from every source into one shape the playbooks can rely on."""
from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

SEVERITIES = ["informational", "low", "medium", "high", "critical"]

RE_IP = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
RE_SHA256 = re.compile(r"\b[a-fA-F0-9]{64}\b")
RE_DOMAIN = re.compile(r"\b(?:[a-z0-9-]+\.)+(?:test|com|net|org|io|local|uk)\b", re.I)
RE_HOST = re.compile(r"\b(?:WS-[A-Z]+-\d+|SRV-[A-Z]+-\d+|DC\d+|WEB-\d+)\b", re.I)
RE_USER = re.compile(r"\b[a-z]\.[a-z]+\b|\bsvc_[a-z]+\b|\bdeploy\b|\bmreyes\b")


@dataclass
class Alert:
    title: str
    source: str  # splunk | sentinel | wazuh | defender | suricata | manual
    severity: str = "medium"
    time: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    techniques: list[str] = field(default_factory=list)
    hosts: list[str] = field(default_factory=list)
    users: list[str] = field(default_factory=list)
    ips: list[str] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)
    hashes: list[str] = field(default_factory=list)
    description: str = ""
    raw: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)

    @property
    def sev_rank(self) -> int:
        return SEVERITIES.index(self.severity) if self.severity in SEVERITIES else 2


def _sev(v) -> str:
    if isinstance(v, (int, float)) or (isinstance(v, str) and v.isdigit()):
        n = int(v)
        # Splunk 1-5, Wazuh rule level 0-15
        if n > 5:
            return "critical" if n >= 13 else "high" if n >= 10 else "medium" if n >= 6 else "low"
        return SEVERITIES[max(0, min(4, n - 1))]
    s = str(v or "medium").lower()
    return {"info": "informational", "informational": "informational", "warning": "medium"}.get(s, s if s in SEVERITIES else "medium")


def _uniq(xs) -> list[str]:
    seen, out = set(), []
    for x in xs:
        if x and x not in seen:
            seen.add(x)
            out.append(x)
    return out


def extract_entities(obj) -> dict[str, list[str]]:
    """Regex IOC extraction over the whole payload (good enough for a lab, like most SOAR 'extract' steps)."""
    text = json.dumps(obj) if not isinstance(obj, str) else obj
    text = text.replace("\\\\", "\\")
    ips = []
    for ip in RE_IP.findall(text):
        try:
            a = ipaddress.ip_address(ip)
            if not (a.is_loopback or a.is_unspecified or ip.startswith("0.")):
                ips.append(ip)
        except ValueError:
            pass
    domains = [d.lower() for d in RE_DOMAIN.findall(text)
               if not d.lower().endswith(("meridian.local",)) and not RE_HOST.fullmatch(d.split(".")[0])]
    hosts = [h.upper() for h in RE_HOST.findall(text)]
    return {"ips": _uniq(ips), "hashes": _uniq(h.lower() for h in RE_SHA256.findall(text)),
            "domains": _uniq(domains), "hosts": _uniq(hosts),
            "users": _uniq(u.lower() for u in RE_USER.findall(text))}


def _with_entities(a: Alert, payload) -> Alert:
    ents = extract_entities(payload)
    a.ips = _uniq(a.ips + ents["ips"])
    a.hashes = _uniq(a.hashes + ents["hashes"])
    a.domains = _uniq(a.domains + ents["domains"])
    a.hosts = _uniq(a.hosts + ents["hosts"])
    a.users = _uniq(a.users + ents["users"])
    return a


def from_splunk(p: dict) -> Alert:
    """Splunk webhook alert action payload: {search_name, sid, results_link, result:{first row}}."""
    title = p.get("search_name", "Splunk alert").replace("SOC Lab - ", "")
    r = p.get("result", {}) or {}
    host = r.get("Computer") or r.get("dest") or r.get("host") or ""
    a = Alert(title=title, source="splunk", severity=_sev(r.get("soc_severity") or p.get("severity") or 3),
              time=r.get("_time", datetime.now(timezone.utc).isoformat()),
              techniques=[t for t in str(r.get("soc_mitre") or p.get("mitre", "")).split(",") if t],
              hosts=[host.split(".")[0].upper()] if host else [], description=r.get("CommandLine", ""), raw=p)
    return _with_entities(a, r)


def from_wazuh(p: dict) -> Alert:
    rule = p.get("rule", {})
    data = p.get("data", {})
    agent = p.get("agent", {})
    a = Alert(title=rule.get("description", "Wazuh alert"), source="wazuh", severity=_sev(rule.get("level", 5)),
              time=p.get("timestamp", datetime.now(timezone.utc).isoformat()),
              techniques=list(rule.get("mitre", {}).get("id", [])),
              hosts=[agent.get("name", "").upper()] if agent.get("name") and agent.get("name") != "wazuh.manager" else [],
              users=[u for u in (data.get("dstuser"), data.get("srcuser")) if u],
              ips=[ip for ip in (data.get("srcip"),) if ip], description=p.get("full_log", "")[:500], raw=p)
    return _with_entities(a, {"data": data, "full_log": p.get("full_log", "")})


def from_sentinel(p: dict) -> Alert:
    """Lab Sentinel incident: {IncidentNumber, Title, Severity, Techniques, Entities:[...], Alerts:[...]}"""
    ents = p.get("Entities", [])
    a = Alert(title=p.get("Title", "Sentinel incident"), source="sentinel", severity=_sev(p.get("Severity", "medium")),
              time=p.get("FirstActivityTime", datetime.now(timezone.utc).isoformat()),
              techniques=p.get("Techniques", []), description=p.get("Description", ""), raw=p)
    for e in ents:
        t = e.get("Type", "").lower()
        v = e.get("Value") or e.get("HostName") or e.get("Name") or e.get("Address")
        if not v:
            continue
        {"host": a.hosts, "account": a.users, "ip": a.ips, "dns": a.domains, "filehash": a.hashes}.get(t, []).append(
            v.split(".")[0].upper() if t == "host" else v)
    return _with_entities(a, ents)


def from_generic(p: dict) -> Alert:
    a = Alert(title=p.get("title", "Manual alert"), source=p.get("source", "manual"),
              severity=_sev(p.get("severity", "medium")), techniques=p.get("techniques", []),
              description=p.get("description", ""), raw=p)
    return _with_entities(a, p)


NORMALISERS = {"splunk": from_splunk, "wazuh": from_wazuh, "sentinel": from_sentinel, "generic": from_generic}
