"""Emulated Microsoft Sentinel scheduled analytics rules.

Rules are YAML in the same format as the Azure-Sentinel GitHub repo / ARM export
(detections/sentinel/*.yaml), so you can import them into a real workspace later. KQL queries
generated from Sigma (detections/generated/kql/*.kql) run as rules too.

For each rule with results this writes a SecurityAlert row and a SecurityIncident row into the
Kusto emulator (query them like in Sentinel) and posts the incident to the SOAR webhook,
which is what an automation rule + Logic App playbook would do in Azure.

Lab difference: the scenario day is in the past, so queryPeriod is not applied - every rule
looks at all data. Rules are evaluated once per `lab sentinel` run.
"""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path

import requests
import yaml

from . import DETECTIONS
from .engines import Kusto, QueryError

RULES_DIR = DETECTIONS / "sentinel"
SOAR_URL = "http://127.0.0.1:5000/webhook/sentinel"

ENTITY_COLUMNS = {  # column name -> (entity type, identifier)
    "DeviceName": ("Host", "HostName"), "Computer": ("Host", "HostName"), "HostName": ("Host", "HostName"),
    "IPAddress": ("IP", "Address"), "RemoteIP": ("IP", "Address"), "IpAddress": ("IP", "Address"),
    "id_orig_h": ("IP", "Address"), "id_resp_h": ("IP", "Address"), "src_ip": ("IP", "Address"),
    "dest_ip": ("IP", "Address"), "SrcIp": ("IP", "Address"),
    "UserPrincipalName": ("Account", "FullName"), "AccountName": ("Account", "Name"),
    "TargetUserName": ("Account", "Name"), "SubjectUserName": ("Account", "Name"),
    "RemoteUrl": ("DNS", "DomainName"), "DomainName": ("DNS", "DomainName"),
    "SHA256": ("FileHash", "Value"),
}


def kstr(v) -> str:
    """KQL verbatim string literal (single line: verbatim literals cannot span lines)."""
    text = " ".join(str(v if v is not None else "").split())
    return "@'" + text.replace("'", "''") + "'"


def load_rules() -> list[dict]:
    rules = []
    for p in sorted(RULES_DIR.glob("*.yaml")):
        r = yaml.safe_load(p.read_text(encoding="utf-8"))
        r["_source"] = p.name
        rules.append(r)
    from .sigma import convert_all
    for c in convert_all():
        if not c.kql or c.building_block:
            continue
        rules.append({"id": c.rule_id, "name": f"Sigma: {c.title}", "severity": c.level.capitalize(),
                      "description": f"Converted from Sigma rule {c.path.name}", "query": c.kql,
                      "tactics": [t.replace("-", " ").title().replace(" ", "") for t in c.tactics],
                      "relevantTechniques": c.techniques, "triggerOperator": "gt", "triggerThreshold": 0,
                      "_source": f"generated/kql/{c.slug}.kql"})
    return rules


def entities_from_rows(rule: dict, rows: list[dict]) -> list[dict]:
    mapped: dict[str, tuple[str, str]] = {}
    for m in rule.get("entityMappings", []):
        for fm in m.get("fieldMappings", []):
            mapped[fm["columnName"]] = (m["entityType"], fm["identifier"])
    if not mapped and rows:
        mapped = {c: v for c, v in ENTITY_COLUMNS.items() if c in rows[0]}
    seen, out = set(), []
    for r in rows:
        for col, (etype, ident) in mapped.items():
            v = r.get(col)
            if v in (None, "", "-"):
                continue
            key = (etype, str(v).lower())
            if key not in seen:
                seen.add(key)
                out.append({"Type": {"Host": "host", "IP": "ip", "Account": "account", "DNS": "dns",
                                     "FileHash": "filehash"}.get(etype, etype.lower()), ident: str(v), "Value": str(v)})
    return out[:50]


def triggered(rule: dict, n: int) -> bool:
    op, th = rule.get("triggerOperator", "gt"), int(rule.get("triggerThreshold", 0))
    return {"gt": n > th, "ge": n >= th, "eq": n == th, "lt": n < th}.get(op, n > th)


def run_rules(post_to_soar: bool = True, quiet: bool = False) -> dict:
    ku = Kusto()
    existing = ku.query("SecurityIncident | summarize max(IncidentNumber)")
    next_no = int((existing[0].get("max_IncidentNumber") or 0) if existing else 0) + 1
    summary, soar_ok = {}, None
    for rule in load_rules():
        try:
            rows = ku.query(rule["query"])
        except QueryError as e:
            summary[rule["name"]] = f"QUERY ERROR: {str(e)[:150]}"
            continue
        if not triggered(rule, len(rows)):
            summary[rule["name"]] = 0
            continue
        ents = entities_from_rows(rule, rows)
        now = datetime.now(timezone.utc)
        alert_id = str(uuid.uuid4())
        times = sorted(str(r.get(k)) for r in rows for k in ("TimeGenerated", "Timestamp", "FirstSeen", "First")
                       if r.get(k))
        first = times[0] if times else now.isoformat()
        sev = str(rule.get("severity", "Medium")).capitalize()
        sev = sev if sev in ("Informational", "Low", "Medium", "High") else ("High" if sev == "Critical" else "Medium")
        tactics = ",".join(rule.get("tactics", []))
        techs = rule.get("relevantTechniques", [])
        ku.mgmt(".set-or-append SecurityAlert <| print TimeGenerated=now(), "
                f"AlertName={kstr(rule['name'])}, AlertSeverity={kstr(sev)}, Description={kstr(rule.get('description', '').strip())}, "
                f"ProviderName='ASI Scheduled Alerts', ProductName='Azure Sentinel', SystemAlertId={kstr(alert_id)}, "
                f"Tactics={kstr(tactics)}, Techniques={kstr(json.dumps(techs))}, Entities={kstr(json.dumps(ents))}, "
                f"ExtendedProperties={kstr(json.dumps({'Query Results': len(rows), 'Analytic Rule Ids': rule.get('id')}))}, "
                f"CompromisedEntity={kstr(next((e['Value'] for e in ents if e['Type'] == 'host'), ''))}, "
                f"StartTime=todatetime({kstr(first)}), EndTime=now(), Status='New', Type='SecurityAlert'")
        ku.mgmt(".set-or-append SecurityIncident <| print TimeGenerated=now(), "
                f"IncidentNumber=toint({next_no}), Title={kstr(rule['name'])}, Severity={kstr(sev)}, Status='New', "
                f"Classification='', Owner=dynamic(null), AlertIds=dynamic([{json.dumps(alert_id)}]), "
                f"FirstActivityTime=todatetime({kstr(first)}), LastActivityTime=now(), "
                f"Description={kstr(rule.get('description', '').strip())}, ProviderName='Azure Sentinel', Type='SecurityIncident'")
        incident = {"IncidentNumber": next_no, "Title": rule["name"], "Severity": sev, "Tactics": rule.get("tactics", []),
                    "Techniques": techs, "Entities": ents, "Description": rule.get("description", "").strip(),
                    "FirstActivityTime": first, "AlertCount": 1, "QueryResults": len(rows),
                    "Sample": rows[:5], "RuleFile": rule.get("_source")}
        if post_to_soar:
            try:
                requests.post(SOAR_URL, json=json.loads(json.dumps(incident, default=str)), timeout=120)
                soar_ok = True
            except requests.RequestException:
                soar_ok = False
        summary[rule["name"]] = f"incident {next_no} ({len(rows)} rows)"
        next_no += 1
    if not quiet:
        for name, res in summary.items():
            print(f"  {str(res):<32} {name}")
        if post_to_soar and soar_ok is False:
            print("! SOAR not reachable on :5000 - start it with `lab up soar` (incidents were still written to Kusto).")
    _ = Path
    return summary
