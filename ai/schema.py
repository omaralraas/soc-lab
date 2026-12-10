"""Ground the model in what actually exists: tables/columns (KQL) or indexes/fields (SPL), plus sample rows."""
from __future__ import annotations

import json
import re
from functools import lru_cache

from labctl.engines import Kusto, Splunk

KQL_HINTS = {
    r"sign.?in|login|log.?in|password|spray|mfa|entra|azure ad|legacy auth": ["SigninLogs"],
    r"process|command|cmd|powershell|parent|executable|ran|spawn|rundll|lsass": ["DeviceProcessEvents"],
    r"network|connect|beacon|c2|remote ip|outbound|port": ["DeviceNetworkEvents", "Zeek_Conn_CL"],
    r"dns|domain|lookup|tunnel|query name": ["DeviceEvents", "Zeek_Dns_CL"],
    r"email|phish|attachment|sender|recipient|mail": ["EmailEvents", "EmailAttachmentInfo"],
    r"ssh|linux|syslog|sudo|web-01|cron": ["Syslog"],
    r"logon|log on|4624|4625|rdp|lateral|kerberos|ntlm|privileged|admin group|4728|account created": ["SecurityEvent", "DeviceLogonEvents"],
    r"alert|incident|defender": ["AlertInfo", "AlertEvidence", "SecurityAlert"],
    r"threat intel|ioc|indicator|known bad|ti ": ["ThreatIntelligenceIndicator"],
    r"suricata|ids|signature": ["Suricata_CL"],
    r"http|user.?agent|url|uri|web request": ["Zeek_Http_CL"],
    r"tls|ssl|sni|certificate": ["Zeek_Ssl_CL"],
    r"registry|run key|autorun|persistence": ["DeviceRegistryEvents"],
    r"file|dropped|created|download": ["DeviceFileEvents", "Zeek_Files_CL"],
    r"sysmon|event ?id|process access": ["Sysmon"],
    r"service install|7045|psexec": ["SystemEvents"],
    r"watchlist|high.value|asset|identit": ["Watchlist"],
}
SPL_HINTS = {
    r"process|command|cmd|powershell|parent|executable|spawn|sysmon|registry|lsass|dns|file created": [("sysmon", "sysmon:json")],
    r"logon|4624|4625|4688|4720|4728|1102|7045|service|security log|windows event": [("wineventlog", "wineventlog:json")],
    r"ssh|linux|sudo|auth\.log|brute": [("linux", "linux_secure")],
    r"web|http request|nginx|webshell|uri|status code|scanner|nikto": [("web", "access_combined")],
    r"zeek|conn|beacon|bytes|connection": [("zeek", "zeek:conn")],
    r"zeek dns|dns tunnel|dns query": [("zeek", "zeek:dns"), ("sysmon", "sysmon:json")],
    r"user.?agent|http\.log|url": [("zeek", "zeek:http")],
    r"tls|ssl|sni": [("zeek", "zeek:ssl")],
    r"suricata|ids|signature|alert": [("suricata", "suricata:eve")],
    r"sign.?in|spray|entra|azure|mfa": [("azure", "azure:aad:signin")],
    r"email|phish|attachment|sender|recipient": [("email", "ms:o365:reporting:messagetrace")],
    r"defender alert": [("defender", "ms365:defender:incident:alerts")],
}


def _pick(question: str, hints: dict, default: list) -> list:
    q = question.lower()
    picked = []
    for pattern, targets in hints.items():
        if re.search(pattern, q):
            for t in targets:
                if t not in picked:
                    picked.append(t)
    return picked[:5] or default


def _short(v, n=80) -> str:
    s = json.dumps(v, default=str) if isinstance(v, (dict, list)) else str(v)
    return s if len(s) <= n else s[:n] + "..."


@lru_cache(maxsize=1)
def kusto_schema() -> dict:
    rows = Kusto().mgmt(".show database schema as json")
    db = next(iter(json.loads(rows[0]["DatabaseSchema"])["Databases"].values()))
    tables = {t: [(c["Name"], c["CslType"]) for c in v["OrderedColumns"]] for t, v in db["Tables"].items()}
    funcs = sorted(db.get("Functions", {}))
    return {"tables": tables, "functions": funcs}


def kql_context(question: str) -> str:
    s = kusto_schema()
    k = Kusto()
    named = [t for t in list(s["tables"]) + ["Sysmon", "SystemEvents"] if re.search(rf"\b{t}\b", question)]
    picked = list(dict.fromkeys(named + _pick(question, KQL_HINTS, [] if named else ["DeviceProcessEvents", "SecurityEvent"])))[:5]
    out = ["All tables: " + ", ".join(sorted(s["tables"])),
           "Functions (call like tables): Sysmon (parsed Sysmon events, EventID is int, other columns are strings), "
           "SystemEvents (System channel, e.g. 7045 ServiceName/ImagePath), _GetWatchlist('HighValueAssets'|'Identities')", ""]
    for t in picked:
        if t in s["tables"]:
            cols = ", ".join(f"{c}:{ty}" for c, ty in s["tables"][t])
            out.append(f"TABLE {t}({cols})")
            src = t
        elif t in ("Sysmon", "SystemEvents"):
            out.append(f"FUNCTION {t}() - columns as in the sample rows below")
            src = t
        else:
            continue
        try:
            sample = k.query(f"{src} | take 2")
            for r in sample:
                out.append("  sample: " + "; ".join(f"{c}={_short(v)}" for c, v in r.items() if v not in (None, "", [], {}))[:900])
        except Exception:  # noqa: BLE001 - samples are a bonus
            pass
    out.append("\nFacts: DeviceName values are lower-case FQDNs like 'ws-fin-07.meridian.local'. SigninLogs.ResultType is a "
               "string ('0' = success, '50126' = bad password). SecurityEvent.EventID is int. All data is from one day in "
               "the past: do not add time filters unless asked.")
    return "\n".join(out)


@lru_cache(maxsize=64)
def _spl_fields(index: str, sourcetype: str) -> list[str]:
    rows = Splunk().search(f'index={index} sourcetype="{sourcetype}" | head 300 | fieldsummary maxvals=3 '
                           f'| where count > 0 | fields field values', earliest="0")
    out = []
    for r in rows:
        f = r.get("field", "")
        if f.startswith(("date_", "_", "punct", "linecount", "timestartpos", "timeendpos", "splunk_server")):
            continue
        try:
            vals = [v["value"] for v in json.loads(r.get("values", "[]"))][:3]
        except (ValueError, TypeError):
            vals = []
        out.append(f"{f}" + (f" (e.g. {', '.join(_short(v, 40) for v in vals)})" if vals else ""))
    return out


def spl_context(question: str) -> str:
    default_st = {"sysmon": "sysmon:json", "wineventlog": "wineventlog:json", "linux": "linux_secure",
                  "web": "access_combined", "zeek": "zeek:conn", "suricata": "suricata:eve",
                  "azure": "azure:aad:signin", "email": "ms:o365:reporting:messagetrace",
                  "defender": "ms365:defender:incident:alerts"}
    named = [(i, st or default_st.get(i, "")) for i, st in re.findall(r'index=(\w+)(?:\s+sourcetype="?([\w:]+))?', question)
             if i in default_st]
    picked = list(dict.fromkeys(named + _pick(question, SPL_HINTS, [] if named else
                                              [("sysmon", "sysmon:json"), ("wineventlog", "wineventlog:json")])))[:5]
    out = ["Indexes/sourcetypes: sysmon=sysmon:json (Sysmon EventID 1,3,10,11,12,13,22), wineventlog=wineventlog:json "
           "(source=WinEventLog:Security|System|...Defender), linux=linux_secure, web=access_combined, "
           "zeek=zeek:conn|dns|http|ssl|ssh|files|notice, suricata=suricata:eve, azure=azure:aad:signin, "
           "email=ms:o365:reporting:messagetrace, defender=ms365:defender:incident:alerts",
           "Macros: `sysmon`, `winsec`, `winsys`, `zeek(conn)`, `suricata_alerts`, `signins`, `email`, "
           "`ti_match(field)` (adds ti_threat), `asset_enrich(field)`",
           "Lookups: soclab_threat_intel(indicator,type,threat,confidence), soclab_assets(ip,host,owner,role,criticality), "
           "soclab_identities(user,upn,department,privileged)", ""]
    for idx, st in picked:
        try:
            fields = _spl_fields(idx, st)
        except Exception:  # noqa: BLE001
            fields = []
        out.append(f"index={idx} sourcetype={st} fields: " + "; ".join(fields[:45]))
    out.append("\nFacts: Windows events use native field names (EventID, Image, CommandLine, ParentImage, Computer, User, "
               "TargetUserName...). Zeek fields contain dots, e.g. id.orig_h - quote them in eval/where as 'id.orig_h'. "
               "All data is from one day in the past: search all time, no earliest/latest unless asked.")
    return "\n".join(out)
