"""Context data: threat intel, asset inventory, identities.

One source of truth, rendered as Splunk lookups, the Sentinel ThreatIntelligenceIndicator
table, Sentinel watchlists, and the SOAR's enrichment database.
"""
from __future__ import annotations

import csv
import hashlib
from datetime import timedelta
from pathlib import Path

from .. import samples
from .model import HOSTS, INFRA, USERS

I = INFRA  # noqa: E741


def threat_intel() -> list[dict]:
    m = samples.manifest()
    rows = [
        # indicator, type, threat, confidence, source, description
        (I.c2_domain, "domain", "QuillBeacon C2", 90, "PartnerCERT", "QuillBeacon HTTP C2 domain"),
        (I.c2_ip, "ip", "QuillBeacon C2", 85, "PartnerCERT", "QuillBeacon HTTP C2 server"),
        (I.stager_domain, "domain", "QuillBeacon stager", 80, "PartnerCERT", "Hosts QuillBeacon PowerShell stager"),
        (m["msteamsupd.exe"]["sha256"], "sha256", "QuillBeacon implant", 95, "PartnerCERT", "QuillBeacon x64 implant"),
        (I.ssh_bruteforce_ip, "ip", "SSH brute-forcer", 60, "AbuseFeed", "Mass SSH password guessing"),
        (I.spray_ip, "ip", "Password spraying", 70, "AbuseFeed", "Microsoft 365 password spray infrastructure"),
        # decoys: real-looking intel that never appears in the lab data
        ("198.51.100.66", "ip", "Commodity RAT C2", 55, "AbuseFeed", "AsyncRAT C2"),
        ("cdn-assets.storage-sync.test", "domain", "Phishing kit", 50, "AbuseFeed", "Microsoft 365 credential phishing"),
        ("4c1f6e1f5d2a5f2b8f0d5f0c1f6a7b3e9d2c8e1f0a4b6c7d8e9f0a1b2c3d4e5f", "sha256", "Ransomware loader", 75,
         "PartnerCERT", "Loader used by a ransomware affiliate"),
        ("203.0.113.250", "ip", "Scanner", 30, "AbuseFeed", "Internet-wide scanner"),
    ]
    return [dict(zip(("indicator", "type", "threat", "confidence", "source", "description"), r, strict=True)) for r in rows]


def assets() -> list[dict]:
    crit = {"DC01": "critical", "SRV-FILE-01": "high", "WEB-01": "high", "WS-IT-01": "high"}
    return [{"ip": h.ip, "host": h.name, "fqdn": h.fqdn, "os": h.os, "role": h.role, "owner": h.owner or "",
             "criticality": crit.get(h.name, "medium")} for h in HOSTS]


def identities() -> list[dict]:
    return [{"user": u.sam, "upn": u.upn, "display_name": u.display, "department": u.department, "title": u.title,
             "privileged": "true" if u.admin else "false"} for u in USERS]


def write_lookups(lookup_dir: Path) -> None:
    lookup_dir.mkdir(parents=True, exist_ok=True)
    for name, rows in (("threat_intel.csv", threat_intel()), ("assets.csv", assets()), ("identities.csv", identities())):
        with open(lookup_dir / name, "w", encoding="utf-8", newline="") as f:
            w = csv.DictWriter(f, fieldnames=list(rows[0].keys()), lineterminator="\n")
            w.writeheader()
            w.writerows(rows)


def kusto_rows(base) -> dict[str, list[dict]]:
    ti = []
    for r in threat_intel():
        t = base - timedelta(days=3)
        row = {"TimeGenerated": t, "IndicatorId": hashlib.md5(r["indicator"].encode()).hexdigest(),
               "ThreatType": r["threat"], "Description": r["description"], "ConfidenceScore": r["confidence"],
               "Active": True, "ExpirationDateTime": base + timedelta(days=60), "TrafficLightProtocolLevel": "amber",
               "Tags": r["source"], "SourceSystem": r["source"]}
        if r["type"] == "ip":
            row["NetworkIP"] = r["indicator"]
        elif r["type"] == "domain":
            row["DomainName"] = r["indicator"]
        elif r["type"] == "sha256":
            row["FileHashType"], row["FileHashValue"] = "SHA256", r["indicator"]
        ti.append(row)
    wl = []
    for a in assets():
        if a["criticality"] in ("critical", "high"):
            wl.append({"TimeGenerated": base, "WatchlistAlias": "HighValueAssets", "SearchKey": a["host"],
                       "WatchlistItem": {"Hostname": a["host"], "IPAddress": a["ip"], "Role": a["role"],
                                         "Criticality": a["criticality"]}})
    for u in identities():
        wl.append({"TimeGenerated": base, "WatchlistAlias": "Identities", "SearchKey": u["upn"],
                   "WatchlistItem": {"UserPrincipalName": u["upn"], "SamAccountName": u["user"],
                                     "DisplayName": u["display_name"], "Department": u["department"],
                                     "Privileged": u["privileged"] == "true"}})
    return {"ThreatIntelligenceIndicator": ti, "Watchlist": wl}
