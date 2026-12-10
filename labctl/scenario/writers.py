"""Render canonical events into every format the lab tools consume."""
from __future__ import annotations

import csv
import hashlib
import json
import ntpath
from datetime import timedelta
from pathlib import Path
from xml.sax.saxutils import escape

from .builder import Gen, Proc
from .model import HOST_BY_NAME, NETBIOS, USER_BY_SAM, WORKSTATIONS
from .tables import SCHEMAS

LOGON_TYPE_NAMES = {2: "Interactive", 3: "Network", 4: "Batch", 5: "Service", 7: "Unlock", 10: "RemoteInteractive",
                    11: "CachedInteractive"}
PORT_NAMES = {80: "http", 443: "https", 445: "microsoft-ds", 53: "domain", 3389: "ms-wbt-server", 88: "kerberos",
              389: "ldap", 22: "ssh"}
SECURITY_ACTIVITY = {
    4624: "An account was successfully logged on.", 4625: "An account failed to log on.",
    4648: "A logon was attempted using explicit credentials.", 4672: "Special privileges assigned to new logon.",
    4688: "A new process has been created.", 4698: "A scheduled task was created.",
    4720: "A user account was created.", 4728: "A member was added to a security-enabled global group.",
    1102: "The audit log was cleared.", 5140: "A network share object was accessed.",
}
SYSMON_TITLES = {1: "Process Create", 3: "Network connection detected", 10: "Process accessed", 11: "File created",
                 12: "Registry object added or deleted", 13: "Registry value set", 22: "Dns query"}


# ----------------------------------------------------------------------------- helpers
def iso(ts) -> str:
    return ts.strftime("%Y-%m-%dT%H:%M:%S.%f") + "0Z"


def systime(ts) -> str:
    return ts.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]


def fqdn(host: str) -> str:
    h = HOST_BY_NAME.get(host)
    return h.fqdn if h else host


def device_id(host: str) -> str:
    return hashlib.sha1(f"mde:{host}".encode()).hexdigest()


def hashes_str(h: dict) -> str:
    return f"MD5={h['MD5']},SHA256={h['SHA256']},IMPHASH={h['IMPHASH']}"


def split_user(user: str) -> tuple[str, str]:
    dom, _, name = user.rpartition("\\")
    return dom, name


def acct_fields(p: Proc) -> tuple[str, str, str]:
    """(domain, name, sid) in Defender style."""
    dom, name = split_user(p.user)
    if dom.upper() == "NT AUTHORITY":
        return "nt authority", name.lower().replace("network service", "network service"), {
            "system": "S-1-5-18", "network service": "S-1-5-20", "local service": "S-1-5-19"}.get(name.lower(), "S-1-5-18")
    u = USER_BY_SAM.get(name)
    return dom.lower(), name.lower(), u.sid if u else "S-1-5-21-0-0-0-500"


def integrity_label(level: str) -> str:
    return {"Low": "S-1-16-4096", "Medium": "S-1-16-8192", "High": "S-1-16-12288", "System": "S-1-16-16384"}.get(level, "S-1-16-8192")


def windows_events(g: Gen):
    return [e for e in g.events if HOST_BY_NAME.get(e["host"]) and HOST_BY_NAME[e["host"]].os == "windows"]


# ----------------------------------------------------------------------------- Sysmon
def sysmon_record(ev: dict) -> dict | None:
    k, ts = ev["kind"], ev["ts"]
    base = {"Channel": "Microsoft-Windows-Sysmon/Operational", "Provider": "Microsoft-Windows-Sysmon",
            "Computer": fqdn(ev["host"]), "TimeCreated": iso(ts), "RuleName": "-", "UtcTime": systime(ts)}
    if k == "proc":
        if not ev.get("sysmon", True):
            return None
        p: Proc = ev["proc"]
        par = p.parent
        return {"EventID": 1, **base, "ProcessGuid": p.guid, "ProcessId": p.pid, "Image": p.image,
                "FileVersion": "-" if p.name.lower() == "msteamsupd.exe" else "10.0.22621.4541 (WinBuild.160101.0800)",
                "Description": ev["description"], "Product": ev["product"], "Company": ev["company"],
                "OriginalFileName": ev["original_file_name"], "CommandLine": p.cmd, "CurrentDirectory": ev["cwd"],
                "User": p.user, "LogonGuid": "{" + hashlib.md5(p.logon_id.encode()).hexdigest()[:8].upper() + "-6E2A-6759-0000-0020" + p.logon_id[2:].upper().rjust(12, "0") + "}",
                "LogonId": p.logon_id, "TerminalSessionId": 0 if p.integrity == "System" else 1,
                "IntegrityLevel": p.integrity, "Hashes": hashes_str(p.hashes),
                "ParentProcessGuid": par.guid if par else "-", "ParentProcessId": par.pid if par else 0,
                "ParentImage": par.image if par else "-", "ParentCommandLine": par.cmd if par else "-",
                "ParentUser": par.user if par else "-"}
    if k in ("net", "dns") and not ev.get("sysmon", True):
        return None  # visible to Defender (Device* tables) but filtered by the Sysmon config
    if k == "net":
        p = ev["proc"]
        return {"EventID": 3, **base, "ProcessGuid": p.guid, "ProcessId": p.pid, "Image": p.image, "User": p.user,
                "Protocol": ev["proto"], "Initiated": "true", "SourceIsIpv6": "false", "SourceIp": ev["src_ip"],
                "SourceHostname": fqdn(ev["host"]), "SourcePort": ev["src_port"], "SourcePortName": "-",
                "DestinationIsIpv6": "false", "DestinationIp": ev["dst_ip"],
                "DestinationHostname": ev["dst_host"] or "-", "DestinationPort": ev["dst_port"],
                "DestinationPortName": PORT_NAMES.get(ev["dst_port"], "-")}
    if k == "dns":
        p = ev["proc"]
        if ev["qtype"] == "TXT":
            results = "type:  16 ack;"
        else:
            results = "".join(f"::ffff:{a};" for a in ev["answers"]) or "-"
        return {"EventID": 22, **base, "ProcessGuid": p.guid, "ProcessId": p.pid, "QueryName": ev["query"],
                "QueryStatus": "0" if ev["rcode"] == 0 else "9003", "QueryResults": results, "Image": p.image,
                "User": p.user}
    if k == "file":
        p = ev["proc"]
        return {"EventID": 11, **base, "ProcessGuid": p.guid, "ProcessId": p.pid, "Image": p.image,
                "TargetFilename": ev["path"], "CreationUtcTime": systime(ev["ts"]), "User": p.user}
    if k == "reg":
        p = ev["proc"]
        rec = {"EventID": 13 if ev["event_type"] == "SetValue" else 12, **base, "EventType": ev["event_type"],
               "ProcessGuid": p.guid, "ProcessId": p.pid, "Image": p.image, "TargetObject": ev["key"], "User": p.user}
        if ev["event_type"] == "SetValue":
            rec["Details"] = ev["details"]
        return rec
    if k == "proc_access":
        s, t = ev["proc"], ev["target"]
        return {"EventID": 10, **base, "SourceProcessGUID": s.guid, "SourceProcessId": s.pid,
                "SourceThreadId": 4000 + s.pid % 997, "SourceImage": s.image, "TargetProcessGUID": t.guid,
                "TargetProcessId": t.pid, "TargetImage": t.image, "GrantedAccess": ev["access"],
                "CallTrace": ev["calltrace"], "SourceUser": s.user, "TargetUser": t.user}
    return None


def security_4688(ev: dict) -> dict:
    p: Proc = ev["proc"]
    dom, name = split_user(p.user)
    host = ev["host"]
    if dom.upper() == "NT AUTHORITY":
        subj_name, subj_dom, subj_sid = f"{host}$", NETBIOS, "S-1-5-18"
    else:
        u = USER_BY_SAM.get(name)
        subj_name, subj_dom, subj_sid = name, dom, u.sid if u else "S-1-5-21-0-0-0-500"
    elev = {"High": "%%1937", "System": "%%1936"}.get(p.integrity, "%%1938")
    return {"SubjectUserSid": subj_sid, "SubjectUserName": subj_name, "SubjectDomainName": subj_dom,
            "SubjectLogonId": p.logon_id, "NewProcessId": hex(p.pid), "NewProcessName": p.image,
            "TokenElevationType": elev, "ProcessId": hex(p.parent.pid) if p.parent else "0x0", "CommandLine": p.cmd,
            "TargetUserSid": "S-1-0-0", "TargetUserName": "-", "TargetDomainName": "-", "TargetLogonId": "0x0",
            "ParentProcessName": p.parent.image if p.parent else "-", "MandatoryLabel": integrity_label(p.integrity)}


def winlog_records(g: Gen):
    """(channel, record) for Security / System / Defender channels, including 4688 for every process."""
    for ev in windows_events(g):
        ts = ev["ts"]
        if ev["kind"] == "proc":
            rec = {"EventID": 4688, "Channel": "Security", "Provider": "Microsoft-Windows-Security-Auditing",
                   "Computer": fqdn(ev["host"]), "TimeCreated": iso(ts), "Keywords": "Audit Success", **security_4688(ev)}
            yield "Security", rec, ev
        elif ev["kind"] == "win":
            ch = ev["channel"]
            provider = {"Security": "Microsoft-Windows-Security-Auditing", "System": "Service Control Manager"}.get(
                ch, "Microsoft-Windows-Windows Defender")
            if ev["eid"] == 1102:
                provider = "Microsoft-Windows-Eventlog"
            rec = {"EventID": ev["eid"], "Channel": ch, "Provider": provider, "Computer": fqdn(ev["host"]),
                   "TimeCreated": iso(ts)}
            if ch == "Security":
                rec["Keywords"] = "Audit Failure" if ev["eid"] == 4625 else "Audit Success"
            rec.update(ev["data"])
            yield ch, rec, ev


# ----------------------------------------------------------------------------- Linux / web
def syslog_line(ev: dict) -> str:
    ts = ev["ts"]
    tag = f"{ev['program']}[{ev['pid']}]" if ev["pid"] else ev["program"]
    return f"{ts:%b} {ts.day:>2} {ts:%H:%M:%S} web-01 {tag}: {ev['message']}"


def nginx_line(ev: dict) -> str:
    ts = ev["ts"]
    return (f'{ev["src_ip"]} - - [{ts:%d/%b/%Y:%H:%M:%S} +0000] "{ev["method"]} {ev["uri"]} HTTP/1.1" '
            f'{ev["status"]} {ev["size"]} "{ev["referer"]}" "{ev["ua"]}"')


# ----------------------------------------------------------------------------- Splunk (HEC payloads)
def write_splunk(g: Gen, out: Path) -> dict:
    out.mkdir(parents=True, exist_ok=True)
    files: dict[str, list] = {}

    def emit(fname, ts, host, source, sourcetype, index, event):
        files.setdefault(fname, []).append({"time": round(ts.timestamp(), 3), "host": host, "source": source,
                                            "sourcetype": sourcetype, "index": index, "event": event})

    for ev in windows_events(g):
        rec = sysmon_record(ev)
        if rec:
            emit("sysmon.json", ev["ts"], ev["host"], "WinEventLog:Microsoft-Windows-Sysmon/Operational", "sysmon:json",
                 "sysmon", rec)
    for ch, rec, ev in winlog_records(g):
        emit("wineventlog.json", ev["ts"], ev["host"], f"WinEventLog:{ch}", "wineventlog:json", "wineventlog", rec)
    for ev in g.events:
        k = ev["kind"]
        if k == "syslog":
            emit("linux_secure.json", ev["ts"], "web-01", "/var/log/auth.log", "linux_secure", "linux", syslog_line(ev))
        elif k == "web":
            emit("web.json", ev["ts"], "web-01", "/var/log/nginx/access.log", "access_combined", "web", nginx_line(ev))
        elif k == "email":
            emit("email.json", ev["ts"], "exchange-online", "o365:messagetrace", "ms:o365:reporting:messagetrace", "email", {
                "Received": iso(ev["ts"]), "SenderAddress": ev["sender"], "RecipientAddress": ev["recipient"],
                "Subject": ev["subject"], "Status": "FilteredAsSpam" if ev["location"] == "Junk folder" else "Delivered",
                "DeliveryLocation": ev["location"], "FromIP": ev["sender_ip"], "MessageId": f"<{ev['msg_id']}@mail.test>",
                "MessageTraceId": ev["msg_id"], "Size": 18000 + 900 * len(ev["attachments"]) * 40,
                "AttachmentNames": [a["FileName"] for a in ev["attachments"]],
                "AttachmentSHA256": [a["SHA256"] for a in ev["attachments"]]})
        elif k == "signin":
            emit("signin.json", ev["ts"], "entra-id", "azure:aad:signin", "azure:aad:signin", "azure", signin_graph(ev))
        elif k == "alert":
            emit("defender_alerts.json", ev["ts"], ev["host"], "ms365:defender", "ms365:defender:incident:alerts",
                 "defender", {"alertId": ev["alert_id"], "title": ev["title"], "severity": ev["severity"].lower(),
                              "category": ev["category"], "serviceSource": ev["source"], "detectionSource": "edr",
                              "mitreTechniques": ev["techniques"], "createdDateTime": iso(ev["ts"]),
                              "deviceName": fqdn(ev["host"]), "status": "new", "evidence": ev["evidence"]})
    manifest = {}
    for fname, rows in files.items():
        with open(out / fname, "w", encoding="utf-8", newline="\n") as f:
            for r in rows:
                f.write(json.dumps(r, separators=(",", ":")) + "\n")
        manifest[fname] = len(rows)
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2))
    return manifest


def signin_graph(ev: dict) -> dict:
    upn = ev["upn"]
    sam = upn.split("@")[0]
    u = USER_BY_SAM.get(sam)
    code = int(ev["result"])
    return {"id": hashlib.md5(f"{upn}{ev['ts']}".encode()).hexdigest(), "createdDateTime": iso(ev["ts"]),
            "userPrincipalName": upn, "userDisplayName": u.display if u else sam.replace(".", " ").title(),
            "appDisplayName": ev["app"], "clientAppUsed": ev["client"], "ipAddress": ev["ip"],
            "location": {"city": ev["city"], "countryOrRegion": ev["country"]},
            "status": {"errorCode": code, "failureReason": ev["desc"] or ("Other." if code == 0 else "")},
            "conditionalAccessStatus": "success" if ev["mfa"] else ("notApplied" if code == 0 else "failure"),
            "authenticationRequirement": "multiFactorAuthentication" if ev["mfa"] else "singleFactorAuthentication",
            "riskLevelDuringSignIn": ev["risk"], "isInteractive": True,
            "userAgent": "BAV2ROPC" if ev["client"] == "Authenticated SMTP" else "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
            "deviceDetail": {"operatingSystem": ev["os"], "browser": ev["browser"]}}


# ----------------------------------------------------------------------------- Kusto (Sentinel + Defender XDR)
def _kv(v):
    if v is None:
        return ""
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (dict, list)):
        return json.dumps(v, separators=(",", ":"))
    if hasattr(v, "strftime"):
        return iso(v)
    return v


def event_xml(rec: dict, ts) -> str:
    skip = {"EventID", "Channel", "Provider", "Computer", "TimeCreated", "Keywords"}
    data = "".join(f'<Data Name="{escape(str(k))}">{escape(str(v))}</Data>' for k, v in rec.items() if k not in skip)
    return (f'<DataItem type="System.XmlData" time="{iso(ts)}" sourceHealthServiceId="5f4c9b54-9f3b-4b3a-9e43-6c2d1a7c8e10">'
            f'<EventData xmlns="http://schemas.microsoft.com/win/2004/08/events/event">{data}</EventData></DataItem>')


def rendered(rec: dict, title: str) -> str:
    skip = {"EventID", "Channel", "Provider", "Computer", "TimeCreated", "Keywords"}
    return f"{title}:\r\n" + "\r\n".join(f"{k}: {v}" for k, v in rec.items() if k not in skip)


def _init_cols(p: Proc | None) -> dict:
    if p is None:
        return {}
    dom, name, _ = acct_fields(p)
    return {"InitiatingProcessAccountDomain": dom, "InitiatingProcessAccountName": name,
            "InitiatingProcessFileName": p.name, "InitiatingProcessFolderPath": p.image,
            "InitiatingProcessCommandLine": p.cmd, "InitiatingProcessId": p.pid,
            "InitiatingProcessSHA256": p.hashes["SHA256"].lower(), "InitiatingProcessIntegrityLevel": p.integrity,
            "InitiatingProcessParentFileName": p.parent.name if p.parent else "",
            "InitiatingProcessParentId": p.parent.pid if p.parent else 0}


def kusto_rows(g: Gen) -> dict[str, list[dict]]:
    rows: dict[str, list[dict]] = {t: [] for t in SCHEMAS}

    def dev(ev, action):
        return {"TimeGenerated": ev["ts"], "Timestamp": ev["ts"], "DeviceId": device_id(ev["host"]),
                "DeviceName": fqdn(ev["host"]).lower(), "ActionType": action, "ReportId": g.report_id()}

    # DeviceInfo snapshots
    for h in HOST_BY_NAME.values():
        if h.os != "windows":
            continue
        for hour in (0, 12):
            ts = g.T(hour, 5)
            rows["DeviceInfo"].append({
                "TimeGenerated": ts, "Timestamp": ts, "DeviceId": device_id(h.name), "DeviceName": h.fqdn.lower(),
                "OSPlatform": "WindowsServer2022" if not h.role.endswith("Workstation") else "Windows11",
                "OSVersion": "10.0.20348" if not h.role.endswith("Workstation") else "10.0.22631",
                "PublicIP": "192.0.2.10", "MachineGroup": "Servers" if not h.role.endswith("Workstation") else
                ("Finance" if "FIN" in h.name else "Workstations"), "DeviceType": "Server" if not h.role.endswith("Workstation") else "Workstation",
                "LoggedOnUsers": [{"UserName": h.owner, "DomainName": NETBIOS}] if h.owner else [], "ReportId": g.report_id()})

    for ev in windows_events(g):
        k = ev["kind"]
        rec = sysmon_record(ev)
        if rec:
            rows["Event"].append({"TimeGenerated": ev["ts"], "Source": "Microsoft-Windows-Sysmon",
                                  "EventLog": "Microsoft-Windows-Sysmon/Operational", "Computer": rec["Computer"],
                                  "EventLevel": 4, "EventLevelName": "Information", "EventID": rec["EventID"],
                                  "RenderedDescription": rendered(rec, SYSMON_TITLES.get(rec["EventID"], "Sysmon")),
                                  "EventData": event_xml(rec, ev["ts"]), "UserName": rec.get("User", "-"), "Type": "Event"})
        if k == "proc":
            p: Proc = ev["proc"]
            dom, name, sid = acct_fields(p)
            rows["DeviceProcessEvents"].append({**dev(ev, "ProcessCreated"), "FileName": p.name, "FolderPath": p.image,
                "SHA256": p.hashes["SHA256"].lower(), "MD5": p.hashes["MD5"].lower(), "ProcessId": p.pid,
                "ProcessCommandLine": p.cmd, "ProcessIntegrityLevel": p.integrity, "ProcessCreationTime": ev["ts"],
                "AccountDomain": dom, "AccountName": name, "AccountSid": sid, "LogonId": p.logon_id,
                "ProcessVersionInfoOriginalFileName": ev["original_file_name"],
                "ProcessVersionInfoCompanyName": ev["company"], "ProcessVersionInfoProductName": ev["product"],
                "ProcessVersionInfoFileDescription": ev["description"], **_init_cols(p.parent)})
        elif k == "net":
            ip = ev["dst_ip"]
            rows["DeviceNetworkEvents"].append({**dev(ev, "ConnectionSuccess"), "RemoteIP": ip, "RemotePort": ev["dst_port"],
                "RemoteUrl": ev["dst_host"], "LocalIP": ev["src_ip"], "LocalPort": ev["src_port"],
                "Protocol": ev["proto"].capitalize(), "RemoteIPType": "Private" if ip.startswith("10.") else "Public",
                **_init_cols(ev["proc"])})
        elif k == "file":
            rows["DeviceFileEvents"].append({**dev(ev, "FileCreated"), "FileName": ntpath.basename(ev["path"]),
                "FolderPath": ev["path"], "SHA256": ev["hashes"]["SHA256"].lower(), "MD5": ev["hashes"]["MD5"].lower(),
                "FileSize": None, **_init_cols(ev["proc"])})
        elif k == "reg":
            key = ev["key"].replace("HKU\\", "HKEY_CURRENT_USER\\", 1).replace("HKLM\\", "HKEY_LOCAL_MACHINE\\", 1)
            if ev["event_type"] == "SetValue":
                parent, _, value = key.rpartition("\\")
                rows["DeviceRegistryEvents"].append({**dev(ev, "RegistryValueSet"), "RegistryKey": parent,
                    "RegistryValueName": value, "RegistryValueData": ev["details"], "RegistryValueType": "String",
                    **_init_cols(ev["proc"])})
            else:
                rows["DeviceRegistryEvents"].append({**dev(ev, "RegistryKeyDeleted"), "RegistryKey": key,
                    "RegistryValueName": "", "RegistryValueData": "", "RegistryValueType": "", **_init_cols(ev["proc"])})
        elif k == "proc_access":
            t = ev["target"]
            rows["DeviceEvents"].append({**dev(ev, "OpenProcessApiCall"), "FileName": t.name, "FolderPath": t.image,
                "SHA256": t.hashes["SHA256"].lower(), "AccountName": "system", "ProcessId": t.pid,
                "ProcessCommandLine": t.cmd, "AdditionalFields": {"DesiredAccess": int(ev["access"], 16)},
                **_init_cols(ev["proc"])})
        elif k == "dns":
            res = [{"DnsQueryType": ev["qtype"], "IpAddress": a} for a in ev["answers"]]
            rows["DeviceEvents"].append({**dev(ev, "DnsQueryResponse"), "RemoteIP": ev["server"],
                "AdditionalFields": {"DnsQueryString": ev["query"], "DnsQueryResult": res}, **_init_cols(ev["proc"])})

    # Windows event-log channels
    for ch, rec, ev in winlog_records(g):
        if ch == "Security":
            eid = rec["EventID"]
            tgt_user = rec.get("TargetUserName", "")
            subj_user = rec.get("SubjectUserName", "")
            logon_like = eid in (4624, 4625, 4648, 4720, 4728)
            acct_user = tgt_user if eid in (4624, 4625) else subj_user
            acct_dom = rec.get("TargetDomainName" if eid in (4624, 4625) else "SubjectDomainName", NETBIOS)
            lt = rec.get("LogonType")
            row = {"TimeGenerated": ev["ts"], "Computer": rec["Computer"], "EventID": eid,
                   "Activity": f"{eid} - {SECURITY_ACTIVITY.get(eid, '')}", "Channel": "Security",
                   "Level": "16" if eid == 4625 else "8",
                   "Account": f"{acct_dom}\\{acct_user}" if acct_user and acct_user != "-" else "",
                   "AccountType": "Machine" if acct_user.endswith("$") else "User",
                   "SubjectAccount": f"{rec.get('SubjectDomainName', '-')}\\{subj_user}" if subj_user else "",
                   "TargetAccount": f"{rec.get('TargetDomainName', '-')}\\{tgt_user}" if tgt_user and logon_like else "",
                   "LogonTypeName": f"{lt} - {LOGON_TYPE_NAMES.get(lt, '')}" if lt else "",
                   "Process": ntpath.basename(rec.get("ProcessName", "")) if rec.get("ProcessName") else "",
                   "EventData": event_xml(rec, ev["ts"]), "SourceSystem": "OpsManager", "Type": "SecurityEvent"}
            for col, _t in SCHEMAS["SecurityEvent"]:
                if col not in row and col in rec:
                    row[col] = rec[col]
            if eid == 4688:
                row["Process"] = ntpath.basename(rec["NewProcessName"])
            rows["SecurityEvent"].append(row)
            if eid in (4624, 4625):
                rows["DeviceLogonEvents"].append({
                    "TimeGenerated": ev["ts"], "Timestamp": ev["ts"], "DeviceId": device_id(ev["host"]),
                    "DeviceName": fqdn(ev["host"]).lower(), "ActionType": "LogonSuccess" if eid == 4624 else "LogonFailed",
                    "LogonType": LOGON_TYPE_NAMES.get(lt, str(lt)), "AccountDomain": rec["TargetDomainName"].lower(),
                    "AccountName": tgt_user.lower(), "AccountSid": USER_BY_SAM[tgt_user].sid if tgt_user in USER_BY_SAM else "",
                    "Protocol": rec["AuthenticationPackageName"].strip(),
                    "FailureReason": "InvalidUserNameOrPassword" if eid == 4625 else "",
                    "RemoteIP": rec["IpAddress"] if rec["IpAddress"] not in ("-", "127.0.0.1") else "",
                    "RemoteDeviceName": rec["WorkstationName"] if rec["WorkstationName"] != "-" else "",
                    "IsLocalAdmin": rec.get("ElevatedToken") == "%%1842", "LogonId": rec.get("TargetLogonId", ""),
                    "InitiatingProcessFileName": "lsass.exe", "ReportId": g.report_id()})
        else:
            src = rec["Provider"]
            desc = {7045: "A service was installed in the system.", 5001: "Real-time Protection is disabled.",
                    5007: "Microsoft Defender Antivirus Configuration has changed."}.get(rec["EventID"], "")
            rows["Event"].append({"TimeGenerated": ev["ts"], "Source": src, "EventLog": ch, "Computer": rec["Computer"],
                                  "EventLevel": 4 if rec["EventID"] == 7045 else 3,
                                  "EventLevelName": "Information" if rec["EventID"] == 7045 else "Warning",
                                  "EventID": rec["EventID"], "RenderedDescription": rendered(rec, desc),
                                  "EventData": event_xml(rec, ev["ts"]), "UserName": "N/A", "Type": "Event"})

    for ev in g.events:
        k = ev["kind"]
        if k == "syslog":
            rows["Syslog"].append({"TimeGenerated": ev["ts"], "Computer": "web-01", "HostName": "web-01",
                                   "HostIP": "10.10.30.5", "Facility": "cron" if ev["program"] == "CRON" else "authpriv",
                                   "SeverityLevel": ev["severity"], "ProcessName": ev["program"], "ProcessID": ev["pid"] or None,
                                   "SyslogMessage": ev["message"].strip(), "SourceSystem": "Linux", "Type": "Syslog"})
        elif k == "signin":
            gr = signin_graph(ev)
            rows["SigninLogs"].append({
                "TimeGenerated": ev["ts"], "UserPrincipalName": gr["userPrincipalName"], "UserDisplayName": gr["userDisplayName"],
                "UserId": str(_uuid(gr["userPrincipalName"])), "AppDisplayName": gr["appDisplayName"],
                "ClientAppUsed": gr["clientAppUsed"], "IPAddress": gr["ipAddress"], "Location": ev["country"],
                "LocationDetails": {"city": ev["city"], "countryOrRegion": ev["country"], "state": ""},
                "ResultType": ev["result"], "ResultDescription": ev["desc"] or ("" if ev["result"] == "0" else "Other."),
                "Status": {"errorCode": int(ev["result"]), "failureReason": ev["desc"] or "Other."},
                "ConditionalAccessStatus": gr["conditionalAccessStatus"],
                "AuthenticationRequirement": gr["authenticationRequirement"], "DeviceDetail": gr["deviceDetail"],
                "RiskLevelDuringSignIn": ev["risk"], "IsInteractive": True, "UserAgent": gr["userAgent"],
                "CorrelationId": str(_uuid(gr["id"])), "Type": "SigninLogs"})
        elif k == "email":
            dom = ev["sender"].split("@")[1]
            junk = ev["location"] == "Junk folder"
            rows["EmailEvents"].append({
                "TimeGenerated": ev["ts"], "Timestamp": ev["ts"], "NetworkMessageId": ev["msg_id"],
                "InternetMessageId": f"<{ev['msg_id'][:18]}@{dom}>", "SenderFromAddress": ev["sender"],
                "SenderFromDomain": dom, "SenderMailFromAddress": ev["sender"], "SenderIPv4": ev["sender_ip"],
                "RecipientEmailAddress": ev["recipient"], "Subject": ev["subject"], "EmailDirection": "Inbound",
                "DeliveryAction": "Junked" if junk else "Delivered", "DeliveryLocation": "Junk folder" if junk else "Inbox/folder",
                "ThreatTypes": "", "DetectionMethods": "", "AttachmentCount": len(ev["attachments"]), "UrlCount": 0,
                "ReportId": g.report_id()})
            for a in ev["attachments"]:
                rows["EmailAttachmentInfo"].append({
                    "TimeGenerated": ev["ts"], "Timestamp": ev["ts"], "NetworkMessageId": ev["msg_id"],
                    "SenderFromAddress": ev["sender"], "RecipientEmailAddress": ev["recipient"], "FileName": a["FileName"],
                    "FileType": a["FileType"], "SHA256": a["SHA256"], "FileSize": 18432 if a["FileType"] == "xlsm" else 88211,
                    "ThreatTypes": "", "ReportId": g.report_id()})
        elif k == "alert":
            techs = ev["techniques"]
            rows["AlertInfo"].append({"TimeGenerated": ev["ts"], "Timestamp": ev["ts"], "AlertId": ev["alert_id"],
                                      "Title": ev["title"], "Category": ev["category"], "Severity": ev["severity"],
                                      "ServiceSource": ev["source"], "DetectionSource": "EDR",
                                      "AttackTechniques": json.dumps(techs)})
            evd = ev["evidence"]
            base = {"TimeGenerated": ev["ts"], "Timestamp": ev["ts"], "AlertId": ev["alert_id"], "Title": ev["title"],
                    "Categories": json.dumps([ev["category"]]), "AttackTechniques": json.dumps(techs),
                    "ServiceSource": ev["source"]}
            rows["AlertEvidence"].append({**base, "EntityType": "Machine", "EvidenceRole": "Impacted",
                                          "DeviceName": evd.get("DeviceName", "").lower()})
            if evd.get("AccountName"):
                rows["AlertEvidence"].append({**base, "EntityType": "User", "EvidenceRole": "Impacted",
                                              "AccountName": evd["AccountName"]})
            if evd.get("FileName"):
                rows["AlertEvidence"].append({**base, "EntityType": "Process", "EvidenceRole": "Related",
                                              "FileName": evd["FileName"], "ProcessCommandLine": evd.get("ProcessCommandLine", "")})
            if evd.get("RemoteIP"):
                rows["AlertEvidence"].append({**base, "EntityType": "Ip", "EvidenceRole": "Related", "RemoteIP": evd["RemoteIP"]})
            ents = [{"Type": "host", "HostName": ev["host"]}] + ([{"Type": "account", "Name": evd["AccountName"]}]
                                                                 if evd.get("AccountName") else [])
            rows["SecurityAlert"].append({"TimeGenerated": ev["ts"] + timedelta(minutes=2), "AlertName": ev["title"],
                "AlertSeverity": ev["severity"], "Description": ev["title"], "ProviderName": "MDATP",
                "ProductName": "Microsoft Defender Advanced Threat Protection", "SystemAlertId": ev["alert_id"],
                "Tactics": ev["category"], "Techniques": json.dumps(techs), "Entities": json.dumps(ents),
                "ExtendedProperties": json.dumps({"MachineName": evd.get("DeviceName", "")}),
                "CompromisedEntity": evd.get("DeviceName", ""), "StartTime": ev["ts"], "EndTime": ev["ts"],
                "Status": "New", "Type": "SecurityAlert"})
    return rows


def _uuid(s: str):
    import uuid
    return uuid.uuid5(uuid.NAMESPACE_URL, s)


def write_kusto(g: Gen, out: Path, extra: dict[str, list[dict]] | None = None) -> dict:
    out.mkdir(parents=True, exist_ok=True)
    rows = kusto_rows(g)
    for t, r in (extra or {}).items():
        rows.setdefault(t, []).extend(r)
    counts = {}
    for table, cols in SCHEMAS.items():
        data = rows.get(table, [])
        if table.startswith(("Zeek_", "Suricata_")) and not data:
            continue
        with open(out / f"{table}.csv", "w", encoding="utf-8", newline="") as f:
            w = csv.writer(f, lineterminator="\n")
            w.writerow([c for c, _ in cols])
            for r in data:
                w.writerow([_kv(r.get(c)) for c, _ in cols])
        counts[table] = len(data)
    (out / "manifest.json").write_text(json.dumps(counts, indent=2))
    return counts


# ----------------------------------------------------------------------------- Wazuh
def _camel(k: str) -> str:
    return k[:1].lower() + k[1:]


def write_wazuh(g: Gen, out: Path) -> dict:
    """Files replayed into the Wazuh manager: Linux auth log, nginx log, Windows events (agent JSON shape)."""
    out.mkdir(parents=True, exist_ok=True)
    auth = [syslog_line(e) for e in g.events if e["kind"] == "syslog"]
    web = [nginx_line(e) for e in g.events if e["kind"] == "web"]
    win = []
    for ev in windows_events(g):
        rec = sysmon_record(ev)
        if rec:
            win.append((ev, rec))
    for _ch, rec, ev in winlog_records(g):
        if rec["EventID"] != 4688:
            win.append((ev, rec))
    win.sort(key=lambda x: x[0]["ts"])
    with open(out / "windows-eventchannel.json", "w", encoding="utf-8", newline="\n") as f:
        for _ev, rec in win:
            system = {"providerName": rec["Provider"], "eventID": str(rec["EventID"]), "channel": rec["Channel"],
                      "computer": rec["Computer"], "systemTime": rec["TimeCreated"], "severityValue": "INFORMATION"}
            data = {_camel(k): str(v) for k, v in rec.items()
                    if k not in ("EventID", "Channel", "Provider", "Computer", "TimeCreated", "Keywords")}
            f.write(json.dumps({"win": {"system": system, "eventdata": data}}, separators=(",", ":")) + "\n")
    (out / "auth.log").write_text("\n".join(auth) + "\n", encoding="utf-8", newline="\n")
    (out / "nginx-access.log").write_text("\n".join(web) + "\n", encoding="utf-8", newline="\n")
    fim = [e for e in g.events if e["kind"] == "fim"]
    return {"auth.log": len(auth), "nginx-access.log": len(web), "windows-eventchannel.json": len(win), "fim": len(fim)}


# ----------------------------------------------------------------------------- facts
def write_facts(g: Gen, path: Path, counts: dict) -> None:
    steps: dict[str, dict] = {}
    for e in g.events:
        if e["mal"] and e["step"]:
            s = steps.setdefault(e["step"], {"first": e["ts"], "techniques": set(), "hosts": set(), "events": 0})
            s["first"] = min(s["first"], e["ts"])
            if e["tech"]:
                s["techniques"].add(e["tech"])
            s["hosts"].add(e["host"])
            s["events"] += 1
    out = {"facts": g.facts, "counts": counts,
           "attack_steps": {k: {"first_seen": iso(v["first"]), "techniques": sorted(v["techniques"]),
                                "hosts": sorted(v["hosts"]), "events": v["events"]} for k, v in sorted(steps.items())},
           "techniques": sorted({e["tech"] for e in g.events if e["mal"] and e["tech"]}),
           "workstations": [h.name for h in WORKSTATIONS]}
    path.write_text(json.dumps(out, indent=2, default=str))
