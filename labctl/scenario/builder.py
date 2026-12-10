"""Low-level event builder.

`Gen` keeps one canonical, source-neutral list of events (process starts, DNS lookups,
connections, logons...). Writers later render that list as Sysmon JSON, Windows Security
events, Defender XDR / Sentinel tables, Linux syslog, and a real pcap, so every tool in the
lab sees the *same* incident from its own angle.

Every event carries ground-truth labels: `mal` (part of an attack), `step` (attack step id)
and `tech` (MITRE ATT&CK technique id). Labels are never written into the log data itself;
they only go to scenario.json for tests and answer keys.
"""
from __future__ import annotations

import hashlib
import ntpath
import random
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from .model import HOST_BY_NAME, INTERNAL_DNS, NETBIOS, Host

PROGRAM_INFO = {
    # basename: (Description, Product, Company, OriginalFileName)
    "cmd.exe": ("Windows Command Processor", "Microsoft Windows Operating System", "Microsoft Corporation", "Cmd.Exe"),
    "powershell.exe": ("Windows PowerShell", "Microsoft Windows Operating System", "Microsoft Corporation", "PowerShell.EXE"),
    "rundll32.exe": ("Windows host process (Rundll32)", "Microsoft Windows Operating System", "Microsoft Corporation", "RUNDLL32.EXE"),
    "schtasks.exe": ("Task Scheduler Configuration Tool", "Microsoft Windows Operating System", "Microsoft Corporation", "schtasks.exe"),
    "whoami.exe": ("whoami - displays logged on user information", "Microsoft Windows Operating System", "Microsoft Corporation", "whoami.exe"),
    "net.exe": ("Net Command", "Microsoft Windows Operating System", "Microsoft Corporation", "net.exe"),
    "net1.exe": ("Net Command", "Microsoft Windows Operating System", "Microsoft Corporation", "net1.exe"),
    "nltest.exe": ("Microsoft Logon Server Test Utility", "Microsoft Windows Operating System", "Microsoft Corporation", "nltestrk.exe"),
    "ipconfig.exe": ("IP Configuration Utility", "Microsoft Windows Operating System", "Microsoft Corporation", "ipconfig.exe"),
    "fodhelper.exe": ("Features On Demand Helper", "Microsoft Windows Operating System", "Microsoft Corporation", "FodHelper.EXE"),
    "wevtutil.exe": ("Eventing Command Line Utility", "Microsoft Windows Operating System", "Microsoft Corporation", "wevtutil.exe"),
    "excel.exe": ("Microsoft Excel", "Microsoft Office", "Microsoft Corporation", "Excel.exe"),
    "winword.exe": ("Microsoft Word", "Microsoft Office", "Microsoft Corporation", "WinWord.exe"),
    "outlook.exe": ("Microsoft Outlook", "Microsoft Office", "Microsoft Corporation", "Outlook.exe"),
    "chrome.exe": ("Google Chrome", "Google Chrome", "Google LLC", "chrome.exe"),
    "msedge.exe": ("Microsoft Edge", "Microsoft Edge", "Microsoft Corporation", "msedge.exe"),
    "psexec.exe": ("Execute processes remotely", "Sysinternals PsExec", "Sysinternals - www.sysinternals.com", "psexec.c"),
    "pe.exe": ("Execute processes remotely", "Sysinternals PsExec", "Sysinternals - www.sysinternals.com", "psexec.c"),
    "psexesvc.exe": ("PsExec Service", "Sysinternals PsExec", "Sysinternals", "psexesvc.exe"),
    "rar.exe": ("Command line RAR", "WinRAR", "Alexander Roshal", "Rar.exe"),
    "msteamsupd.exe": ("-", "-", "-", "-"),
    "mstsc.exe": ("Remote Desktop Connection", "Microsoft Windows Operating System", "Microsoft Corporation", "mstsc.exe"),
    "ssh.exe": ("OpenSSH SSH client", "OpenSSH for Windows", "-", "ssh.exe"),
}
DEFAULT_INFO = ("-", "Microsoft Windows Operating System", "Microsoft Corporation", "-")


def fake_hashes(basename: str, salt: str = "") -> dict:
    seed = f"soc-lab:{basename.lower()}:{salt}".encode()
    return {
        "MD5": hashlib.md5(seed).hexdigest().upper(),
        "SHA256": hashlib.sha256(seed).hexdigest().upper(),
        "IMPHASH": hashlib.md5(seed + b"imp").hexdigest().upper(),
    }


def real_hashes(data: bytes) -> dict:
    return {
        "MD5": hashlib.md5(data).hexdigest().upper(),
        "SHA256": hashlib.sha256(data).hexdigest().upper(),
        "IMPHASH": hashlib.md5(data[:64]).hexdigest().upper(),
    }


@dataclass
class Proc:
    host: str
    pid: int
    guid: str
    image: str
    cmd: str
    user: str  # DOMAIN\user
    integrity: str
    parent: Proc | None
    logon_id: str
    hashes: dict
    start: datetime | None = None

    @property
    def name(self) -> str:
        return ntpath.basename(self.image)


@dataclass
class Flow:
    """One network conversation, rendered into packets by the pcap writer."""

    proto: str  # tcp | udp
    ts: datetime
    src: str
    sport: int
    dst: str
    dport: int
    # list of (direction 'c'|'s', payload bytes, seconds after previous segment)
    segments: list = field(default_factory=list)
    rtt: float = 0.0006
    close: bool = True
    syn_only: bool = False  # connection attempt that got no answer


class Gen:
    def __init__(self, base: datetime, seed: int = 1337):
        self.base = base
        self.rng = random.Random(seed)
        self.events: list[dict] = []
        self.flows: list[Flow] = []
        self.facts: dict = {}
        self._pid: dict[str, int] = {}
        self._port: dict[str, int] = {}
        self._report_id = 1000
        self.sysprocs: dict[str, dict[str, Proc]] = {}
        for h in HOST_BY_NAME.values():
            self._pid[h.name] = self.rng.randrange(2000, 9000, 4)
            self._port[h.name] = self.rng.randint(49800, 52000)
            if h.os == "windows":
                self._boot(h)

    # ------------------------------------------------------------------ helpers
    def T(self, h: int, m: int = 0, s: float = 0.0) -> datetime:
        return self.base + timedelta(hours=h, minutes=m, seconds=s)

    def guid(self) -> str:
        r = self.rng.getrandbits(128)
        x = f"{r:032x}"
        return "{" + f"{x[:8]}-{x[8:12]}-{x[12:16]}-{x[16:20]}-{x[20:]}".upper() + "}"

    def next_pid(self, host: str) -> int:
        self._pid[host] += self.rng.choice([4, 8, 12, 16, 20, 28, 36, 44])
        if self._pid[host] > 30000:
            self._pid[host] = 2000
        return self._pid[host]

    def next_port(self, host: str) -> int:
        self._port[host] += self.rng.randint(1, 3)
        if self._port[host] > 65000:
            self._port[host] = 49700
        return self._port[host]

    def report_id(self) -> int:
        self._report_id += self.rng.randint(1, 9)
        return self._report_id

    def add(self, ts: datetime, kind: str, host: str, mal=False, step=None, tech=None, **fields) -> dict:
        ev = {"ts": ts, "kind": kind, "host": host, "mal": mal, "step": step, "tech": tech, **fields}
        self.events.append(ev)
        return ev

    # ------------------------------------------------------------------ boot state
    def _boot(self, h: Host) -> None:
        """Long-running processes that started before the lab window (no create events)."""
        system = r"NT AUTHORITY\SYSTEM"
        procs: dict[str, Proc] = {}

        def mk(key, image, cmd, parent, pid=None, user=system, integrity="System"):
            p = Proc(h.name, pid or self.next_pid(h.name), self.guid(), image, cmd, user, integrity,
                     procs.get(parent) if parent else None, "0x3e7", fake_hashes(ntpath.basename(image)))
            procs[key] = p
            return p

        mk("system", "System", "", None, pid=4)
        mk("services", r"C:\Windows\System32\services.exe", r"C:\Windows\system32\services.exe", None, pid=680)
        lsass_pid = 724 if h.name == "WS-FIN-07" else self.rng.randrange(600, 900, 4)
        mk("lsass", r"C:\Windows\System32\lsass.exe", r"C:\Windows\system32\lsass.exe", None, pid=lsass_pid)
        mk("svchost", r"C:\Windows\System32\svchost.exe", r"C:\Windows\system32\svchost.exe -k netsvcs -p", "services")
        mk("svchost_dcom", r"C:\Windows\System32\svchost.exe", r"C:\Windows\system32\svchost.exe -k DcomLaunch -p", "services")
        mk("dnscache", r"C:\Windows\System32\svchost.exe", r"C:\Windows\system32\svchost.exe -k NetworkService -p -s Dnscache", "services",
           user=r"NT AUTHORITY\NETWORK SERVICE")
        mk("searchindexer", r"C:\Windows\System32\SearchIndexer.exe", r"C:\Windows\system32\SearchIndexer.exe /Embedding", "services")
        if h.role.endswith("Workstation"):
            mk("ccmexec", r"C:\Windows\CCM\CcmExec.exe", r"C:\Windows\CCM\CcmExec.exe", "services")
        if h.name == "DC01":
            mk("dns", r"C:\Windows\System32\dns.exe", r"C:\Windows\system32\dns.exe", "services")
        self.sysprocs[h.name] = procs

    def user_session(self, host: str, sam: str, ts: datetime) -> Proc:
        """Interactive logon: userinit -> explorer for the user. Returns explorer.exe."""
        user = f"{NETBIOS}\\{sam}"
        logon_id = hex(self.rng.randint(0x100000, 0xFFFFFFF))
        winlogon = Proc(host, self.next_pid(host), self.guid(), r"C:\Windows\System32\winlogon.exe", "winlogon.exe",
                        r"NT AUTHORITY\SYSTEM", "System", None, "0x3e7", fake_hashes("winlogon.exe"))
        userinit = self.spawn(ts, host, r"C:\Windows\System32\userinit.exe", r"C:\Windows\system32\userinit.exe",
                              winlogon, user=user, integrity="Medium", logon_id=logon_id)
        explorer = self.spawn(ts + timedelta(seconds=1.4), host, r"C:\Windows\explorer.exe", r"C:\Windows\Explorer.EXE",
                              userinit, user=user, integrity="Medium", logon_id=logon_id)
        self.sysprocs[host][f"explorer:{sam}"] = explorer
        return explorer

    # ------------------------------------------------------------------ endpoint events
    def spawn(self, ts, host, image, cmd, parent: Proc | None, user=None, integrity=None, logon_id=None,
              hashes=None, mal=False, step=None, tech=None, cwd=None, info=None, sysmon=True) -> Proc:
        parent = parent or self.sysprocs[host]["services"]
        p = Proc(host, self.next_pid(host), self.guid(), image, cmd, user or parent.user,
                 integrity or parent.integrity, parent, logon_id or parent.logon_id,
                 hashes or fake_hashes(ntpath.basename(image)), ts)
        desc, product, company, orig = info or PROGRAM_INFO.get(p.name.lower(), DEFAULT_INFO)
        self.add(ts, "proc", host, mal, step, tech, proc=p, cwd=cwd or r"C:\Windows\system32" + "\\",
                 description=desc, product=product, company=company, original_file_name=orig, sysmon=sysmon)
        return p

    def file_create(self, ts, proc: Proc, path: str, hashes=None, mal=False, step=None, tech=None):
        return self.add(ts, "file", proc.host, mal, step, tech, proc=proc, path=path,
                        hashes=hashes or fake_hashes(ntpath.basename(path), path))

    def reg_set(self, ts, proc: Proc, key: str, details: str, event_type="SetValue", mal=False, step=None, tech=None):
        return self.add(ts, "reg", proc.host, mal, step, tech, proc=proc, key=key, details=details, event_type=event_type)

    def proc_access(self, ts, src: Proc, target: Proc, access: str, calltrace: str, mal=False, step=None, tech=None):
        return self.add(ts, "proc_access", src.host, mal, step, tech, proc=src, target=target, access=access,
                        calltrace=calltrace)

    def win(self, ts, host, channel: str, eid: int, mal=False, step=None, tech=None, **data):
        """A Windows event-log record (Security, System, Defender...). `data` = EventData fields."""
        return self.add(ts, "win", host, mal, step, tech, channel=channel, eid=eid, data=data)

    def logon(self, ts, host, sam, logon_type, src_ip="-", workstation="-", ok=True, package="Kerberos",
              domain=NETBIOS, mal=False, step=None, tech=None, status=None, substatus=None, process="-",
              elevated=False):
        h = HOST_BY_NAME[host]
        logon_id = hex(self.rng.randint(0x100000, 0xFFFFFFF))
        common = dict(TargetUserName=sam, TargetDomainName=domain, LogonType=logon_type, IpAddress=src_ip,
                      IpPort=str(self.rng.randint(49152, 65000)) if src_ip not in ("-", "127.0.0.1") else "0",
                      WorkstationName=workstation, AuthenticationPackageName=package,
                      LogonProcessName={"Kerberos": "Kerberos", "NTLM": "NtLmSsp ", "Negotiate": "User32 "}.get(package, "Advapi  "),
                      SubjectUserSid="S-1-0-0", SubjectUserName="-", SubjectDomainName="-", SubjectLogonId="0x0",
                      ProcessName=process)
        if ok:
            self.win(ts, host, "Security", 4624, mal, step, tech, TargetLogonId=logon_id,
                     ElevatedToken="%%1842" if elevated else "%%1843", **common)
            if elevated:
                self.win(ts, host, "Security", 4672, mal, step, tech, SubjectUserName=sam, SubjectDomainName=domain,
                         SubjectLogonId=logon_id,
                         PrivilegeList="SeSecurityPrivilege SeBackupPrivilege SeRestorePrivilege SeTakeOwnershipPrivilege "
                                       "SeDebugPrivilege SeSystemEnvironmentPrivilege SeLoadDriverPrivilege "
                                       "SeImpersonatePrivilege SeDelegateSessionUserImpersonatePrivilege")
        else:
            self.win(ts, host, "Security", 4625, mal, step, tech, Status=status or "0xc000006d",
                     SubStatus=substatus or "0xc000006a", FailureReason="%%2313", **common)
        _ = h
        return logon_id

    # ------------------------------------------------------------------ network
    def dns(self, ts, proc: Proc | None, host: str, qname: str, answers=None, qtype="A", server=INTERNAL_DNS,
            rcode=0, ttl=300, txt=None, sysmon=True, pcap=True, mal=False, step=None, tech=None):
        """A DNS lookup: Sysmon EID 22 (if sysmon) and a UDP request/response in the pcap."""
        answers = answers or []
        src = HOST_BY_NAME[host].ip
        if proc is not None:  # Defender sees every lookup; `sysmon` says whether the Sysmon config logs it
            self.add(ts, "dns", host, mal, step, tech, proc=proc, query=qname, answers=answers, qtype=qtype,
                     rcode=rcode, server=server, sysmon=sysmon)
        if pcap:
            sport = self.rng.randint(49152, 65535)
            qid = self.rng.randint(0, 0xFFFF)
            from .dnswire import dns_query, dns_response
            q = dns_query(qid, qname, qtype)
            r = dns_response(qid, qname, qtype, answers, rcode=rcode, ttl=ttl, txt=txt)
            rtt = 0.0004 if server.startswith("10.") else self.rng.uniform(0.02, 0.06)
            self.flows.append(Flow("udp", ts, src, sport, server, 53, [("c", q, 0.0), ("s", r, rtt)]))
        return answers

    def connect(self, ts, proc: Proc | None, host: str, dst_ip: str, dst_port: int, dst_host: str = "",
                proto="tcp", segments=None, sysmon=True, initiated=True, mal=False, step=None, tech=None,
                rtt=None, src_ip=None, close=True, sport=None) -> int:
        """Outbound connection from `host`: Sysmon EID 3 plus a Flow for the pcap.

        With `src_ip` set, the connection comes *from* that (external) address *to* `host`'s side.
        """
        src = src_ip or HOST_BY_NAME[host].ip
        if sport is None:
            sport = self.rng.randint(32768, 60999) if src_ip else self.next_port(host)
        if proc is not None:  # Defender sees every connection; Sysmon only what its config keeps
            self.add(ts, "net", host, mal, step, tech, proc=proc, proto=proto, src_ip=src, src_port=sport,
                     dst_ip=dst_ip, dst_port=dst_port, dst_host=dst_host, initiated=initiated, sysmon=sysmon)
        if segments is not None:
            if rtt is None:
                rtt = 0.0005 if dst_ip.startswith("10.") else self.rng.uniform(0.018, 0.075)
            self.flows.append(Flow(proto, ts, src, sport, dst_ip, dst_port, segments, rtt=rtt, close=close))
        return sport

    def http(self, ts, proc, host, dst_ip, host_header, method, uri, ua=None, req_body=b"", status=200,
             resp_body=b"", content_type="text/html", extra_req_headers=None, gzip_body=False, sysmon=True,
             mal=False, step=None, tech=None, src_ip=None, server_hdr="nginx", dport=80):
        """An HTTP/1.1 exchange on its own TCP connection."""
        import gzip as _gz
        lines = [f"{method} {uri} HTTP/1.1", f"Host: {host_header}"]
        if ua:
            lines.append(f"User-Agent: {ua}")
        lines += ["Accept: */*", "Connection: close"]
        for k, v in (extra_req_headers or {}).items():
            lines.append(f"{k}: {v}")
        if req_body:
            lines.append(f"Content-Length: {len(req_body)}")
        req = ("\r\n".join(lines) + "\r\n\r\n").encode() + req_body
        body = _gz.compress(resp_body, mtime=0) if gzip_body and resp_body else resp_body
        reason = {200: "OK", 404: "Not Found", 403: "Forbidden", 301: "Moved Permanently", 302: "Found",
                  500: "Internal Server Error", 401: "Unauthorized", 400: "Bad Request"}.get(status, "OK")
        rh = [f"HTTP/1.1 {status} {reason}", f"Server: {server_hdr}",
              f"Date: {ts.strftime('%a, %d %b %Y %H:%M:%S GMT')}", f"Content-Type: {content_type}",
              f"Content-Length: {len(body)}", "Connection: close"]
        if gzip_body and resp_body:
            rh.append("Content-Encoding: gzip")
        resp = ("\r\n".join(rh) + "\r\n\r\n").encode() + body
        server_think = self.rng.uniform(0.004, 0.05)
        segs = [("c", req, 0.0), ("s", resp, server_think)]
        return self.connect(ts, proc, host, dst_ip, dport, host_header, segments=segs, sysmon=sysmon, mal=mal,
                            step=step, tech=tech, src_ip=src_ip)

    def tls(self, ts, proc, host, dst_ip, sni, up=600, down=4000, sysmon=True, mal=False, step=None, tech=None):
        from .dnswire import tls_client_hello, tls_server_hello
        rnd = self.rng.randbytes

        def app_data(n: int) -> bytes:  # TLS records carry at most 16 KiB each
            out = b""
            while n > 0:
                k = min(n, 16384)
                out += b"\x17\x03\x03" + k.to_bytes(2, "big") + rnd(k)
                n -= k
            return out

        segs = [("c", tls_client_hello(sni, rnd(32), rnd(32)), 0.0),
                ("s", tls_server_hello(rnd(32), rnd(32)) + b"\x14\x03\x03\x00\x01\x01", self.rng.uniform(0.01, 0.04)),
                ("c", b"\x14\x03\x03\x00\x01\x01" + app_data(up), 0.002),
                ("s", app_data(down), self.rng.uniform(0.02, 0.2))]
        return self.connect(ts, proc, host, dst_ip, 443, sni, segments=segs, sysmon=sysmon, mal=mal, step=step,
                            tech=tech)

    def tcp_blob(self, ts, proc, host, dst_ip, dport, up: int, down: int, banner_c=b"", banner_s=b"",
                 rounds=1, sysmon=True, mal=False, step=None, tech=None, src_ip=None, dst_host="", sport=None):
        """Generic TCP session with opaque payloads (SMB, SSH, RDP...)."""
        rnd = self.rng.randbytes
        segs = []
        if banner_s:
            segs.append(("s", banner_s, 0.001))
        if banner_c:
            segs.append(("c", banner_c, 0.001))
        for _ in range(rounds):
            if up:
                segs.append(("c", rnd(max(1, up // rounds)), self.rng.uniform(0.001, 0.03)))
            if down:
                segs.append(("s", rnd(max(1, down // rounds)), self.rng.uniform(0.001, 0.03)))
        return self.connect(ts, proc, host, dst_ip, dport, dst_host, segments=segs, sysmon=sysmon, mal=mal,
                            step=step, tech=tech, src_ip=src_ip, sport=sport)

    # ------------------------------------------------------------------ linux / cloud
    def syslog(self, ts, host, program, pid, message, facility="auth", severity="info", mal=False, step=None,
               tech=None):
        return self.add(ts, "syslog", host, mal, step, tech, program=program, pid=pid, message=message,
                        facility=facility, severity=severity)

    def weblog(self, ts, src_ip, method, uri, status, size, ua, referer="-", mal=False, step=None, tech=None):
        return self.add(ts, "web", "WEB-01", mal, step, tech, src_ip=src_ip, method=method, uri=uri, status=status,
                        size=size, ua=ua, referer=referer)

    def email(self, ts, sender, recipient, subject, attachments=None, delivery="Delivered", location="Inbox",
              sender_ip="", threat="", mal=False, step=None, tech=None, msg_id=None):
        return self.add(ts, "email", "EXO", mal, step, tech, sender=sender, recipient=recipient, subject=subject,
                        attachments=attachments or [], delivery=delivery, location=location, sender_ip=sender_ip,
                        threat=threat, msg_id=msg_id or self.guid().strip("{}").lower())

    def signin(self, ts, upn, ip, result="0", app="Microsoft Teams", client="Browser", country="AE", city="Dubai",
               mfa=True, risk="none", os_="Windows 10", browser="Edge 131.0.0", mal=False, step=None, tech=None,
               desc=None):
        return self.add(ts, "signin", "EntraID", mal, step, tech, upn=upn, ip=ip, result=result, app=app,
                        client=client, country=country, city=city, mfa=mfa, risk=risk, os=os_, browser=browser,
                        desc=desc)

    def alert(self, ts, host, title, severity, category, techniques, evidence, mal=True, step=None,
              source="Microsoft Defender for Endpoint"):
        return self.add(ts, "alert", host, mal, step, techniques[0] if techniques else None, title=title,
                        severity=severity, category=category, techniques=techniques, evidence=evidence,
                        alert_id=f"da{self.rng.getrandbits(64):016x}", source=source)
