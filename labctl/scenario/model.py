"""The fictional company, its assets, and the attacker infrastructure.

Everything here is fake. Attacker addresses come from the RFC 5737 documentation
ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) and attacker domains use the
reserved .test TLD (RFC 2606), so nothing in the lab points at a real system.
"""
from __future__ import annotations

from dataclasses import dataclass, field

DOMAIN = "meridian.local"
NETBIOS = "MERIDIAN"
COMPANY = "Meridian Freight"
EMAIL_DOMAIN = "meridianfreight.com"


@dataclass(frozen=True)
class Host:
    name: str
    ip: str
    os: str  # windows | linux
    role: str
    owner: str | None = None  # primary user (sAMAccountName)
    device_id: str = ""

    @property
    def fqdn(self) -> str:
        return f"{self.name}.{DOMAIN}" if self.os == "windows" else self.name.lower()

    @property
    def mac(self) -> str:
        last = [int(x) for x in self.ip.split(".")]
        return "00:15:5d:{:02x}:{:02x}:{:02x}".format(last[1], last[2], last[3])


@dataclass(frozen=True)
class User:
    sam: str
    display: str
    department: str
    title: str
    admin: bool = False
    sid_rid: int = 1100

    @property
    def upn(self) -> str:
        return f"{self.sam}@{EMAIL_DOMAIN}"

    @property
    def sid(self) -> str:
        return f"S-1-5-21-3623811015-3361044348-30300820-{self.sid_rid}"


USERS: list[User] = [
    User("j.harlow", "Jamie Harlow", "Finance", "Accounts Payable Specialist", sid_rid=1104),
    User("p.nakamura", "Priya Nakamura", "Finance", "Financial Analyst", sid_rid=1105),
    User("d.whitfield", "Dana Whitfield", "Finance", "Finance Manager", sid_rid=1106),
    User("s.ibrahim", "Samir Ibrahim", "Finance", "Payroll Officer", sid_rid=1107),
    User("l.moreau", "Lea Moreau", "Finance", "Controller", sid_rid=1108),
    User("a.okafor", "Ada Okafor", "HR", "HR Business Partner", sid_rid=1109),
    User("t.brennan", "Tom Brennan", "Sales", "Account Executive", sid_rid=1110),
    User("m.reyes", "Marco Reyes", "IT", "Systems Administrator", admin=True, sid_rid=1111),
    User("k.osei", "Kofi Osei", "IT", "Helpdesk Technician", sid_rid=1112),
    User("r.lindqvist", "Rita Lindqvist", "Operations", "Logistics Coordinator", sid_rid=1113),
    User("h.chen", "Hao Chen", "Operations", "Dispatch Lead", sid_rid=1114),
    User("e.novak", "Eva Novak", "Legal", "Counsel", sid_rid=1115),
]
# extra cloud-only identities that exist in Entra ID (targets of the password spray)
CLOUD_ONLY = [
    "b.foster", "c.adeyemi", "f.rossi", "g.mbeki", "i.kowalski", "n.haddad", "o.berg", "q.santos",
    "u.tanaka", "v.ivanova", "w.dubois", "x.patel", "y.schmidt", "z.ali", "ops.shared", "scan.service",
    "reception", "training", "facilities", "procurement", "fleet.manager", "warehouse.lead",
    "customs.desk", "billing", "support",
]
USER_BY_SAM = {u.sam: u for u in USERS}

HOSTS: list[Host] = [
    Host("DC01", "10.10.10.10", "windows", "Domain Controller / DNS"),
    Host("SRV-FILE-01", "10.10.10.20", "windows", "File Server (Finance share)"),
    Host("WS-FIN-07", "10.10.20.57", "windows", "Workstation", owner="j.harlow"),
    Host("WS-FIN-02", "10.10.20.52", "windows", "Workstation", owner="p.nakamura"),
    Host("WS-FIN-04", "10.10.20.54", "windows", "Workstation", owner="d.whitfield"),
    Host("WS-HR-03", "10.10.20.33", "windows", "Workstation", owner="a.okafor"),
    Host("WS-SALES-11", "10.10.20.71", "windows", "Workstation", owner="t.brennan"),
    Host("WS-IT-01", "10.10.20.11", "windows", "Admin Workstation", owner="m.reyes"),
    Host("WEB-01", "10.10.30.5", "linux", "Public web server (Ubuntu 22.04, nginx)"),
]
HOST_BY_NAME = {h.name: h for h in HOSTS}
WORKSTATIONS = [h for h in HOSTS if h.role.endswith("Workstation")]
WINDOWS = [h for h in HOSTS if h.os == "windows"]

GATEWAY_MAC = "00:1c:7f:3a:00:01"
INTERNAL_DNS = "10.10.10.10"
OFFICE_EGRESS_IP = "192.0.2.10"  # the company's public NAT address (seen by Entra ID)


@dataclass(frozen=True)
class Infra:
    """Attacker infrastructure (all reserved/documentation space)."""

    phish_sender: str = "payroll-notice@meridian-freight-hr.test"
    phish_sender_ip: str = "198.51.100.140"
    phish_subject: str = "ACTION REQUIRED: Q4 Payroll Adjustment - review before Friday"
    phish_attachment: str = "Q4_Payroll_Adjustment.xlsm"
    stager_domain: str = "files.dropzone-share.test"
    stager_ip: str = "203.0.113.80"
    stager_uri: str = "/a.ps1"
    payload_uri: str = "/dl/msteamsupd.exe"
    c2_domain: str = "sync.cloudmetrics-api.test"
    c2_ip: str = "203.0.113.66"
    c2_uri: str = "/api/v2/telemetry"
    c2_user_agent: str = "Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.1; Trident/4.0)"
    c2_interval_s: int = 60
    dns_tunnel_domain: str = "t.exfil-dns.test"
    dns_tunnel_resolver: str = "203.0.113.53"
    ssh_bruteforce_ip: str = "198.51.100.23"
    web_scanner_ip: str = "198.51.100.200"
    spray_ip: str = "198.51.100.77"
    implant_path: str = r"C:\Users\j.harlow\AppData\Roaming\Microsoft\Teams\update\msteamsupd.exe"
    run_key_name: str = "TeamsUpdater"
    task_name: str = r"\Microsoft\Windows\OneDriveSync Health"
    dump_path: str = r"C:\Users\Public\lsass.dmp"
    archive_path: str = r"C:\PerfLogs\q4.rar"
    backdoor_user: str = "svc_bkp"
    webshell_path: str = "/var/www/html/uploads/img.php"


INFRA = Infra()


@dataclass
class TruthFacts:
    """Ground truth the exercises are graded against (written to scenario.json)."""

    facts: dict = field(default_factory=dict)

    def set(self, key: str, value) -> None:
        self.facts[key] = value
