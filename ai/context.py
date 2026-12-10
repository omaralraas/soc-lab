"""What the query helper knows about the lab (sent with every request).

Environment facts only - hosts, users, where each kind of data lives, conventions. Nothing about
the attacks: the helper writes the queries, the analyst finds the answers.
"""
from __future__ import annotations

from functools import lru_cache

ROLE = ("You are the query-writing helper in a SOC training lab. The analyst tells you what they want to look at; "
        "you write the query for it. Do not run analyses, guess at findings or explain what the results will show - "
        "the analyst runs the query and draws the conclusions.")


@lru_cache(maxsize=1)
def briefing() -> str:
    from labctl.scenario.model import DOMAIN, EMAIL_DOMAIN, HOSTS, OFFICE_EGRESS_IP, USERS
    hosts = "; ".join(f"{h.name} {h.ip} ({h.role}{', user ' + h.owner if h.owner else ''})" for h in HOSTS)
    users = ", ".join(f"{u.sam} ({u.department}{', admin' if u.admin else ''})" for u in USERS)
    return f"""LAB CONTEXT
Company: Meridian Freight (fictional), London office. All times are UTC. The data covers ONE day: yesterday,
00:00-24:00 UTC - search all of it and add time filters only when the analyst asks for a time range.
Network 10.0.0.0/8: {hosts}.
Active Directory domain {DOMAIN} (NetBIOS MERIDIAN); email @{EMAIL_DOMAIN}; office internet IP {OFFICE_EGRESS_IP}.
Users: {users}.
Where the data is:
- KQL (database SOCLab = Microsoft Sentinel + Defender XDR tables): DeviceProcessEvents, DeviceNetworkEvents,
  DeviceFileEvents, DeviceRegistryEvents, DeviceEvents (DNS, LSASS access), DeviceLogonEvents, DeviceInfo (Defender
  endpoint); SecurityEvent (Windows Security log); Event (+ parser functions Sysmon() and SystemEvents()); Syslog
  (Linux auth log of WEB-01); SigninLogs (Entra ID sign-ins); EmailEvents, EmailAttachmentInfo; AlertInfo,
  AlertEvidence, SecurityAlert, SecurityIncident; ThreatIntelligenceIndicator; Watchlist via
  _GetWatchlist('HighValueAssets') / _GetWatchlist('Identities'); network sensors Zeek_Conn_CL, Zeek_Dns_CL,
  Zeek_Http_CL, Zeek_Ssl_CL, Zeek_Files_CL, Zeek_Notice_CL, Suricata_CL. Every table: union withsource=TableName *
- Splunk indexes: sysmon (Sysmon JSON), wineventlog (Security/System/Defender), linux (auth log), web (nginx
  access_combined), zeek (zeek:conn/dns/http/ssl/ssh/files/notice), suricata (suricata:eve), email (message trace),
  azure (Entra ID sign-ins), defender (Defender alerts). Every index: | tstats count where index=* by index sourcetype
Naming: Splunk Computer = 'WS-FIN-07.meridian.local'; Defender DeviceName = 'ws-fin-07.meridian.local' (lower case);
SecurityEvent Computer = 'WS-FIN-07.meridian.local'. Users appear as 'MERIDIAN\\j.harlow' (Sysmon User),
'j.harlow' (AccountName / TargetUserName) or 'j.harlow@{EMAIL_DOMAIN}' (UserPrincipalName).
Countries are ISO 3166 two-letter codes: United Kingdom = 'GB' (not 'UK'), United States = 'US'
(SigninLogs.Location, tostring(LocationDetails.countryOrRegion), Splunk 'location.countryOrRegion')."""


SPL_WORDS = ("spl", "splunk", "index=", "sourcetype", "tstats", "macro", "lookup", "stats count")
KQL_WORDS = ("kql", "kusto", "sentinel", "defender", "advanced hunting", "summarize", "table ")


def guess_language(text: str) -> str:
    """KQL unless the request clearly talks Splunk."""
    t = text.lower()
    if any(w in t for w in SPL_WORDS) and not any(w in t for w in ("kql", "kusto", "sentinel")):
        return "spl"
    return "kql"
