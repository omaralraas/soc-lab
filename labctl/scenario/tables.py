"""Kusto table schemas: a subset of the real Microsoft Sentinel / Defender XDR schemas.

Column names match the real products so queries written here work in a real Sentinel
workspace (Defender XDR tables streamed to Sentinel carry both Timestamp and TimeGenerated).
"""
from __future__ import annotations

S, I, L, D, B, R, DYN = "string", "int", "long", "datetime", "bool", "real", "dynamic"  # noqa: E741

_INIT = [("InitiatingProcessAccountDomain", S), ("InitiatingProcessAccountName", S),
         ("InitiatingProcessFileName", S), ("InitiatingProcessFolderPath", S),
         ("InitiatingProcessCommandLine", S), ("InitiatingProcessId", L), ("InitiatingProcessSHA256", S),
         ("InitiatingProcessIntegrityLevel", S), ("InitiatingProcessParentFileName", S),
         ("InitiatingProcessParentId", L)]
_DEV = [("TimeGenerated", D), ("Timestamp", D), ("DeviceId", S), ("DeviceName", S), ("ActionType", S)]

SCHEMAS: dict[str, list[tuple[str, str]]] = {
    # ---------------------------------------------------------------- Sentinel (Log Analytics)
    "SecurityEvent": [
        ("TimeGenerated", D), ("Computer", S), ("EventID", I), ("Activity", S), ("Channel", S), ("Level", S),
        ("Account", S), ("AccountType", S), ("SubjectAccount", S), ("SubjectUserName", S), ("SubjectDomainName", S),
        ("SubjectUserSid", S), ("SubjectLogonId", S), ("TargetAccount", S), ("TargetUserName", S),
        ("TargetDomainName", S), ("TargetUserSid", S), ("TargetSid", S), ("TargetLogonId", S), ("LogonType", I),
        ("LogonTypeName", S), ("LogonProcessName", S), ("AuthenticationPackageName", S), ("IpAddress", S),
        ("IpPort", S), ("WorkstationName", S), ("Status", S), ("SubStatus", S), ("FailureReason", S),
        ("ElevatedToken", S), ("PrivilegeList", S), ("Process", S), ("ProcessId", S), ("NewProcessName", S),
        ("NewProcessId", S), ("CommandLine", S), ("ParentProcessName", S), ("TokenElevationType", S),
        ("MandatoryLabel", S), ("TaskName", S), ("TaskContent", S), ("MemberName", S), ("MemberSid", S),
        ("SamAccountName", S), ("ShareName", S), ("ShareLocalPath", S), ("TargetServerName", S),
        ("TargetInfo", S), ("EventData", S), ("SourceSystem", S), ("Type", S)],
    "Event": [
        ("TimeGenerated", D), ("Source", S), ("EventLog", S), ("Computer", S), ("EventLevel", I),
        ("EventLevelName", S), ("EventID", I), ("RenderedDescription", S), ("EventData", S), ("UserName", S),
        ("Type", S)],
    "Syslog": [
        ("TimeGenerated", D), ("Computer", S), ("HostName", S), ("HostIP", S), ("Facility", S),
        ("SeverityLevel", S), ("ProcessName", S), ("ProcessID", I), ("SyslogMessage", S), ("SourceSystem", S),
        ("Type", S)],
    "SigninLogs": [
        ("TimeGenerated", D), ("UserPrincipalName", S), ("UserDisplayName", S), ("UserId", S),
        ("AppDisplayName", S), ("ClientAppUsed", S), ("IPAddress", S), ("Location", S), ("LocationDetails", DYN),
        ("ResultType", S), ("ResultDescription", S), ("Status", DYN), ("ConditionalAccessStatus", S),
        ("AuthenticationRequirement", S), ("DeviceDetail", DYN), ("RiskLevelDuringSignIn", S),
        ("IsInteractive", B), ("UserAgent", S), ("CorrelationId", S), ("Type", S)],
    "ThreatIntelligenceIndicator": [
        ("TimeGenerated", D), ("IndicatorId", S), ("ThreatType", S), ("Description", S), ("ConfidenceScore", I),
        ("Active", B), ("ExpirationDateTime", D), ("NetworkIP", S), ("DomainName", S), ("Url", S),
        ("FileHashType", S), ("FileHashValue", S), ("EmailSenderAddress", S), ("TrafficLightProtocolLevel", S),
        ("Tags", S), ("SourceSystem", S)],
    "Watchlist": [("TimeGenerated", D), ("WatchlistAlias", S), ("SearchKey", S), ("WatchlistItem", DYN)],
    "SecurityAlert": [
        ("TimeGenerated", D), ("AlertName", S), ("AlertSeverity", S), ("Description", S), ("ProviderName", S),
        ("ProductName", S), ("SystemAlertId", S), ("Tactics", S), ("Techniques", S), ("Entities", S),
        ("ExtendedProperties", S), ("CompromisedEntity", S), ("StartTime", D), ("EndTime", D), ("Status", S),
        ("Type", S)],
    "SecurityIncident": [
        ("TimeGenerated", D), ("IncidentNumber", I), ("Title", S), ("Severity", S), ("Status", S),
        ("Classification", S), ("Owner", DYN), ("AlertIds", DYN), ("FirstActivityTime", D),
        ("LastActivityTime", D), ("Description", S), ("ProviderName", S), ("Type", S)],
    # ---------------------------------------------------------------- Defender XDR advanced hunting
    "DeviceInfo": [("TimeGenerated", D), ("Timestamp", D), ("DeviceId", S), ("DeviceName", S),
                   ("OSPlatform", S), ("OSVersion", S), ("PublicIP", S), ("MachineGroup", S),
                   ("DeviceType", S), ("LoggedOnUsers", DYN), ("ReportId", L)],
    "DeviceProcessEvents": _DEV + [
        ("FileName", S), ("FolderPath", S), ("SHA256", S), ("MD5", S), ("ProcessId", L), ("ProcessCommandLine", S),
        ("ProcessIntegrityLevel", S), ("ProcessCreationTime", D), ("AccountDomain", S), ("AccountName", S),
        ("AccountSid", S), ("LogonId", S), ("ProcessVersionInfoOriginalFileName", S),
        ("ProcessVersionInfoCompanyName", S), ("ProcessVersionInfoProductName", S),
        ("ProcessVersionInfoFileDescription", S)] + _INIT + [("ReportId", L)],
    "DeviceNetworkEvents": _DEV + [
        ("RemoteIP", S), ("RemotePort", I), ("RemoteUrl", S), ("LocalIP", S), ("LocalPort", I), ("Protocol", S),
        ("RemoteIPType", S)] + _INIT + [("ReportId", L)],
    "DeviceFileEvents": _DEV + [
        ("FileName", S), ("FolderPath", S), ("SHA256", S), ("MD5", S), ("FileSize", L)] + _INIT + [("ReportId", L)],
    "DeviceRegistryEvents": _DEV + [
        ("RegistryKey", S), ("RegistryValueName", S), ("RegistryValueData", S), ("RegistryValueType", S)]
        + _INIT + [("ReportId", L)],
    "DeviceEvents": _DEV + [
        ("FileName", S), ("FolderPath", S), ("SHA256", S), ("AccountName", S), ("ProcessId", L),
        ("ProcessCommandLine", S), ("RemoteUrl", S), ("RemoteIP", S), ("AdditionalFields", DYN)]
        + _INIT + [("ReportId", L)],
    "DeviceLogonEvents": _DEV + [
        ("LogonType", S), ("AccountDomain", S), ("AccountName", S), ("AccountSid", S), ("Protocol", S),
        ("FailureReason", S), ("RemoteIP", S), ("RemoteDeviceName", S), ("IsLocalAdmin", B), ("LogonId", S),
        ("InitiatingProcessFileName", S), ("ReportId", L)],
    "EmailEvents": [
        ("TimeGenerated", D), ("Timestamp", D), ("NetworkMessageId", S), ("InternetMessageId", S),
        ("SenderFromAddress", S), ("SenderFromDomain", S), ("SenderMailFromAddress", S), ("SenderIPv4", S),
        ("RecipientEmailAddress", S), ("Subject", S), ("EmailDirection", S), ("DeliveryAction", S),
        ("DeliveryLocation", S), ("ThreatTypes", S), ("DetectionMethods", S), ("AttachmentCount", I),
        ("UrlCount", I), ("ReportId", L)],
    "EmailAttachmentInfo": [
        ("TimeGenerated", D), ("Timestamp", D), ("NetworkMessageId", S), ("SenderFromAddress", S),
        ("RecipientEmailAddress", S), ("FileName", S), ("FileType", S), ("SHA256", S), ("FileSize", L),
        ("ThreatTypes", S), ("ReportId", L)],
    "AlertInfo": [
        ("TimeGenerated", D), ("Timestamp", D), ("AlertId", S), ("Title", S), ("Category", S), ("Severity", S),
        ("ServiceSource", S), ("DetectionSource", S), ("AttackTechniques", S)],
    "AlertEvidence": [
        ("TimeGenerated", D), ("Timestamp", D), ("AlertId", S), ("Title", S), ("Categories", S),
        ("AttackTechniques", S), ("ServiceSource", S), ("EntityType", S), ("EvidenceRole", S), ("DeviceName", S),
        ("AccountName", S), ("FileName", S), ("SHA256", S), ("RemoteIP", S), ("ProcessCommandLine", S),
        ("AdditionalFields", DYN)],
    # ---------------------------------------------------------------- network sensors (custom logs)
    "Zeek_Conn_CL": [
        ("TimeGenerated", D), ("uid", S), ("id_orig_h", S), ("id_orig_p", I), ("id_resp_h", S), ("id_resp_p", I),
        ("proto", S), ("service", S), ("duration", R), ("orig_bytes", L), ("resp_bytes", L), ("conn_state", S),
        ("local_orig", B), ("local_resp", B), ("history", S), ("orig_pkts", L), ("resp_pkts", L)],
    "Zeek_Dns_CL": [
        ("TimeGenerated", D), ("uid", S), ("id_orig_h", S), ("id_orig_p", I), ("id_resp_h", S), ("id_resp_p", I),
        ("proto", S), ("trans_id", I), ("query", S), ("qtype_name", S), ("rcode_name", S), ("answers", DYN),
        ("TTLs", DYN), ("rejected", B)],
    "Zeek_Http_CL": [
        ("TimeGenerated", D), ("uid", S), ("id_orig_h", S), ("id_orig_p", I), ("id_resp_h", S), ("id_resp_p", I),
        ("method", S), ("host", S), ("uri", S), ("referrer", S), ("user_agent", S), ("request_body_len", L),
        ("response_body_len", L), ("status_code", I), ("status_msg", S), ("resp_mime_types", DYN),
        ("resp_fuids", DYN)],
    "Zeek_Ssl_CL": [
        ("TimeGenerated", D), ("uid", S), ("id_orig_h", S), ("id_orig_p", I), ("id_resp_h", S), ("id_resp_p", I),
        ("version", S), ("cipher", S), ("server_name", S), ("established", B), ("next_protocol", S)],
    "Zeek_Files_CL": [
        ("TimeGenerated", D), ("fuid", S), ("uid", S), ("id_orig_h", S), ("id_resp_h", S), ("source", S),
        ("mime_type", S), ("filename", S), ("seen_bytes", L), ("md5", S), ("sha1", S), ("sha256", S)],
    "Zeek_Notice_CL": [
        ("TimeGenerated", D), ("uid", S), ("id_orig_h", S), ("id_resp_h", S), ("note", S), ("msg", S),
        ("sub", S), ("src", S), ("dst", S)],
    "Suricata_CL": [
        ("TimeGenerated", D), ("event_type", S), ("src_ip", S), ("src_port", I), ("dest_ip", S), ("dest_port", I),
        ("proto", S), ("app_proto", S), ("alert_signature", S), ("alert_signature_id", L), ("alert_category", S),
        ("alert_severity", I), ("alert_action", S), ("flow_id", L), ("http_hostname", S), ("http_url", S),
        ("http_user_agent", S), ("dns_rrname", S), ("tls_sni", S), ("raw", DYN)],
}

KQL_TYPES = {S: "string", I: "int", L: "long", D: "datetime", B: "bool", R: "real", DYN: "dynamic"}


def create_table_command(name: str) -> str:
    cols = ", ".join(f"['{c}']:{KQL_TYPES[t]}" for c, t in SCHEMAS[name])
    return f".create-merge table ['{name}'] ({cols})"
