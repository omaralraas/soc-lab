# KQL cheat sheet (Sentinel / Defender XDR, with lab examples)

Tables are case-sensitive; operators run top to bottom.

## Find rows
```kql
DeviceProcessEvents
| where FileName =~ "powershell.exe"                 // =~ case-insensitive equals
| where ProcessCommandLine has "-enc"                 // has = whole term (fast); contains = substring
| where FolderPath endswith @"\AppData\Roaming\x.exe" // @"..." verbatim string: no escaping
| where InitiatingProcessFileName in~ ("excel.exe", "winword.exe")
| where Timestamp between (datetime(2026-12-09 09:00) .. datetime(2026-12-09 10:00))
```

## Shape results
```kql
| project Timestamp, DeviceName, AccountName, ProcessCommandLine
| summarize Count = count(), Hosts = dcount(DeviceName), Users = make_set(AccountName) by FileName
| top 10 by Count desc          | order by Timestamp asc       | take 20
| extend Len = strlen(ProcessCommandLine), Domain = tostring(split(RemoteUrl, ".")[-1])
| summarize count() by bin(Timestamp, 1h), DeviceName       // time buckets
| render timechart                                           // in the portal / Kusto.Explorer
| extend Decoded = base64_decode_tostring(Encoded)          // UTF-8 only; PowerShell -enc is UTF-16LE
| parse SyslogMessage with * "from " SrcIp " port " *       // pull fields out of text
| extend Ip = extract(@"from (\d+\.\d+\.\d+\.\d+)", 1, SyslogMessage)
| mv-expand Item = SomeArray    | evaluate bag_unpack(AdditionalFields)
```

## Join and enrich
```kql
let ti = ThreatIntelligenceIndicator | where isnotempty(DomainName) | project DomainName, ThreatType;
DeviceNetworkEvents
| join kind=inner ti on $left.RemoteUrl == $right.DomainName
_GetWatchlist('HighValueAssets')                 // lab emulation of Sentinel watchlists
Sysmon | where EventID == 10                       // lab parser: Sysmon fields as columns
SystemEvents | where EventID == 7045              // lab parser: service installs
```

## Dynamic columns
```kql
SigninLogs | extend Country = tostring(LocationDetails.countryOrRegion), Error = toint(Status.errorCode)
DeviceEvents | where ActionType == "DnsQueryResponse" | extend Q = tostring(AdditionalFields.DnsQueryString)
```

## Gotchas
* `==` is case-sensitive, `=~` is not; **no wildcards** in `==`/`=~` (use `startswith`, `endswith`, `contains`).
* `SigninLogs.ResultType` is a **string** ("0" = success, "50126" = bad password).
* Some words are reserved as names (`first`, `last`, ...): rename or bracket them: `['first']`.
* Defender tables use `Timestamp`; Sentinel tables use `TimeGenerated` (the lab's Device* tables have both).
