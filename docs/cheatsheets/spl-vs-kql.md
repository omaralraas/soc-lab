# SPL ↔ KQL side by side

| Task | SPL | KQL |
|---|---|---|
| filter | `index=sysmon EventID=1 Image="*\\cmd.exe"` | `DeviceProcessEvents \| where FileName =~ "cmd.exe"` |
| case-insensitive equals | default for values | `=~` |
| substring | `CommandLine="*-enc*"` | `ProcessCommandLine contains "-enc"` (or `has` for whole words) |
| ends with | `Image="*\\x.exe"` | `FolderPath endswith @"\x.exe"` |
| list | `Image IN ("a","b")` | `FileName in~ ("a","b")` |
| select columns | `\| table a b c` | `\| project a, b, c` |
| count by | `\| stats count BY a` | `\| summarize count() by a` |
| distinct count | `dc(x)` | `dcount(x)` |
| values / set | `values(x)` | `make_set(x)` |
| first / last time | `earliest(_time)` `latest(_time)` | `min(TimeGenerated)` `max(TimeGenerated)` |
| new field | `\| eval x=len(y)` | `\| extend x = strlen(y)` |
| filter after aggregate | `\| where count > 10` | `\| where count_ > 10` |
| sort | `\| sort - count` | `\| order by count_ desc` |
| top N | `\| head 10` | `\| take 10` / `\| top 10 by x` |
| regex extract | `\| rex "from (?<ip>\S+)"` | `\| extend ip = extract(@"from (\S+)", 1, msg)` |
| time buckets | `\| timechart span=1h count` | `\| summarize count() by bin(TimeGenerated, 1h)` |
| lookup / join | `\| lookup soclab_assets ip AS src` | `\| join kind=leftouter (T2) on $left.a == $right.b` |
| subsearch / let | `[search ... \| fields src]` | `let x = ...; T \| where src in (x)` |
| previous row | `\| streamstats current=f last(_time) AS prev` | `\| serialize \| extend prev = prev(TimeGenerated)` |

Field mapping used in this lab (Sysmon ↔ Defender XDR):

| Sysmon (Splunk `sysmon`) | Defender `DeviceProcessEvents` |
|---|---|
| `Computer` | `DeviceName` (lower-case FQDN) |
| `Image` | `FolderPath` (full path) / `FileName` (exe) |
| `CommandLine` | `ProcessCommandLine` |
| `ParentImage` | `InitiatingProcessFolderPath` / `InitiatingProcessFileName` |
| `User` | `AccountDomain` + `AccountName` |
| `Hashes` (SHA256=...) | `SHA256` |
| `OriginalFileName` | `ProcessVersionInfoOriginalFileName` |
| EID 3 `DestinationIp` / `DestinationHostname` | `DeviceNetworkEvents.RemoteIP` / `RemoteUrl` |
| EID 13 `TargetObject` / `Details` | `DeviceRegistryEvents.RegistryKey` + `RegistryValueName` / `RegistryValueData` |
| EID 22 `QueryName` | `DeviceEvents` (`ActionType == "DnsQueryResponse"`), `AdditionalFields.DnsQueryString` |
