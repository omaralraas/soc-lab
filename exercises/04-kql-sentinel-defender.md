# 04 · KQL in Microsoft Sentinel and Defender XDR

## Goal
Investigate the same day with Kusto Query Language (KQL) on Sentinel and Defender XDR tables: confirm the
endpoint intrusion from Defender data, scope the phishing campaign, and investigate a second incident that
only shows up in the cloud sign-in logs.

## You will use
- The KQL "Logs" console http://localhost:5000/kql (SOAR container; `.\lab up soar` if stopped) or `.\lab kql "..."`
- Defender XDR tables: `DeviceProcessEvents`, `DeviceNetworkEvents`, `DeviceFileEvents`,
  `DeviceRegistryEvents`, `DeviceEvents`, `DeviceLogonEvents`, `DeviceInfo`, `EmailEvents`,
  `EmailAttachmentInfo`, `AlertInfo`, `AlertEvidence`
- Sentinel tables: `SigninLogs`, `SecurityEvent`, `Event`, `Syslog`, `ThreatIntelligenceIndicator`,
  `SecurityAlert`; functions `Sysmon()`, `SystemEvents()`, `_GetWatchlist()`
- Docs: [KQL quick reference](https://learn.microsoft.com/en-us/kusto/query/kql-quick-reference),
  [Advanced hunting schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-schema-tables),
  [Sign-in error codes](https://learn.microsoft.com/en-us/entra/identity-platform/reference-error-codes)

## Time
2-3 hours

## Background
- KQL reads top to bottom: a table, then a pipeline of operators (`where`, `project`, `extend`,
  `summarize ... by`, `join`, `order by`, `take`). `let` names a value or a sub-query.
- Defender tables use `Timestamp`; Sentinel tables use `TimeGenerated`. Defender tables streamed into
  Sentinel have both - so do these.
- `DeviceName` is a lower-case FQDN (`ws-fin-07.meridian.local`). String comparison: `==` is
  case-sensitive, `=~` is not; `has` matches whole terms and is faster than `contains`.
- Sysmon data in Sentinel lands in the `Event` table as XML. The `Sysmon` function parses it into
  columns with Sysmon's own names (`Image`, `CommandLine`, ...).
- The scenario day is in the past; there is no need for `ago()` filters. To pick a time of day without a
  date: `let day = startofday(toscalar(DeviceProcessEvents | summarize min(Timestamp)));` then
  `where Timestamp between (day + 9h + 31m .. day + 9h + 33m)`.

## Tasks

1. **Schema first.** Show the columns and types of `DeviceProcessEvents`. Which columns hold the parent
   process? Which hold the PE metadata that reveals a renamed binary?

2. **What Defender already told us.** List every Defender alert with its severity, category, device and
   account (join `AlertInfo` with `AlertEvidence`). Which one is unrelated noise?

3. **Initial access in Defender data.** On ws-fin-07, show every process created between 09:31 and
   09:33 UTC with its parent and command line. Write the chain.

4. **Decode inside KQL.** Extract the `-enc` value from the PowerShell command line and decode it in the
   query itself. Why does `base64_decode_tostring()` give an ugly result here, and how do you fix it?
   <details><summary>Hint</summary>UTF-16LE puts a zero byte after every ASCII character.
   `base64_decode_toarray()` gives the bytes; drop the zeros and `make_string()` the rest.</details>

5. **Threat intel join.** Join `ThreatIntelligenceIndicator` with `DeviceNetworkEvents` on the domain.
   Which devices, processes and indicators match, and how many connections each? Then find where the
   implant's SHA256 appears in `DeviceFileEvents`.

6. **Scope the phishing email.** Who received the `.xlsm` attachment, where was each copy delivered, and on
   which devices was the attachment actually opened?

7. **Same event, two sources.** Find the LSASS access once in Defender (`DeviceEvents`,
   `ActionType == "OpenProcessApiCall"`) and once through the `Sysmon` parser. What does each show?

8. **Lateral movement and high-value assets.** Using `DeviceLogonEvents` and the `HighValueAssets`
   watchlist, find NTLM network logons to critical or high-value servers. Then use the `Identities`
   watchlist to find RemoteInteractive (RDP) logons by privileged accounts. Explain why each result matters.

9. **The second incident: password spray.** In `SigninLogs`, find the IP that failed against more than 10
   accounts. How many accounts, which country, what error codes, over how many minutes?

10. **Did the spray work?** Write one query with `let` + `join` that returns successful sign-ins from any IP
    that sprayed 10+ accounts. Who got in, through which client, and why did MFA not stop it?

11. **Beacons in Defender data.** For `msteamsupd.exe` and `ms-teams.exe`, compute connections, mean
    interval and standard deviation per device with `prev()`. Both look like beacons. Give three reasons the
    Teams one is benign.

12. **Why more rows?** `DeviceNetworkEvents` has more than twice as many rows as Sysmon event 3. Show the
    counts and explain the difference. What does that mean when you port a detection from one to the other?

Done? Check your answers in [solutions/04-kql-sentinel-defender.md](../solutions/04-kql-sentinel-defender.md).

Next: [05 · Zeek network forensics](05-zeek-network-forensics.md)
