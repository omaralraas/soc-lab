# Solutions · 09 Sigma detection engineering

## 1. Read a rule
`all of selection_*` = every selection whose name starts with `selection_` must match. Here:
`selection_parent and selection_child`. Inside one selection, different fields are ANDed and a list of
values for one field is ORed (`ParentImage|endswith` any of the Office binaries). `|endswith` is a
**modifier**: the value must be at the end of the field (Splunk `*\EXCEL.EXE`, KQL `endswith`).

## 2. Lint and convert
`lab sigma check` → 0 errors, 0 issues. `lab sigma convert` writes 22 SPL and 18 KQL files.

```spl norun
index=sysmon EventID=1 OriginalFileName="psexec.c" NOT (Image IN ("*\\PsExec.exe", "*\\PsExec64.exe"))
```
```kql
DeviceProcessEvents
| where ProcessVersionInfoOriginalFileName =~ "psexec.c" and (not((FolderPath endswith "\\PsExec.exe" or FolderPath endswith "\\PsExec64.exe")))
```
<!-- expect: pe.exe; Summer2026! -->

The pipeline renamed `OriginalFileName` → `ProcessVersionInfoOriginalFileName` and `Image` → `FolderPath`.
The Splunk side keeps Sysmon's own names, because the lab ingests Sysmon with them. The one hit is
`C:\Users\Public\pe.exe` on WS-FIN-07. Note the plaintext password `Summer2026!` in its command line: the
m.reyes password must be reset. m.reyes's real `PsExec.exe` at 15:20 is excluded by `filter_main_real_name`.

## 3. Where does each rule run?
`process_access` (LSASS) and `dns_query` rules run against the **`Sysmon` parser function** (`EventID == 10`
/ `== 22`), because the `microsoft_xdr` pipeline only maps process/file/registry/network/image-load
categories. Defender has no 1:1 "process access" table. The Sysmon parser keeps Sigma's own field names
(`TargetImage`, `GrantedAccess`), so the plain Kusto backend works without renaming.
`service: security` rules go to `SecurityEvent`, and `service: system` to the `SystemEvents` parser.

```kql
Sysmon
| where EventID == 10
| where TargetImage endswith "\\lsass.exe" and GrantedAccess in~ ("0x1FFFFF", "0x1010", "0x1410")
| project TimeGenerated, Computer, SourceImage, GrantedAccess
```
<!-- expect: rundll32.exe; 0x1FFFFF -->

## 4. Tune a noisy rule
```spl
index=sysmon EventID=1 (Image="*\\powershell.exe" OR OriginalFileName="PowerShell.EXE") (CommandLine="* -enc *" OR CommandLine="* -EncodedCommand *" OR CommandLine="* -ec *")
| stats count by ParentImage
```
<!-- expect: CcmExec.exe; 144; cmd.exe -->

Without the filter the rule fires **145** times: **144** from `C:\Windows\CCM\CcmExec.exe` (the SCCM client
health check, hourly on 6 workstations = 24 × 6) and **1** from `cmd.exe` (the macro). An analyst would
learn to ignore it, so the filter is needed. Decode the SCCM command before trusting it:
`Get-CimInstance Win32_OperatingSystem | Select-Object LastBootUpTime, FreePhysicalMemory | ConvertTo-Json`.

**Risk:** the filter trusts anything whose *parent path* ends in `\CCM\CcmExec.exe`. An attacker with admin
rights could launch PowerShell from a binary they named `CcmExec.exe` in a folder called `CCM`. Make the
filter tighter: the full path `C:\Windows\CCM\CcmExec.exe`, the command line of the known script, and
alert on any **new** encoded payload from that parent.

## 5. The XDR registry quirk
```kql
DeviceRegistryEvents
| where RegistryKey contains @"\ms-settings\Shell\Open\command"
| project Timestamp, ActionType, RegistryKey, RegistryValueName, RegistryValueData
```
<!-- expect: RegistryValueSet; RegistryKeyDeleted; DelegateExecute -->

The third row is `ActionType == "RegistryKeyDeleted"` at 10:10:24: the attacker cleaning up the hijack.
Sigma's `registry_set` category means "a value was set", but the `microsoft_xdr` pipeline only picks the
table and doesn't add an `ActionType` filter. Splunk is right only because the prefix
`index=sysmon EventID=13` (13 = SetValue; deletes are EventID 12) does the filtering.

Fixed KQL (2 rows, both `RegistryValueSet`):
```kql
DeviceRegistryEvents
| where ActionType == "RegistryValueSet"
| where RegistryKey contains @"\ms-settings\Shell\Open\command"
| summarize Rows = count() by ActionType
```
<!-- expect: RegistryValueSet -->

Long-term fix: add a pipeline step in `labctl/sigma.py` that appends `ActionType == "RegistryValueSet"` for
`registry_set`, then change expectations to `kusto: 2`. Detection lesson: the deletion is *also*
interesting (anti-forensics), but it belongs in its own rule.

## 6. Correlation rules
`lnx_sshd_failed_password.yml` is a **building block** (`name: ssh_failed_password`, keyword
`Failed password`). On its own it is too noisy to alert, so the lab doesn't create an alert from it. The
correlation rule counts it (`type: event_count`) per `src` in `timespan: 5m` and fires when `gte: 20`.

```spl
index=linux sourcetype=linux_secure "Failed password"
| bin _time span=5m
| stats count AS event_count by _time src
| search event_count >= 20
```
<!-- expect: 198.51.100.23; 317; 94 -->

Two rows because the brute force (02:00:12-02:06:31) crosses a 5-minute bucket boundary:
**317** failures in the 02:00 bucket and **94** in 02:05. Fixed buckets split attacks; Splunk's
`streamstats time_window=5m` or a sliding window avoids it, at the cost of more alerts per attack.

## 7. Run the test
`lab sigma test` prints one `PASS` line per rule and engine (40 lines). After breaking a rule:
```
FAIL  splunk proc_creation_win_wevtutil_clear_log                    hits=0 expected=1
FAIL  kusto  proc_creation_win_wevtutil_clear_log                    hits=0 expected=1
```
It exits non-zero, which fails the CI job (module 14). A typo in a detection is caught before it ships,
not months later when an attack goes unnoticed.

## 8. Close the discovery gap
The attacker's commands were run by the implant as `cmd.exe /c whoami /all` etc. The admin opened a cmd
window and typed them, so the parent `cmd.exe` has no `/c`. Save as
`detections/sigma/windows/process_creation/proc_creation_win_discovery_via_cmd_c.yml`:
```yaml
title: Discovery Command Run Through cmd /c
id: 2f6f5a3c-8c4e-4f7e-9d0e-3b9a1c7d5e21
status: test
description: >
  whoami, ipconfig, net, nltest, systeminfo or netstat started by "cmd.exe /c ...". Implants and
  scripts run one-shot commands this way; a person at a keyboard types them into an open cmd window
  (no /c), which is how the IT admin's whoami/ipconfig on WS-IT-01 looks.
tags: [attack.discovery, attack.t1033, attack.t1016, attack.t1135, attack.t1069.002]
logsource: {category: process_creation, product: windows}
detection:
  selection_img:
    Image|endswith: ['\whoami.exe', '\ipconfig.exe', '\net.exe', '\nltest.exe', '\systeminfo.exe', '\netstat.exe']
  selection_parent:
    ParentImage|endswith: '\cmd.exe'
    ParentCommandLine|contains: ' /c '
  condition: all of selection_*
falsepositives: [Logon scripts and management tools that shell out to these commands]
level: medium
author: SOC Lab student
date: 2026-12-10
```
`sigma check` → 0 issues. Converted (verified on both engines - **5 hits each**, all WS-FIN-07, none on WS-IT-01):
```spl
index=sysmon EventID=1 Image IN ("*\\whoami.exe", "*\\ipconfig.exe", "*\\net.exe", "*\\nltest.exe", "*\\systeminfo.exe", "*\\netstat.exe") ParentImage="*\\cmd.exe" ParentCommandLine="* /c *"
| table _time Computer CommandLine
```
<!-- expect: whoami  /all; ipconfig  /all; nltest  /dclist:meridian.local; WS-FIN-07.meridian.local -->

```kql
DeviceProcessEvents
| where (FolderPath endswith "\\whoami.exe" or FolderPath endswith "\\ipconfig.exe" or FolderPath endswith "\\net.exe" or FolderPath endswith "\\nltest.exe" or FolderPath endswith "\\systeminfo.exe" or FolderPath endswith "\\netstat.exe") and (InitiatingProcessFolderPath endswith "\\cmd.exe" and InitiatingProcessCommandLine contains " /c ")
| project Timestamp, DeviceName, ProcessCommandLine
```
<!-- expect: ws-fin-07.meridian.local; whoami  /all; net  view -->

Add to `tests/expectations.yml`:
```yaml
  proc_creation_win_discovery_via_cmd_c:          {splunk: 5, kusto: 5}   # attacker's 5 commands; IT admin's interactive ones excluded
```
Then `lab sigma convert`, `lab sigma test`, `lab attack` (T1016, T1033 and T1135 leave the gap list) and
commit rule + generated files + expectation together.

## 9. T1570 bonus
```yaml
title: Executable or Script Written to C:\Users\Public
id: 7c1e2d3f-4a5b-4c6d-8e7f-9a0b1c2d3e4f
status: test
description: An .exe/.dll/.ps1/.bat dropped into the world-writable C:\Users\Public folder (attacker tool staging).
tags: [attack.lateral-movement, attack.t1570, attack.command-and-control, attack.t1105]
logsource: {category: file_event, product: windows}
detection:
  selection:
    TargetFilename|startswith: 'C:\Users\Public\'
    TargetFilename|endswith: ['.exe', '.dll', '.ps1', '.bat', '.vbs']
  condition: selection
falsepositives: [Badly packaged software installers]
level: high
author: SOC Lab student
date: 2026-12-10
```
Save as `windows/file_event/file_event_win_exe_in_users_public.yml`. 1 hit per engine: `pe.exe` written at 10:36:50.
`lsass.dmp` in the same folder doesn't match the extension list (it has its own rule: the comsvcs dump).
```spl
index=sysmon EventID=11 TargetFilename="C:\\Users\\Public\\*" TargetFilename IN ("*.exe", "*.dll", "*.ps1", "*.bat", "*.vbs")
| table _time Computer Image TargetFilename
```
<!-- expect: pe.exe; msteamsupd.exe -->

```kql
DeviceFileEvents
| where FolderPath startswith "C:\\Users\\Public\\" and (FolderPath endswith ".exe" or FolderPath endswith ".dll" or FolderPath endswith ".ps1" or FolderPath endswith ".bat" or FolderPath endswith ".vbs")
| project Timestamp, DeviceName, FolderPath, InitiatingProcessFileName
```
<!-- expect: pe.exe; ws-fin-07.meridian.local -->

The writing process is the elevated implant `msteamsupd.exe`, which links this event straight back to the C2.
