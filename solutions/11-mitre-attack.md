# Solutions · 11 MITRE ATT&CK

## 1. Which ATT&CK?
```python
from sigma.data import mitre_attack as m
print(m.mitre_attack_version)                       # 20.1
print(sorted({t for ts in m.mitre_attack_techniques_tactics_mapping.values() for t in ts}))
```
ATT&CK **v20.1**. Tactics: reconnaissance, resource-development, initial-access, execution, persistence,
privilege-escalation, **stealth**, **defense-impairment**, credential-access, discovery, lateral-movement,
collection, command-and-control, exfiltration, impact. **Defense Evasion** is gone: ATT&CK v18 split it
into **Stealth** (hiding: obfuscation, masquerading, indicator removal) and **Defense Impairment** (breaking
defenses: disabling tools, clearing logs).

## 2. Moved IDs
`T1562.001` and `T1070.001` return `None`. Current IDs:
- Disable or Modify Tools → **T1685** (defense-impairment)
- Clear Windows Event Logs → **T1685.005** (defense-impairment)
- T1027 Obfuscated Files, T1036.003 Rename Legitimate Utilities, T1070.004 File Deletion → now **stealth**
- T1548.002 Bypass UAC → privilege-escalation only

The lab caught this during the build: `sigma check` flagged the old tags as invalid, and the scenario was
re-tagged. **Still outdated:** Wazuh's built-in ruleset, e.g. rule 40112's alert shows
`rule.mitre.tactic: Defense Evasion` (module 08). Defender alert payloads and vendor docs lag too. When a
report mixes versions, say which version you use.

## 3. Map the attack
| Step (UTC) | What happened | Tactic | Technique |
|---|---|---|---|
| A01 09:12 | Phishing email with .xlsm to 5 users | Initial Access | T1566.001 Spearphishing Attachment |
| A02 09:31 | j.harlow opens it in Excel | Execution | T1204.002 Malicious File |
| A03 09:31 | Macro → cmd.exe → powershell -enc | Execution | T1059.003 Windows Command Shell, T1059.001 PowerShell |
| A04 09:31 | Download a.ps1 and msteamsupd.exe | Command and Control | T1105 Ingress Tool Transfer |
| A05 09:31 | Run key TeamsUpdater + scheduled task | Persistence | T1547.001, T1053.005 |
| A06 09:32 | Implant runs | Execution | T1204.002 |
| A07 09:32→ | HTTP beacon every ~60 s | Command and Control | T1071.001 Web Protocols |
| A08 10:02 | whoami, net group, nltest, ipconfig, net view | Discovery | T1033, T1069.002, T1482, T1016, T1135 |
| A09 10:10 | fodhelper ms-settings hijack | Privilege Escalation | T1548.002 |
| A10 10:11 | Defender real-time protection off | Defense Impairment | T1685 |
| A11 10:15 | comsvcs MiniDump of LSASS, dump deleted | Credential Access / Stealth | T1003.001, T1070.004 |
| A12 10:16 | 3.2 MB upload to C2 | Exfiltration | T1041 |
| A13 10:36 | pe.exe (PsExec) dropped, used with m.reyes' password | Lateral Movement / Execution | T1570, T1021.002, T1569.002, T1078.002, T1105 |
| A14 10:52 | svc_bkp created, added to Domain Admins | Persistence | T1136.002, T1098 |
| A15 11:05 | RAR with password | Collection | T1560.001 |
| A16 11:18 | DNS TXT tunnel to 203.0.113.53 | Exfiltration | T1048.003 |
| A17 11:55 | Security log cleared | Defense Impairment | T1685.005 |
| A18 13:15 | svc_bkp logs on to DC01 | Persistence / Stealth | T1078.002 |
| B00 01:10 | Nikto scan | Reconnaissance | T1595.002 |
| B01 02:00 | SSH brute force | Credential Access | T1110.001 |
| B02 02:06 | Login as deploy | Initial Access | T1078.003 |
| B03/B04 02:08 | Webshell planted and used | Persistence | T1505.003 |
| C01 05:00 | Password spray (40 accounts) | Credential Access | T1110.003 |
| C02 05:02 | a.okafor signs in via SMTP AUTH | Initial Access | T1078.004 |

Commonly missed: T1059.003 (the `cmd.exe /c` before PowerShell), T1070.004 (deleting `lsass.dmp`),
T1570 (copying the tool before using it) and T1078.002 for the *stolen* m.reyes account (valid accounts
apply to the credential used, not just new ones).

## 4. Build the layers
`lab attack` prints: **30 techniques covered; scenario uses 33; 7 gaps**. In the Navigator, `coverage.json`
colours techniques by number of detections (green = several), `gaps.json` shows only scenario techniques,
with uncovered ones red.

## 5. The gaps
| Gap | Technique | Log source that sees it here |
|---|---|---|
| T1016 | System Network Configuration Discovery | Sysmon 1 / 4688 (`ipconfig /all`), DeviceProcessEvents |
| T1033 | System Owner/User Discovery | Sysmon 1 (`whoami /all`) |
| T1135 | Network Share Discovery | Sysmon 1 (`net view \\SRV-FILE-01`) |
| T1059.003 | Windows Command Shell | Sysmon 1: cmd.exe with an unusual parent (EXCEL.EXE, msteamsupd.exe, PSEXESVC.exe) |
| T1070.004 | File Deletion | Sysmon 1 (`cmd /c del ...lsass.dmp`); Sysmon EID 23/26 if enabled |
| T1570 | Lateral Tool Transfer | Sysmon 11 / DeviceFileEvents (`C:\Users\Public\pe.exe`); SMB in Zeek |
| T1078.002 | Domain Accounts | 4624 / DeviceLogonEvents (svc_bkp, m.reyes from WS-FIN-07) |

## 6. Prioritise (one defensible answer)
1. **T1078.002 (valid domain accounts)** - the attacker kept access with a new Domain Admin and a stolen admin
   password. Persistence that survives reimaging the first host is the most damaging thing in INC-A, and
   "new account logs on within hours of creation" and "admin logs on from a finance workstation" are low-noise.
2. **T1570 / T1059.003** - executables written to `C:\Users\Public` (module 09 bonus, 1 hit, zero noise)
   catches the lateral-movement staging, *before* the second host falls.

Discovery commands (T1016/T1033/T1135) are noisier and get close to admin behaviour. The module-09
`cmd /c` rule closes three of them at once and is worth doing next.

## 7. ATT&CK in the SIEM
```kql
SecurityAlert
| where ProviderName == "MDATP"
| extend Technique = todynamic(Techniques)
| mv-expand Technique
| summarize Alerts = count(), Names = make_set(AlertName) by Technique = tostring(Technique)
```
<!-- expect: T1003.001; T1685; T1685.005; T1569.002 -->

`Techniques` is a JSON string, so `todynamic` + `mv-expand` give one row per technique.
Defender alone produced alerts for 7 techniques. Compare that with the 30 the whole lab covers: one product
never covers everything.

## 8. Close T1078.002
```kql
SecurityEvent
| where EventID == 4624 and TargetUserName == "svc_bkp"
| project TimeGenerated, Computer, LogonType, IpAddress, WorkstationName, AuthenticationPackageName
```
<!-- expect: DC01.meridian.local; 10.10.20.57; WS-FIN-07; NTLM -->

13:15:02, network logon (type 3, NTLM) to DC01 from WS-FIN-07 (10.10.20.57), the patient-zero host.
Generic version: join 4720 (account created) with 4624 for the same `TargetUserName` within 24 h, and
alert when the first logon comes from a workstation instead of an admin jump host:
```kql
let created = SecurityEvent | where EventID == 4720 | project Created = TimeGenerated, TargetUserName, CreatedBy = SubjectUserName;
SecurityEvent
| where EventID == 4624
| join kind=inner created on TargetUserName
| where TimeGenerated between (Created .. Created + 1d)
| project TimeGenerated, TargetUserName, CreatedBy, Computer, IpAddress, WorkstationName
```
<!-- expect: svc_bkp; m.reyes; WS-FIN-07 -->
