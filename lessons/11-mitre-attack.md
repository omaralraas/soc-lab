# Lesson 11 - MITRE ATT&CK: map the attack, measure your coverage

"The attacker dumped LSASS" and "T1003.001" mean the same thing, but only the second can be counted,
compared and put on a map. **MITRE ATT&CK** is the shared catalogue of attacker behaviour that SOCs use
for exactly that. In this lesson you check which ATT&CK version your tools use, map the three intrusions
to it, build coverage maps of the lab's detections, find the blind spots, decide which to close first,
and close one in KQL.

## What you'll learn

- Tell tactics (the *why*) from techniques (the *how*) and find which ATT&CK version a tool uses
- Handle IDs that moved between ATT&CK versions (Defense Evasion → Stealth + Defense Impairment)
- Map an attack, step by step, to tactics and techniques, and check your mapping against ground truth
- Build ATT&CK Navigator layers of detection coverage and read the gaps
- Prioritise which gaps to close, and query ATT&CK data inside the SIEM
- Close the T1078.002 gap with a KQL detection

## Tools

- PowerShell in `C:\Users\omara\soc-lab`: `.\lab attack`, `code`
- The lab's Python prompt (`.\.venv\Scripts\python`), with pySigma's live ATT&CK data
- VS Code, for your own mapping notes (in `C:\Users\omara\lab-work`)
- [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) in your browser
- KQL console http://localhost:5000/kql (paste, Ctrl+Enter); Splunk http://localhost:8000 (All time) for two checks
- [attack.mitre.org](https://attack.mitre.org/) and the [ATT&CK release notes](https://attack.mitre.org/resources/updates/)

## Time

1.5 hours

## Before you start

1. Open PowerShell, go to the lab folder and start the lesson:

   ```powershell
   cd C:\Users\omara\soc-lab
   .\lab lesson start 11
   ```

   `.\lab lesson start 11` starts only the services this lesson needs (the Kusto engine and the SOAR
   container that hosts the KQL console, plus Splunk for two checks) and stops the others to save
   memory. It makes sure the data is loaded and prints **Ready** with the URLs. Wait for **Ready**.

2. Check what is running, still in PowerShell in `C:\Users\omara\soc-lab`:

   ```powershell
   .\lab status
   ```

   You want `soclab-kusto` and `soclab-soar` with `Up` (and `soclab-splunk` for steps 5 and 6).

3. Step 1 downloads the ATT&CK data the first time (it needs internet, about 30 seconds); after that it
   is cached.

4. **Where things are typed.** `.\lab ...` commands: **PowerShell**. Lines like
   `m.mitre_attack_version`: the **Python prompt** (`>>>`), started in PowerShell in
   `C:\Users\omara\soc-lab` with `.\.venv\Scripts\python`. KQL: the **KQL console**.

## New words

| Word | Meaning |
|---|---|
| **ATT&CK** | MITRE's public catalogue of attacker behaviour, built from real intrusions. "Enterprise" covers Windows, Linux, cloud and network. |
| **Tactic** | The attacker's goal at that moment, the *why*: Initial Access, Persistence, Credential Access... |
| **Technique** | *How* the goal is reached, with an ID: T1003 OS Credential Dumping. |
| **Sub-technique** | A more specific variant: T1003.001 LSASS Memory. |
| **Matrix** | Tactics as columns, techniques as cells. |
| **ATT&CK version** | ATT&CK is re-released about twice a year; IDs and tactics can move between versions. |
| **Layer** | A JSON file for the ATT&CK Navigator that colours and scores techniques. |
| **Coverage** | Which techniques at least one detection is tagged with. Coverage is not the same as protection. |
| **Gap** | A technique the attacker used that no detection covers. |
| **Ground truth** | The real answer (here `data\out\scenario.json`), which you only look at to check yourself. |

---

### Step 1 - Which ATT&CK version, and which tactics?

**The idea.** Every tool that "speaks ATT&CK" uses some version of it. The lab's Sigma tooling (pySigma)
downloads the current enterprise ATT&CK data and checks every rule's tags against it. ATT&CK v18 made the
biggest change in years: the **Defense Evasion** tactic was split in two, **Stealth** (hiding:
obfuscation, masquerading, deleting traces) and **Defense Impairment** (breaking defences: turning off
antivirus, clearing logs).

**What we're going to do.** Print the ATT&CK version pySigma uses, and its list of tactics.

**Do it.** In PowerShell, in `C:\Users\omara\soc-lab`, start Python:

```powershell
.\.venv\Scripts\python
```

At the `>>>` prompt:

```python
from sigma.data import mitre_attack as m
m.mitre_attack_version
sorted({t for ts in m.mitre_attack_techniques_tactics_mapping.values() for t in ts})
len(m.mitre_attack_techniques)
```

**What you should see.**

```text
>>> m.mitre_attack_version
'20.1'
>>> sorted({t for ts in m.mitre_attack_techniques_tactics_mapping.values() for t in ts})
['collection', 'command-and-control', 'credential-access', 'defense-impairment', 'discovery', 'execution', 'exfiltration', 'impact', 'initial-access', 'lateral-movement', 'persistence', 'privilege-escalation', 'reconnaissance', 'resource-development', 'stealth']
>>> len(m.mitre_attack_techniques)
706
```

**What just happened.** pySigma uses ATT&CK **v20.1**, with 706 techniques and sub-techniques and 15
tactics: reconnaissance, resource-development, initial-access, execution, persistence,
privilege-escalation, **stealth**, **defense-impairment**, credential-access, discovery,
lateral-movement, collection, command-and-control, exfiltration, impact. **Defense Evasion is gone.**
Older training material, vendor consoles and some rulesets still use it.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `from sigma.data import mitre_attack as m` | Load pySigma's ATT&CK data (downloaded once, then cached). |
| `m.mitre_attack_version` | The version of that data. |
| `m.mitre_attack_techniques_tactics_mapping` | A dictionary: technique ID → list of tactics. |
| `{t for ts in ....values() for t in ts}` | Every tactic of every technique, as a set (no duplicates). |
| `sorted(...)` | Alphabetical list. |
| `m.mitre_attack_techniques` | A dictionary: technique ID → name. `len()` counts them. |

**How this leads to the next step.** If a tactic disappeared, its techniques went somewhere. Two of the
attacker's techniques in this scenario were affected.

---

### Step 2 - Moved IDs: where did T1562.001 and T1070.001 go?

**The idea.** When ATT&CK restructures, old IDs can disappear. A detection, report or dashboard that still
uses an old ID silently stops matching the current matrix. Look old IDs up in the current data before you
trust them.

**What we're going to do.** Look up the two old IDs, their replacements, and a few related techniques.

**Do it.** At the Python `>>>` prompt (press Enter twice after the `for` line):

```python
for t in ["T1562.001", "T1070.001", "T1685", "T1685.005", "T1027", "T1036.003", "T1070.004", "T1548.002"]: print(t, m.mitre_attack_techniques.get(t), m.mitre_attack_techniques_tactics_mapping.get(t))

```

**What you should see.**

```text
T1562.001 None None
T1070.001 None None
T1685 Disable or Modify Tools ['defense-impairment']
T1685.005 Clear Windows Event Logs ['defense-impairment']
T1027 Obfuscated Files or Information ['stealth']
T1036.003 Rename Legitimate Utilities ['stealth']
T1070.004 File Deletion ['stealth']
T1548.002 Bypass User Account Control ['privilege-escalation']
```

**What just happened.** `T1562.001` (Impair Defenses: Disable or Modify Tools) and `T1070.001` (Clear
Windows Event Logs) return **`None`**: they no longer exist. Their current IDs:

- Disable or Modify Tools → **T1685** (defense-impairment)
- Clear Windows Event Logs → **T1685.005** (defense-impairment)
- T1027 Obfuscated Files, T1036.003 Rename Legitimate Utilities, T1070.004 File Deletion → now **stealth**
- T1548.002 Bypass UAC → **privilege-escalation** only

The lab caught this during its own build: `sigma check` flagged the old tags as invalid, and the scenario
was re-tagged. **Still outdated:** Wazuh's built-in ruleset. In lesson 08 step 2, rule 40112's alert showed
`'tactic': ['Defense Evasion', ...]`. Defender alert payloads and vendor documentation lag too. When a
report mixes sources, say which ATT&CK version you use.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `for t in [...]:` | Repeat for each ID in the list. |
| `m.mitre_attack_techniques.get(t)` | The name, or `None` if the ID does not exist in v20.1. |
| `m.mitre_attack_techniques_tactics_mapping.get(t)` | The tactic list, or `None`. |
| `print(t, ..., ...)` | One line per ID. |

**How this leads to the next step.** You know the vocabulary. Now apply it to what the attackers did.

---

### Step 3 - Map the attack, then check yourself

**The idea.** Mapping means: for each thing the attacker did, name the **tactic** (why) and the
**technique** (how). Do it from what you found in lessons 02-07, *then* compare with the ground truth.
The differences teach you more than the matches. One action can map to several techniques, and the same
technique can serve several tactics.

**What we're going to do.** Write your own mapping, print the scenario's `attack_steps`, and compare.

**Do it.** Open a second PowerShell window (keep Python running in the first) and create your notes file
in the work folder (the first line creates the folder if lesson 10 did not):

```powershell
New-Item -ItemType Directory -Force C:\Users\omara\lab-work
code C:\Users\omara\lab-work\attack-mapping.md
```

In **VS Code**, paste this table, fill in the last two columns from memory (and lessons 02-07), and save:

```text
| Step | What happened | Tactic | Technique |
|---|---|---|---|
| A01 09:12 | Phishing email with .xlsm to 5 users | | |
| A02 09:31 | j.harlow opens it in Excel | | |
| A03 09:31 | Macro → cmd.exe → powershell -enc | | |
| A04 09:31 | Download a.ps1 and msteamsupd.exe | | |
| A05 09:31 | Run key TeamsUpdater + scheduled task | | |
| A06 09:32 | Implant runs | | |
| A07 09:32→ | HTTP beacon every ~60 s | | |
| A08 10:02 | whoami, net group, nltest, ipconfig, net view | | |
| A09 10:10 | fodhelper ms-settings hijack | | |
| A10 10:11 | Defender real-time protection off | | |
| A11 10:15 | comsvcs MiniDump of LSASS, dump deleted | | |
| A12 10:16 | 3.2 MB upload to C2 | | |
| A13 10:36 | pe.exe (PsExec) dropped, used with m.reyes' password | | |
| A14 10:52 | svc_bkp created, added to Domain Admins | | |
| A15 11:05 | RAR with password | | |
| A16 11:18 | DNS TXT tunnel to 203.0.113.53 | | |
| A17 11:55 | Security log cleared | | |
| A18 13:15 | svc_bkp logs on to DC01 | | |
| B00 01:10 | Nikto scan | | |
| B01 02:00 | SSH brute force | | |
| B02 02:06 | Login as deploy | | |
| B03/B04 02:08 | Webshell planted and used | | |
| C01 05:00 | Password spray (40 accounts) | | |
| C02 05:02 | a.okafor signs in via SMTP AUTH | | |
```

When you are done, compare with the ground truth. At the Python `>>>` prompt (Enter twice after `for`):

```python
import json
steps = json.load(open(r"data\out\scenario.json"))["attack_steps"]
for name, info in steps.items(): print(name, info["first_seen"][11:16], info["techniques"])

```

**What you should see.**

```text
A01-phish 09:12 ['T1566.001']
A02-open 09:31 ['T1204.002']
A03-macro 09:31 ['T1059.001', 'T1059.003']
A04-stager 09:31 ['T1105']
A05-persist 09:31 ['T1053.005', 'T1547.001']
A06-implant 09:32 ['T1204.002']
A07-c2 09:32 ['T1071.001']
A08-discovery 10:02 ['T1016', 'T1033', 'T1069.002', 'T1135', 'T1482']
A09-uac-bypass 10:10 ['T1548.002']
A10-defense-evasion 10:11 ['T1685']
A11-cred-dump 10:15 ['T1003.001', 'T1070.004']
A12-exfil-dump 10:16 ['T1041']
A13-lateral 10:36 ['T1021.002', 'T1078.002', 'T1105', 'T1569.002', 'T1570']
A14-backdoor 10:52 ['T1098', 'T1136.002']
A15-staging 11:05 ['T1560.001']
A16-dns-exfil 11:18 ['T1048.003']
A17-log-clear 11:55 ['T1685.005']
A18-backdoor-use 13:15 ['T1078.002']
B00-scan 01:10 ['T1595.002']
B01-bruteforce 02:00 ['T1110.001']
B02-valid-account 02:06 ['T1078.003']
B03-webshell 02:08 ['T1505.003']
B04-webshell-use 02:15 ['T1505.003']
C01-spray 05:00 ['T1110.003']
C02-spray-success 05:02 ['T1078.004']
```

**What just happened.** The ground truth, with the tactics added:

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

Commonly missed: **T1059.003** (the `cmd.exe /c` before PowerShell), **T1070.004** (deleting
`lsass.dmp`), **T1570** (copying the tool to `C:\Users\Public` before using it) and **T1078.002** for the
*stolen* m.reyes account: "Valid Accounts" applies to any real credential the attacker uses, not only to
the new `svc_bkp`. (`A10-defense-evasion` is just the step's name; its technique is already the v20 one.)

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `New-Item -ItemType Directory -Force C:\Users\omara\lab-work` | Create the work folder (no error if it exists). |
| `code C:\Users\omara\lab-work\attack-mapping.md` | Create your notes file outside the repo. |
| `json.load(open(r"data\out\scenario.json"))` | Read the scenario's ground truth (spoilers). Python must run in `C:\Users\omara\soc-lab` for this relative path. |
| `["attack_steps"]` | The part listing each attack step. |
| `steps.items()` | Each step name with its details. |
| `info["first_seen"][11:16]` | Characters 11-15 of the timestamp: the `HH:MM`. |
| `info["techniques"]` | The technique IDs of that step. |

**How this leads to the next step.** You know which techniques were *used*. Which of them do the lab's
detections *cover*?

---

### Step 4 - Build the coverage layers and load them into the Navigator

**The idea.** `.\lab attack` reads the ATT&CK tags of every lab detection (Sigma, Sentinel analytics,
Suricata, Zeek, Wazuh and YARA rules) and the scenario's techniques, and writes Navigator layers: a
**coverage** layer (scored by number of detections), a **scenario** layer, and a **gaps** layer
(scenario techniques, red where nothing detects them).

**What we're going to do.** Generate the layers, load them into the ATT&CK Navigator, and read the three
numbers.

**Do it.** In PowerShell, in `C:\Users\omara\soc-lab`:

```powershell
.\lab attack
```

Then in your browser:

1. Open https://mitre-attack.github.io/attack-navigator/
2. Click **Open Existing Layer** → **Upload from local**, and choose
   `C:\Users\omara\soc-lab\docs\attack\coverage.json`.
3. Open a new tab in the Navigator (the **+** next to the layer tab) and repeat with
   `C:\Users\omara\soc-lab\docs\attack\gaps.json`.

If the Navigator shows a message about the layer's ATT&CK version, accept it and continue.

**What you should see.**

```text
ATT&CK: 30 techniques covered; scenario uses 33; gaps: ['T1016', 'T1033', 'T1059.003', 'T1070.004', 'T1078.002', 'T1135', 'T1570']
Wrote C:\Users\omara\soc-lab\docs\attack\coverage.json, scenario.json, gaps.json, coverage.md
```

If you kept and merged the two Sigma rules from lesson 09, the line reads
`34 techniques covered; scenario uses 33; gaps: ['T1059.003', 'T1070.004', 'T1078.002']` instead
(with only the discovery rule: 33 covered and 4 gaps).

`git status --short` may now list the four files in `docs\attack` as modified: they were regenerated
from the current rules, which is expected.

**What just happened.** **30** techniques are covered by at least one lab detection, the attackers used
**33**, and **7** of the used ones have no detection. In the Navigator, `coverage.json` colours techniques
by number of detections (darker green = more), and `gaps.json` shows only the 33 scenario techniques,
with the 7 uncovered ones red. Hover a cell to see which detections cover it (the layer's comment).

Remember: coverage is not protection. One weak rule turns a cell green. The map shows where you are
**blind**, not how good you are.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `.\lab attack` | Collect ATT&CK tags from all detections and the scenario; write the layers and `coverage.md`. |
| `docs\attack\coverage.json` | Layer: every technique a lab detection is tagged with, score = number of detections. |
| `docs\attack\scenario.json` | Layer: the techniques the attackers used. |
| `docs\attack\gaps.json` | Layer: the scenario techniques, scored by coverage, red when 0. |
| `docs\attack\coverage.md` | The same as a table per tactic, readable in VS Code or on GitHub. |
| **Open Existing Layer → Upload from local** | The Navigator's way to load a layer file from your PC. Nothing is uploaded to a server; it runs in the browser. |

**How this leads to the next step.** Seven red cells. For each, which log in this lab could see it?

---

### Step 5 - Read the gaps: which log source could see each one?

**The idea.** A gap is not "impossible to detect". Usually the evidence is already in a log nobody wrote
a rule for. For each gap, name the log source, then prove the evidence is there with one query.

**What we're going to do.** List the gaps from `coverage.md`, name a log source for each, and look at the
evidence for three of them.

**Do it.** In PowerShell, in `C:\Users\omara\soc-lab`:

```powershell
Select-String -Path docs\attack\coverage.md -Pattern "\*\*GAP\*\*"
```

Then three evidence checks. In the Splunk search bar (All time), T1059.003, `cmd.exe` with an unusual
parent:

```spl
index=sysmon EventID=1 Image="*\\cmd.exe" NOT ParentImage="*\\explorer.exe"
| stats count by ParentImage
```
<!-- expect: EXCEL.EXE; msteamsupd.exe; PSEXESVC.exe -->

T1070.004, the deleted LSASS dump:

```spl
index=sysmon EventID=1 CommandLine="*lsass.dmp*"
| table _time Computer CommandLine
```
<!-- expect: lsass.dmp; cmd.exe /c del; WS-FIN-07.meridian.local -->

T1078.002, the two domain accounts logging on *from* the patient-zero workstation, in the KQL console:

```kql
SecurityEvent
| where EventID == 4624 and TargetUserName in ("svc_bkp", "m.reyes") and WorkstationName == "WS-FIN-07"
| project TimeGenerated, TargetUserName, Computer, IpAddress, LogonType
```
<!-- expect: m.reyes; svc_bkp; SRV-FILE-01.meridian.local; DC01.meridian.local -->

**What you should see.** `Select-String` prints the 10 gap rows of `coverage.md` (trimmed on the right;
the same technique appears under each of its tactics, so T1078.002 shows up four times):

```text
docs\attack\coverage.md:17:| [T1078.002](https://attack.mitre.org/techniques/T1078/002/) Domain Accounts | A13-lateral, A18-backdoor-use | **GAP** |
docs\attack\coverage.md:28:| [T1059.003](https://attack.mitre.org/techniques/T1059/003/) Windows Command Shell | A03-macro | **GAP** |
docs\attack\coverage.md:37:| [T1078.002](https://attack.mitre.org/techniques/T1078/002/) Domain Accounts | A13-lateral, A18-backdoor-use | **GAP** |
docs\attack\coverage.md:50:| [T1078.002](https://attack.mitre.org/techniques/T1078/002/) Domain Accounts | A13-lateral, A18-backdoor-use | **GAP** |
docs\attack\coverage.md:63:| [T1070.004](https://attack.mitre.org/techniques/T1070/004/) File Deletion | A11-cred-dump | **GAP** |
docs\attack\coverage.md:64:| [T1078.002](https://attack.mitre.org/techniques/T1078/002/) Domain Accounts | A13-lateral, A18-backdoor-use | **GAP** |
docs\attack\coverage.md:87:| [T1016](https://attack.mitre.org/techniques/T1016/) System Network Configuration Discovery | A08-discovery | **GAP** |
docs\attack\coverage.md:89:| [T1033](https://attack.mitre.org/techniques/T1033/) System Owner/User Discovery | A08-discovery | **GAP** |
docs\attack\coverage.md:91:| [T1135](https://attack.mitre.org/techniques/T1135/) Network Share Discovery | A08-discovery | **GAP** |
docs\attack\coverage.md:99:| [T1570](https://attack.mitre.org/techniques/T1570/) Lateral Tool Transfer | A13-lateral | **GAP** |
```

The evidence:

```text
ParentImage                                                              count
-----------------------------------------------------------------------  -----
C:\Program Files\Microsoft Office\root\Office16\EXCEL.EXE                1
C:\Users\j.harlow\AppData\Roaming\Microsoft\Teams\update\msteamsupd.exe  7
C:\Windows\PSEXESVC.exe                                                  2
```

```text
_time                          Computer                  CommandLine
-----------------------------  ------------------------  ----------------------------------------------------------------------------------
2026-12-09T10:20:02.000+00:00  WS-FIN-07.meridian.local  C:\Windows\system32\cmd.exe /c del C:\Users\Public\lsass.dmp
2026-12-09T10:15:03.300+00:00  WS-FIN-07.meridian.local  rundll32.exe  C:\Windows\System32\comsvcs.dll, MiniDump 724 C:\Users\Public\lsass.dmp full
2026-12-09T10:15:03.000+00:00  WS-FIN-07.meridian.local  C:\Windows\system32\cmd.exe /c rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump 724 C:\Users\Public\lsass.dmp full
```

```text
TimeGenerated           TargetUserName  Computer                    IpAddress    LogonType
----------------------  --------------  --------------------------  -----------  ---------
2026-12-09T10:38:12.4Z  m.reyes         SRV-FILE-01.meridian.local  10.10.20.57  3
2026-12-09T13:15:02Z    svc_bkp         DC01.meridian.local         10.10.20.57  3
```

**What just happened.** The seven gaps and where this lab could see each one:

| Gap | Technique | Log source that sees it here |
|---|---|---|
| T1016 | System Network Configuration Discovery | Sysmon 1 / 4688 (`ipconfig /all`), DeviceProcessEvents |
| T1033 | System Owner/User Discovery | Sysmon 1 (`whoami /all`) |
| T1135 | Network Share Discovery | Sysmon 1 (`net view \\SRV-FILE-01`) |
| T1059.003 | Windows Command Shell | Sysmon 1: cmd.exe with an unusual parent (EXCEL.EXE, msteamsupd.exe, PSEXESVC.exe) |
| T1070.004 | File Deletion | Sysmon 1 (`cmd /c del ...lsass.dmp`); Sysmon EID 23/26 if enabled |
| T1570 | Lateral Tool Transfer | Sysmon 11 / DeviceFileEvents (`C:\Users\Public\pe.exe`); SMB in Zeek |
| T1078.002 | Domain Accounts | 4624 / DeviceLogonEvents (svc_bkp, m.reyes from WS-FIN-07) |

The three queries prove it: `cmd.exe` started by Excel, by the implant and by the PsExec service; the
`del` of `lsass.dmp` five minutes after the dump; and network logons (type 3) of m.reyes to SRV-FILE-01
and of svc_bkp to DC01, both from **10.10.20.57** (WS-FIN-07). Note: one of the two `PSEXESVC.exe`
children is legitimate (the IT admin's `cmd /c gpupdate /force` on WS-SALES-11 at 15:20), so a T1059.003
rule needs care.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `Select-String -Path docs\attack\coverage.md -Pattern "\*\*GAP\*\*"` | Find the lines with `**GAP**`; `\*` is a literal `*` in the pattern. |
| `Image="*\\cmd.exe" NOT ParentImage="*\\explorer.exe"` | cmd.exe not started from the desktop (Explorer is how people open it). |
| `\| stats count by ParentImage` | How many per parent. |
| `CommandLine="*lsass.dmp*"` | Any process whose command line mentions the dump file. |
| `EventID == 4624` | Windows "successful logon". |
| `TargetUserName in ("svc_bkp", "m.reyes")` | Either account. `in` is case-sensitive; `in~` would ignore case. |
| `WorkstationName == "WS-FIN-07"` | The logon came from the patient-zero workstation. |
| `LogonType` | 3 = network logon (SMB, PsExec), 2 = at the keyboard, 10 = RDP. |

**How this leads to the next step.** Seven gaps, limited time. Which first?

---

### Step 6 - Prioritise: which two gaps do you close this week?

**The idea.** Do not close gaps in list order. Weigh three things: **where in the kill chain** the
technique sits (later steps mean more damage already done), **how noisy** the data is (how often normal
users or admins do the same), and **what the attacker gained** with it.

**What we're going to do.** Check how close the discovery commands are to normal admin behaviour, then
pick two gaps and justify them.

**Do it.** In the Splunk search bar (All time):

```spl
index=sysmon EventID=1 Image IN ("*\\whoami.exe", "*\\ipconfig.exe", "*\\net.exe", "*\\nltest.exe", "*\\systeminfo.exe", "*\\netstat.exe")
| stats count by Computer User
```
<!-- expect: j.harlow; m.reyes; NT AUTHORITY; SYSTEM -->

**What you should see.**

```text
Computer                    User                 count
--------------------------  -------------------  -----
SRV-FILE-01.meridian.local  NT AUTHORITY\SYSTEM  2
WS-FIN-07.meridian.local    MERIDIAN\j.harlow    5
WS-IT-01.meridian.local     MERIDIAN\m.reyes     3
```

**What just happened.** The admin m.reyes runs the same tools as the attacker; in a real company with
hundreds of admins and scripts this is a constant stream. One defensible answer:

1. **T1078.002 (valid domain accounts).** The attacker kept access with a brand-new Domain Admin and a
   stolen admin password. Persistence that survives reimaging the first host is the most damaging thing
   in INC-A. And "a new account logs on within hours of being created" or "an admin logs on from a
   finance workstation" are rare events: low noise (step 8 builds it).
2. **T1570 / T1059.003.** An executable written to `C:\Users\Public` (the lesson 09 step 11 rule: 1 hit, zero
   noise) catches the lateral-movement staging *before* the second host falls.

Discovery (T1016/T1033/T1135) is noisier and close to admin behaviour, as the query shows. The lesson 09
`cmd /c` rule closes three of them at once with a trick that separates implant from human, and is worth
doing next.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `Image IN ("*\\whoami.exe", ...)` | Any of six discovery tools. |
| `\| stats count by Computer User` | Who ran them, where, how often. |
| `NT AUTHORITY\SYSTEM` | The local system account: on SRV-FILE-01 the attacker's `net.exe` ran as SYSTEM via PsExec. |

**How this leads to the next step.** Before writing new detections, check what you already get from
your products. Defender alerts carry ATT&CK IDs too.

---

### Step 7 - ATT&CK inside the SIEM: Defender alerts per technique

**The idea.** Sentinel's `SecurityAlert` table holds alerts from many products. Defender for Endpoint
(`ProviderName == "MDATP"`) writes its ATT&CK techniques into the `Techniques` column as a JSON list in
a string, like `["T1021.002", "T1569.002"]`. To count per technique, turn the string into a real list
and give each element its own row.

**What we're going to do.** Count Defender's alerts per ATT&CK technique.

**Do it.** In the KQL console:

```kql
SecurityAlert
| where ProviderName == "MDATP"
| extend Technique = todynamic(Techniques)
| mv-expand Technique
| summarize Alerts = count(), Names = make_set(AlertName) by Technique = tostring(Technique)
```
<!-- expect: T1003.001; T1685; T1685.005; T1569.002 -->

**What you should see.**

```text
Technique  Alerts  Names
---------  ------  ----------------------------------------------------------------
T1059.001  1       ["Suspicious PowerShell command line"]
T1027      1       ["Suspicious PowerShell command line"]
T1685      1       ["Attempt to turn off Microsoft Defender Antivirus protection"]
T1003.001  1       ["Possible credential dumping via comsvcs.dll"]
T1021.002  1       ["Suspicious service installation (PsExec)"]
T1569.002  1       ["Suspicious service installation (PsExec)"]
T1685.005  1       ["Event log was cleared"]
```

**What just happened.** `Techniques` is a JSON *string*, so `todynamic` parses it into a list and
`mv-expand` makes one row per technique. Defender alone produced alerts for **7** techniques. They come
from 5 of its 6 alerts; the sixth, "PUA: Bundled software detected (CouponFinder)", has an empty
technique list (`[]`), so `mv-expand` gives it no row.
Compare that with the **30** the whole lab covers: one product never covers everything.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `SecurityAlert` | Sentinel's table of alerts from all connected products. |
| `\| where ProviderName == "MDATP"` | Only Defender for Endpoint alerts. |
| `\| extend Technique = todynamic(Techniques)` | New column: the JSON text parsed into a list. |
| `\| mv-expand Technique` | One row per list element (an alert with 2 techniques becomes 2 rows). |
| `\| summarize Alerts = count(), Names = make_set(AlertName) by Technique = tostring(Technique)` | Per technique: number of alerts and their distinct names. |

**How this leads to the next step.** Neither Defender nor the lab covers T1078.002, your top priority.
Close it.

---

### Step 8 - Close T1078.002: a new account logging on to the DC

**The idea.** Start specific: find the exact event you want to catch. Then generalise: describe *why* it
is suspicious in a way that does not depend on this account name. Here: an account that was **created**
(event 4720) and then **logs on** (event 4624) within a day, from a workstation.

**What we're going to do.** Find svc_bkp's logon, then write the generic version with a join.

**Do it.** In the KQL console, the specific query:

```kql
SecurityEvent
| where EventID == 4624 and TargetUserName == "svc_bkp"
| project TimeGenerated, Computer, LogonType, IpAddress, WorkstationName, AuthenticationPackageName
```
<!-- expect: DC01.meridian.local; 10.10.20.57; WS-FIN-07; NTLM -->

Then the generic one:

```kql
let created = SecurityEvent | where EventID == 4720 | project Created = TimeGenerated, TargetUserName, CreatedBy = SubjectUserName;
SecurityEvent
| where EventID == 4624
| join kind=inner created on TargetUserName
| where TimeGenerated between (Created .. Created + 1d)
| project TimeGenerated, TargetUserName, CreatedBy, Computer, IpAddress, WorkstationName
```
<!-- expect: svc_bkp; m.reyes; WS-FIN-07 -->

**What you should see.**

```text
TimeGenerated         Computer             LogonType  IpAddress    WorkstationName  AuthenticationPackageName
--------------------  -------------------  ---------  -----------  ---------------  -------------------------
2026-12-09T13:15:02Z  DC01.meridian.local  3          10.10.20.57  WS-FIN-07        NTLM
```

```text
TimeGenerated         TargetUserName  CreatedBy  Computer             IpAddress    WorkstationName
--------------------  --------------  ---------  -------------------  -----------  ---------------
2026-12-09T13:15:02Z  svc_bkp         m.reyes    DC01.meridian.local  10.10.20.57  WS-FIN-07
```

**What just happened.** At **13:15:02** svc_bkp made a **network logon** (type 3, **NTLM**) to **DC01**
from **WS-FIN-07** (10.10.20.57), the patient-zero host, about two hours and twenty minutes after it was
created (10:52:31).
The generic query finds it without naming svc_bkp: it joins every account creation (4720) with every
logon (4624) of the same account within one day, and shows who created it (**m.reyes**, whose stolen
password the attacker used). In the scenario this returns exactly one row: no false positives.

To make it a production rule, add: alert when the first logon comes from a **workstation** rather than an
admin jump host, and tag it `attack.t1078.002`. The next `.\lab attack` would then turn the cell green.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `EventID == 4624 and TargetUserName == "svc_bkp"` | Successful logons of that account. |
| `AuthenticationPackageName` | NTLM or Kerberos. NTLM from a workstation to a DC is worth a second look. |
| `let created = ...;` | Store a sub-query under a name: every 4720 (account created) with its time and creator. |
| `project Created = TimeGenerated, TargetUserName, CreatedBy = SubjectUserName` | Keep three columns, two of them renamed. |
| `\| join kind=inner created on TargetUserName` | Keep logons whose account also appears in `created`, and add its columns. |
| `\| where TimeGenerated between (Created .. Created + 1d)` | The logon happened within one day after the creation. |
| `\| project ...` | The columns for the analyst. |

**How this leads to the next step.** That closes the module's loop: map, measure, prioritise, detect.
Lesson 12 automates what happens *after* an alert like this fires.

---

## What you learned

- Tactics are the *why*, techniques the *how*. pySigma uses ATT&CK **v20.1**: 15 tactics, no Defense
  Evasion; it became **Stealth** and **Defense Impairment** (T1562.001 → T1685, T1070.001 → T1685.005).
- Old IDs return `None` in current data; Wazuh's built-in rules still say "Defense Evasion". Always say
  which ATT&CK version you use.
- Mapping the scenario: commonly missed are T1059.003, T1070.004, T1570 and T1078.002 for stolen accounts.
- `.\lab attack` writes Navigator layers: 30 covered, 33 used, 7 gaps (T1016, T1033, T1059.003, T1070.004,
  T1078.002, T1135, T1570). Coverage shows blind spots, not quality.
- Prioritise by kill-chain position, noise and impact; check what your products already alert on
  (`SecurityAlert` + `mv-expand`).
- T1078.002 can be closed with a 4720 → 4624 join within one day.

## Practice on your own

**1. Which tactics does T1078.002 belong to in v20.1?** (Python.)

<details><summary>Answer</summary>

```python
m.mitre_attack_techniques_tactics_mapping["T1078.002"]
```

`['stealth', 'persistence', 'privilege-escalation', 'initial-access']`. That is why it appears four times
in `coverage.md` (once per tactic section) and why one detection for it fills four cells.
</details>

**2. How many techniques does the lab's coverage layer contain, and how many does the gaps layer?**
(Python, in `C:\Users\omara\soc-lab`.)

<details><summary>Answer</summary>

```python
import json
len(json.load(open(r"docs\attack\coverage.json"))["techniques"])
len(json.load(open(r"docs\attack\gaps.json"))["techniques"])
[t["techniqueID"] for t in json.load(open(r"docs\attack\gaps.json"))["techniques"] if t["score"] == 0]
```

30 and 33, and the seven IDs with score 0 are the gaps:
`['T1016', 'T1033', 'T1059.003', 'T1070.004', 'T1078.002', 'T1135', 'T1570']` (fewer if you merged the
lesson 09 rules and re-ran `.\lab attack`).
</details>

**3. Which Sentinel analytics alerts (not Defender) are in `SecurityAlert`, and how many?** (KQL.)

<details><summary>Answer</summary>

```kql
SecurityAlert
| summarize count() by ProviderName
```
<!-- expect: ASI Scheduled Alerts; MDATP; 26; 6 -->

26 from `ASI Scheduled Alerts` (Sentinel's scheduled analytics rules) and 6 from `MDATP` (Defender for
Endpoint).
</details>

**4. The stolen m.reyes account is also T1078.002. Write a KQL query that flags m.reyes logging on from
any workstation other than his own WS-IT-01.**

<details><summary>Answer</summary>

```kql
SecurityEvent
| where EventID == 4624 and TargetUserName == "m.reyes"
| where isnotempty(WorkstationName) and WorkstationName != "-" and WorkstationName != "WS-IT-01"
| project TimeGenerated, Computer, IpAddress, WorkstationName, LogonType
```
<!-- expect: WS-FIN-07; SRV-FILE-01.meridian.local; 10.10.20.57 -->

One row: 10:38:12, from WS-FIN-07 (10.10.20.57) to SRV-FILE-01, the PsExec lateral movement. Generic
version: build each admin's usual source workstations from 30 days of history and alert on a new one.
</details>

## Clean up

When you are done with this lesson, in PowerShell in `C:\Users\omara\soc-lab`:

```powershell
.\lab lesson stop 11
```

This stops the services this lesson started, resets the lesson state and frees the memory. Your data is
kept, so the next start is quick. `.\lab lesson stop 11 --wipe` also deletes the stored data, so the next
start rebuilds everything from scratch (slower). If `git status` lists `docs\attack` files you do not want
to keep, `git restore docs\attack` puts back the committed versions.

## Next lesson

[12 - SOAR playbooks](12-soar-playbooks.md)
