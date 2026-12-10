# Lesson 09 - Sigma: write a detection once, run it in Splunk and Sentinel

Every SIEM has its own query language. A SOC that runs Splunk *and* Sentinel would have to write every
detection twice, and keep both copies in step. **Sigma** solves that: you write the detection once, in
a neutral YAML format, and a converter turns it into SPL and KQL. In this lesson you read, convert,
tune and test Sigma rules like a detection engineer, and close two ATT&CK coverage gaps with rules of
your own.

## What you'll learn

- Read every line of a Sigma rule: log source, selections, modifiers and the condition
- Convert rules to SPL and KQL, and see how a **pipeline** renames fields and picks tables
- Measure a rule's noise before changing a filter, and judge whether the filter is safe
- Spot and fix a conversion quirk where KQL returns more rows than SPL
- Use `.\lab sigma test` and `tests\expectations.yml` to catch broken rules before they ship
- Write, convert and test two new rules that close ATT&CK gaps

## Tools

- PowerShell in `C:\Users\omara\soc-lab`: `.\lab sigma check | convert | test`, `git`, `code`
- VS Code (every `.yml` rule is edited here, never in PowerShell)
- Splunk Search & Reporting http://localhost:8000 (`admin` / `SocLab!2026`), time picker **All time**
- KQL console http://localhost:5000/kql (paste the query, press Ctrl+Enter)
- Docs: [Sigma rules](https://sigmahq.io/docs/basics/rules.html), [modifiers](https://sigmahq.io/docs/basics/modifiers.html), [correlation rules](https://sigmahq.io/docs/meta/correlations.html)

## Time

2-3 hours

## Before you start

1. Open PowerShell, go to the lab folder and start the lesson:

   ```powershell
   cd C:\Users\omara\soc-lab
   .\lab lesson start 09
   ```

   `.\lab lesson start 09` starts only the services this lesson needs (Splunk, the Kusto engine for KQL,
   and the SOAR container that hosts the KQL console) and stops the others to save memory. It makes sure
   the scenario data is loaded and prints **Ready** with the URLs. Wait for **Ready**.

2. Check what is running, still in PowerShell in `C:\Users\omara\soc-lab`:

   ```powershell
   .\lab status
   ```

   You want `soclab-splunk`, `soclab-kusto` and `soclab-soar` with `Up` next to them.

3. Check that your working copy has no leftover changes:

   ```powershell
   git status --short
   ```

   No output means clean. If files are listed (for example from lesson 01), deal with them first
   (`git restore` followed by the path it lists, for example
   `git restore detections\sigma\windows\process_creation\proc_creation_win_powershell_encoded_command.yml`,
   or commit them on a branch).

4. **Where things are typed.** A Sigma rule is a YAML *file*. A line such as
   `condition: all of selection_*` is part of that file: you read it and edit it in **VS Code**. If you
   type it into PowerShell you get `The term 'condition:' is not recognized as a name of a cmdlet`. That
   message always means "this was file content, not a command". Commands starting with `.\lab`, `git` or
   `code` go into **PowerShell**. SPL goes into the **Splunk search bar**, KQL into the **KQL console**.

## New words

| Word | Meaning |
|---|---|
| **Sigma rule** | A detection written in YAML that does not belong to any one SIEM. |
| **logsource** | The kind of log a rule reads, for example `category: process_creation`, `product: windows`. |
| **Selection** | A named block of field conditions inside `detection:`. Fields in one block are ANDed. |
| **Filter** | A selection that is subtracted (`and not ...`) to remove known-good events. |
| **Condition** | The line that combines the named blocks: `all of selection_*`, `selection and not filter`. |
| **Modifier** | A suffix on a field name that changes the comparison: `\|endswith`, `\|contains`, `\|startswith`. |
| **Backend** | The converter for one query language (the Splunk backend, the Kusto backend). |
| **Pipeline** | Rules applied during conversion: rename fields, choose the table (`microsoft_xdr` maps Sysmon names to Defender tables). |
| **Correlation rule** | A Sigma rule that counts or links the hits of other rules (for example "20 failures in 5 minutes"). |
| **Building block** | A rule that only exists to feed a correlation rule; it does not alert on its own. |
| **Expectation** | The number of hits a rule must return on the scenario, stored in `tests\expectations.yml`. |
| **Coverage gap** | An ATT&CK technique the attacker used that no detection covers. |

---

### Step 1 - Read a Sigma rule line by line

**The idea.** A Sigma rule says *what to look at* (`logsource`) and *what to look for* (`detection`).
The detection has named blocks of conditions, and one `condition:` line that combines them. Inside one
block, different fields must all match (AND). A list of values for one field means any of them (OR).

**What we're going to do.** Open the "Office spawns a shell" rule, read every line, and run the SPL it
becomes.

**Do it.** In PowerShell, in `C:\Users\omara\soc-lab`:

```powershell
code detections\sigma\windows\process_creation\proc_creation_win_office_spawns_shell.yml
```

VS Code shows (read only, do not change it yet):

```yaml
title: Office Application Spawning a Shell or Script Host
id: 51dcc421-7fa3-53a6-96b5-39e756df636a
status: test
description: An Office application started a command shell, PowerShell or a script host - typical of a malicious macro.
tags: [attack.execution, attack.t1204.002, attack.initial-access, attack.t1566.001]
logsource: {category: process_creation, product: windows}
detection:
  selection_parent:
    ParentImage|endswith: ['\EXCEL.EXE', '\WINWORD.EXE', '\POWERPNT.EXE', '\OUTLOOK.EXE', '\MSACCESS.EXE']
  selection_child:
    Image|endswith: ['\cmd.exe', '\powershell.exe', '\pwsh.exe', '\wscript.exe', '\cscript.exe', '\mshta.exe', '\rundll32.exe', '\regsvr32.exe']
  condition: all of selection_*
falsepositives: [Line-of-business add-ins that call scripts (baseline them by parent command line)]
level: high
author: SOC Lab
date: 2026-12-10
references:
  - https://attack.mitre.org/
```

Then, in the Splunk search bar (time picker **All time**), run the SPL this rule converts to, with a
`table` added so you can read the hit:

```spl
index=sysmon EventID=1 ParentImage IN ("*\\EXCEL.EXE", "*\\WINWORD.EXE", "*\\POWERPNT.EXE", "*\\OUTLOOK.EXE", "*\\MSACCESS.EXE") Image IN ("*\\cmd.exe", "*\\powershell.exe", "*\\pwsh.exe", "*\\wscript.exe", "*\\cscript.exe", "*\\mshta.exe", "*\\rundll32.exe", "*\\regsvr32.exe")
| table _time Computer ParentImage Image
```
<!-- expect: WS-FIN-07.meridian.local; EXCEL.EXE; cmd.exe -->

**What you should see.**

```text
_time                          Computer                  ParentImage                                                Image
-----------------------------  ------------------------  ---------------------------------------------------------  ---------------------------
2026-12-09T09:31:40.000+00:00  WS-FIN-07.meridian.local  C:\Program Files\Microsoft Office\root\Office16\EXCEL.EXE  C:\Windows\System32\cmd.exe
```

**What just happened.** `all of selection_*` means "every block whose name starts with `selection_` must
match". Here that is `selection_parent` **and** `selection_child`. Written without the wildcard, the same
condition is:

```yaml
  condition: selection_parent and selection_child
```

Both lines produce exactly the same SPL and KQL. The wildcard form is preferred because adding a third
`selection_...` block later needs no change to the condition. The rule found one event: the phishing
macro, EXCEL.EXE starting cmd.exe on WS-FIN-07 at 09:31:40.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `title`, `id`, `status`, `description` | Name, unique ID (a UUID), maturity (`test`), human explanation. |
| `tags: [attack.execution, attack.t1204.002, ...]` | ATT&CK tactics and techniques. Lesson 11 builds coverage maps from these. |
| `logsource: {category: process_creation, product: windows}` | "Windows process-creation events". The lab maps this to Sysmon EID 1 / `DeviceProcessEvents` (step 3). |
| `detection:` | Starts the detection logic. |
| `selection_parent:` | A named block. The name is free text; the `selection_` prefix is a convention. |
| `ParentImage\|endswith: [...]` | Field `ParentImage`, modifier `endswith`: the path ends with any value in the list (OR). |
| `'\EXCEL.EXE'` | The backslash makes sure the *file name* is `EXCEL.EXE`, not just "ends in excel.exe". |
| `selection_child:` / `Image\|endswith:` | The new process must be a shell or script host. |
| `condition: all of selection_*` | Combine: all blocks named `selection_...` must match (AND). |
| `falsepositives`, `level` | Known good causes; severity (`high`). |
| `ParentImage IN ("*\\EXCEL.EXE", ...)` (SPL) | `endswith` became a leading `*` wildcard; in SPL strings `\\` is one backslash. |
| `\| table _time Computer ParentImage Image` | Added by us to show readable columns. |

**How this leads to the next step.** You ran SPL that we typed for you. The lab can produce the SPL and
KQL from *every* rule itself, and check the rules for mistakes first.

---

### Step 2 - Lint and convert, then compare SPL with KQL

**The idea.** **Linting** checks rules for errors (bad YAML, unknown modifiers, invalid ATT&CK tags)
before anything runs. **Converting** turns each rule into SPL (Splunk backend, Sysmon field names kept)
and KQL (Kusto backend + the `microsoft_xdr` pipeline, which renames Sysmon fields to Defender XDR
columns and picks the Defender table).

**What we're going to do.** Lint and convert all rules, then compare the SPL and KQL of the "Renamed
PsExec" rule, and run the KQL.

**Do it.** In PowerShell, in `C:\Users\omara\soc-lab`:

```powershell
.\lab sigma check
.\lab sigma convert
git status --short
Get-Content detections\generated\splunk\proc_creation_win_renamed_psexec.spl
Get-Content detections\generated\kql\proc_creation_win_renamed_psexec.kql
```

Then in the KQL console (http://localhost:5000/kql), paste the generated KQL plus one `project` line to
keep the output narrow, and press Ctrl+Enter:

```kql
DeviceProcessEvents
| where ProcessVersionInfoOriginalFileName =~ "psexec.c" and (not((FolderPath endswith "\\PsExec.exe" or FolderPath endswith "\\PsExec64.exe")))
| project Timestamp, DeviceName, FolderPath, ProcessCommandLine
```
<!-- expect: pe.exe; Summer2026! -->

**What you should see.** The lint summary, then 22 `ok` lines from the converter (trimmed), no changed
files, and the two generated queries:

````text
Parsing Sigma rules
Checking Sigma rules

=== Summary ===
Found 0 errors, 0 condition errors and 0 issues.
No rule errors found.
No condition errors found.
No validation issues found.
ok   lnx_sshd_failed_password                                SPL:yes KQL: -
ok   lnx_sshd_bruteforce_correlation                         SPL:yes KQL: -
...
ok   proc_creation_win_renamed_psexec                        SPL:yes KQL:yes
...
ok   win_system_psexec_service_install                       SPL:yes KQL:yes
Wrote 22 SPL and 18 KQL queries to C:\Users\omara\soc-lab\detections\generated
``` Sigma: Renamed PsExec Execution  (proc_creation_win_renamed_psexec.yml, id a12388ac-e042-5e18-8842-6b41d958becf) | ATT&CK: T1569.002, T1036.003, T1021.002  level: high ```
index=sysmon EventID=1 OriginalFileName="psexec.c" NOT (Image IN ("*\\PsExec.exe", "*\\PsExec64.exe"))
// Sigma: Renamed PsExec Execution  (proc_creation_win_renamed_psexec.yml, id a12388ac-e042-5e18-8842-6b41d958becf)
// ATT&CK: T1569.002, T1036.003, T1021.002  level: high
DeviceProcessEvents
| where ProcessVersionInfoOriginalFileName =~ "psexec.c" and (not((FolderPath endswith "\\PsExec.exe" or FolderPath endswith "\\PsExec64.exe")))
````

The KQL console:

```text
Timestamp             DeviceName                FolderPath              ProcessCommandLine
--------------------  ------------------------  ----------------------  ---------------------------------------------------------------------------------------
2026-12-09T10:38:12Z  ws-fin-07.meridian.local  C:\Users\Public\pe.exe  C:\Users\Public\pe.exe \\SRV-FILE-01 -accepteula -u MERIDIAN\m.reyes -p Summer2026! -s cmd.exe
```

**What just happened.** 0 lint issues. The converter wrote **22 SPL** files (every rule) and **18 KQL**
files (the 4 web and Linux rules have no Defender table, so they are Splunk only). `git status --short`
printed nothing: the generated files were already up to date.

The pipeline renamed two fields for KQL: `OriginalFileName` → **`ProcessVersionInfoOriginalFileName`**
and `Image` → **`FolderPath`**, and the table became `DeviceProcessEvents`. The Splunk side keeps
Sysmon's own names, because the lab loads Sysmon into Splunk with those names (`index=sysmon EventID=1`
was added in front by the lab's logsource mapping).

The one hit is `C:\Users\Public\pe.exe` on WS-FIN-07: a file whose built-in name says it is PsExec,
renamed to hide. Its command line contains the **plaintext password** `Summer2026!` of `m.reyes`: that
account's password must be reset. The IT admin's real `PsExec.exe` on WS-IT-01 at 15:20 is excluded by
`filter_main_real_name` (the name on disk is the real one).

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `.\lab sigma check` | Lint every rule in `detections\sigma` with `sigma check` (the same check CI runs). |
| `.\lab sigma convert` | Convert every rule; write `detections\generated\splunk\*.spl`, `...\kql\*.kql` and the Splunk alerts file. |
| `git status --short` | List changed files, one per line. Empty = nothing changed. |
| `Get-Content detections\generated\splunk\proc_creation_win_renamed_psexec.spl` | Print the generated SPL file (the `.kql` line does the same for KQL). |
| ```` ``` ... ``` ```` in the `.spl` file | A Splunk comment, holding the rule's title, file, ID and ATT&CK tags. |
| `// ...` in the `.kql` file | KQL comment lines with the same information. |
| `=~ "psexec.c"` | KQL: equal, ignoring upper/lower case. |
| `not((... endswith ... or ... endswith ...))` | The `filter_main_real_name` block, subtracted. |
| `\| project ...` | Added by us: keep only four columns. |

**How this leads to the next step.** `process_creation` went to `DeviceProcessEvents`. Where do the
other log sources go, and why do two of them not use the Defender pipeline at all?

---

### Step 3 - Where does each rule run?

**The idea.** The lab decides, per Sigma log source, which Splunk index and which KQL table a rule
queries. The `microsoft_xdr` pipeline only knows Defender's process, file, registry, network and
image-load tables. Defender has no 1:1 table for "process access" (Sysmon EID 10) or for Sysmon's DNS
events (EID 22), so those rules query the lab's **`Sysmon` parser function**, which keeps Sigma's own
field names (`TargetImage`, `GrantedAccess`). There, the plain Kusto backend works without renaming.

**What we're going to do.** Read the mapping table at the top of `labctl\sigma.py`, then run the LSASS
`process_access` rule's logic in KQL.

**Do it.** In PowerShell, in `C:\Users\omara\soc-lab`:

```powershell
Get-Content labctl\sigma.py -TotalCount 17
```

Then in the KQL console:

```kql
Sysmon
| where EventID == 10
| where TargetImage endswith "\\lsass.exe" and GrantedAccess in~ ("0x1FFFFF", "0x1010", "0x1410")
| project TimeGenerated, Computer, SourceImage, GrantedAccess
```
<!-- expect: rundll32.exe; 0x1FFFFF -->

**What you should see.**

```text
"""Sigma -> SPL and KQL, plus testing every converted query against the running engines.

Where each Sigma log source lands:

  Sigma logsource                    Splunk                                  KQL
  ---------------------------------  --------------------------------------  -------------------------------------
  windows / process_creation         index=sysmon EventID=1                  DeviceProcessEvents   (microsoft_xdr pipeline)
  windows / registry_set             index=sysmon EventID=13                 DeviceRegistryEvents  (microsoft_xdr pipeline)
  windows / file_event               index=sysmon EventID=11                 DeviceFileEvents      (microsoft_xdr pipeline)
  windows / network_connection       index=sysmon EventID=3                  DeviceNetworkEvents   (microsoft_xdr pipeline)
  windows / process_access           index=sysmon EventID=10                 Sysmon parser, EventID 10
  windows / dns_query                index=sysmon EventID=22                 Sysmon parser, EventID 22
  windows / security (service)       index=wineventlog WinEventLog:Security  SecurityEvent
  windows / system (service)         index=wineventlog WinEventLog:System    SystemEvents parser
  webserver                          index=web access_combined               (Splunk only)
  linux / sshd                       index=linux linux_secure                (Splunk only)
"""
```

```text
TimeGenerated           Computer                  SourceImage                       GrantedAccess
----------------------  ------------------------  --------------------------------  -------------
2026-12-09T10:15:03.6Z  WS-FIN-07.meridian.local  C:\Windows\System32\rundll32.exe  0x1FFFFF
```

**What just happened.** The table answers the question directly:

- `process_access` (the LSASS rule) → **`Sysmon` parser, `EventID == 10`**.
- `dns_query` (the DNS-tunnel rule) → **`Sysmon` parser, `EventID == 22`**.
- `service: security` → `SecurityEvent`; `service: system` → the `SystemEvents` parser.
- Web server and Linux SSH rules are Splunk only.

The KQL query found rundll32 opening LSASS with full access (`0x1FFFFF`) at 10:15:03: the credential
dump. Note the field names: `TargetImage` and `GrantedAccess` are Sysmon's names, used unchanged.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `Get-Content labctl\sigma.py -TotalCount 17` | Print only the first 17 lines of the file (the docstring with the table). |
| `Sysmon` | A KQL **function** (a saved query) that parses raw Sysmon events into columns. |
| `\| where EventID == 10` | Sysmon EID 10 = a process opened another process. |
| `TargetImage endswith "\\lsass.exe"` | The opened process is LSASS (it holds password hashes). |
| `GrantedAccess in~ ("0x1FFFFF", ...)` | The access rights asked for; `in~` = in the list, ignoring case. These values allow reading memory. |
| `\| project ...` | Show four columns. |

**How this leads to the next step.** A rule that runs in the right place can still be useless if it fires
all the time. The encoded-PowerShell rule has a filter that hides 144 events. Is that filter safe?

---

### Step 4 - Tune a noisy rule: measure first, then judge the filter

**The idea.** Before you trust (or remove) a filter, measure what it hides. Run the rule's logic
**without** the filter, group by the thing the filter is about (here the parent process), and look at
the numbers. You did a version of this in lesson 01, where removing the filter made the test say
`assert 145 == 1`: **145** was what the query returned, **1** was the number stored in
`tests\expectations.yml`. Now you do it without touching any file.

**What we're going to do.** Count the rule's hits without `filter_optional_sccm`, per parent process,
then decode the SCCM command and decide whether the filter is safe.

**Do it.** In the Splunk search bar (All time):

```spl
index=sysmon EventID=1 (Image="*\\powershell.exe" OR OriginalFileName="PowerShell.EXE") (CommandLine="* -enc *" OR CommandLine="* -EncodedCommand *" OR CommandLine="* -ec *")
| stats count by ParentImage
```
<!-- expect: CcmExec.exe; 144; cmd.exe -->

Then see which machines and which command the 144 are:

```spl
index=sysmon EventID=1 ParentImage="*\\CCM\\CcmExec.exe" Image="*\\powershell.exe"
| stats count by Computer
```
<!-- expect: WS-FIN-07.meridian.local; WS-IT-01.meridian.local; 24 -->

Finally, decode the SCCM command in PowerShell (the long string is copied from that command line's
`-EncodedCommand` argument):

```powershell
[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String("RwBlAHQALQBDAGkAbQBJAG4AcwB0AGEAbgBjAGUAIABXAGkAbgAzADIAXwBPAHAAZQByAGEAdABpAG4AZwBTAHkAcwB0AGUAbQAgAHwAIABTAGUAbABlAGMAdAAtAE8AYgBqAGUAYwB0ACAATABhAHMAdABCAG8AbwB0AFUAcABUAGkAbQBlACwAIABGAHIAZQBlAFAAaAB5AHMAaQBjAGEAbABNAGUAbQBvAHIAeQAgAHwAIABDAG8AbgB2AGUAcgB0AFQAbwAtAEoAcwBvAG4A"))
```

**What you should see.**

```text
ParentImage                  count
---------------------------  -----
C:\Windows\CCM\CcmExec.exe   144
C:\Windows\System32\cmd.exe  1
```

```text
Computer                    count
--------------------------  -----
WS-FIN-02.meridian.local    24
WS-FIN-04.meridian.local    24
WS-FIN-07.meridian.local    24
WS-HR-03.meridian.local     24
WS-IT-01.meridian.local     24
WS-SALES-11.meridian.local  24
```

```text
Get-CimInstance Win32_OperatingSystem | Select-Object LastBootUpTime, FreePhysicalMemory | ConvertTo-Json
```

**What just happened.** Without the filter the rule fires **145** times: **144** from
`C:\Windows\CCM\CcmExec.exe` (the SCCM client's hourly health check: 24 hours × 6 workstations) and **1**
from `cmd.exe` (the macro). A rule that fires 145 times a day for one real attack teaches analysts to
ignore it, so the filter is needed. The decoded command is harmless: it reads boot time and free memory.

**Is the filter safe?** Not completely. It trusts anything whose *parent path ends in*
`\CCM\CcmExec.exe`. An attacker with admin rights could create a folder named `CCM`, put a binary named
`CcmExec.exe` in it, and launch encoded PowerShell from there: the rule would stay silent. Tighter
options:

- match the **full** path `C:\Windows\CCM\CcmExec.exe` instead of `endswith`;
- also require the **known command line** (this exact encoded health-check script);
- alert on any **new** encoded payload from that parent (a different base64 string than the 144 known ones).

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `(Image="*\\powershell.exe" OR OriginalFileName="PowerShell.EXE")` | `selection_img`: either the path or the built-in name says PowerShell (a list of maps in Sigma = OR). |
| `(CommandLine="* -enc *" OR ...)` | `selection_cli`: any of the three spellings of `-EncodedCommand`. |
| (nothing for `filter_optional_sccm`) | We left the filter out on purpose. |
| `\| stats count by ParentImage` | One row per parent program, with the number of hits. |
| `\| stats count by Computer` | One row per workstation. |
| `[Convert]::FromBase64String("...")` | Turn the base64 text back into bytes. |
| `[Text.Encoding]::Unicode.GetString(...)` | PowerShell's `-EncodedCommand` is UTF-16 ("Unicode"); turn the bytes into text. |

**How this leads to the next step.** Here SPL and KQL agree (145 each without the filter, 1 each with
it). The UAC-bypass rule is different: `tests\expectations.yml` says 2 hits in Splunk but **3** in KQL.

---

### Step 5 - A pipeline quirk: why KQL finds 3 rows and Splunk 2

**The idea.** A Sigma log source has a meaning. `registry_set` means "a registry **value was set**". In
Splunk the lab maps it to `index=sysmon EventID=13`, and Sysmon EID 13 *is* "SetValue" (deletes are EID
12), so the meaning is kept. The `microsoft_xdr` pipeline maps it to the whole `DeviceRegistryEvents`
table, which holds sets **and** deletes, and adds no `ActionType` filter. Same rule, different meaning.

**What we're going to do.** Find the extra KQL row, compare with Splunk, and write the fixed KQL.

**Do it.** In the KQL console, the rule's logic with readable columns:

```kql
DeviceRegistryEvents
| where RegistryKey contains @"\ms-settings\Shell\Open\command"
| project Timestamp, ActionType, RegistryKey, RegistryValueName, RegistryValueData
```
<!-- expect: RegistryValueSet; RegistryKeyDeleted; DelegateExecute -->

In the Splunk search bar (All time), the Splunk version:

```spl
index=sysmon EventID=13 TargetObject="*\\ms-settings\\Shell\\Open\\command*"
| table _time EventType TargetObject Details
```
<!-- expect: SetValue; DelegateExecute -->

Back in the KQL console, the fixed query:

```kql
DeviceRegistryEvents
| where ActionType == "RegistryValueSet"
| where RegistryKey contains @"\ms-settings\Shell\Open\command"
| summarize Rows = count() by ActionType
```
<!-- expect: RegistryValueSet -->

**What you should see.** KQL, 3 rows (the key path is trimmed here):

```text
Timestamp               ActionType          RegistryKey                                       RegistryValueName  RegistryValueData
----------------------  ------------------  ------------------------------------------------  -----------------  ------------------------------------------------------------
2026-12-09T10:10:20Z    RegistryValueSet    HKEY_CURRENT_USER\S-1-5-21-...\ms-settings\...    (Default)          C:\Users\j.harlow\AppData\Roaming\Microsoft\Teams\update\msteamsupd.exe
2026-12-09T10:10:20.1Z  RegistryValueSet    HKEY_CURRENT_USER\S-1-5-21-...\ms-settings\...    DelegateExecute    (Empty)
2026-12-09T10:10:24Z    RegistryKeyDeleted  HKEY_CURRENT_USER\S-1-5-21-...\ms-settings\...
```

Splunk, 2 rows:

```text
_time                          EventType  TargetObject                                                Details
-----------------------------  ---------  ----------------------------------------------------------  -------------------------------------------------------
2026-12-09T10:10:20.100+00:00  SetValue   HKU\S-1-5-21-...-1104_Classes\ms-settings\Shell\Open\command\DelegateExecute  (Empty)
2026-12-09T10:10:20.000+00:00  SetValue   HKU\S-1-5-21-...-1104_Classes\ms-settings\Shell\Open\command\(Default)        C:\Users\j.harlow\AppData\Roaming\Microsoft\Teams\update\msteamsupd.exe
```

The fixed KQL:

```text
ActionType        Rows
----------------  ----
RegistryValueSet  2
```

**What just happened.** The third KQL row is `ActionType == "RegistryKeyDeleted"` at **10:10:24**: the
attacker cleaning up the hijack four seconds after using it. The `microsoft_xdr` pipeline only picked the
table and did not add an `ActionType` filter. Splunk is right only because the prefix `EventID=13`
(SetValue) already does the filtering. Adding `| where ActionType == "RegistryValueSet"` brings KQL to
the same 2 rows.

The long-term fix belongs in the conversion, not in a hand-edited query: add a pipeline step in
`labctl\sigma.py` that appends `ActionType == "RegistryValueSet"` for `registry_set`, then change the
expectation to `kusto: 2`. Detection lesson: the deletion is *also* interesting (anti-forensics), but it
belongs in its own rule, not hidden inside a "value set" rule.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `DeviceRegistryEvents` | Defender's registry table: sets, creates and deletes. |
| `RegistryKey contains @"\ms-settings\Shell\Open\command"` | The hijacked key. `@"..."` = a verbatim string: backslashes are literal. |
| `\| project ... ActionType ...` | Show what kind of registry action each row is. |
| `index=sysmon EventID=13` (SPL) | Sysmon "registry value set" events only. |
| `TargetObject="*\\ms-settings\\Shell\\Open\\command*"` | Same key, in Sysmon's field. |
| `\| where ActionType == "RegistryValueSet"` | The fix: only value-set actions, like Sysmon EID 13. |
| `\| summarize Rows = count() by ActionType` | Count rows per action type. |

**How this leads to the next step.** All rules so far look at one event. Sigma can also count events
across time, with a **correlation rule**.

---

### Step 6 - Correlation rules: count failures per source

**The idea.** One failed SSH password means nothing; 20 from the same IP in 5 minutes is a brute force.
Sigma splits this into two rules: a **building block** that matches one failure (too noisy to alert on
its own), and a **correlation rule** that counts the building block's hits per `src` in a time window.

**What we're going to do.** Read both rules, run the SPL the correlation converts to, and explain why
one attack gives two rows.

**Do it.** In PowerShell, in `C:\Users\omara\soc-lab`:

```powershell
code detections\sigma\linux\lnx_sshd_failed_password.yml
code detections\sigma\linux\lnx_sshd_bruteforce_correlation.yml
```

The two files, as VS Code shows them (trimmed to the important lines):

```yaml
# lnx_sshd_failed_password.yml (the building block)
title: SSH Failed Password
name: ssh_failed_password
logsource: {product: linux, service: sshd}
detection:
  keywords: ['Failed password']
  condition: keywords
level: low
```

```yaml
# lnx_sshd_bruteforce_correlation.yml
title: SSH Brute Force (20+ failures from one source in 5 minutes)
correlation:
  type: event_count
  rules: [ssh_failed_password]
  group-by: [src]
  timespan: 5m
  condition:
    gte: 20
level: high
```

In the Splunk search bar (All time), the converted correlation:

```spl
index=linux sourcetype=linux_secure "Failed password"
| bin _time span=5m
| stats count AS event_count by _time src
| search event_count >= 20
```
<!-- expect: 198.51.100.23; 317; 94 -->

**What you should see.**

```text
_time                          src            event_count
-----------------------------  -------------  -----------
2026-12-09T02:00:00.000+00:00  198.51.100.23  317
2026-12-09T02:05:00.000+00:00  198.51.100.23  94
```

**What just happened.** The building block has a `name:` (`ssh_failed_password`) so the correlation can
refer to it in `rules:`. The lab marks referenced rules as building blocks and creates no alert for them.
The correlation becomes `bin` + `stats` + `search` in SPL.

Two rows for **one** attack: the brute force ran from 02:00:13 to 02:06:28 and crosses the 02:05
boundary of the fixed 5-minute buckets, so it is counted as **317** failures in the 02:00 bucket and
**94** in the 02:05 bucket (317 + 94 = 411, the failures you saw in lesson 08). Fixed buckets split
attacks. Splunk's `streamstats time_window=5m` (a sliding window) avoids the split, at the cost of more
alert rows per attack.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `name: ssh_failed_password` | A name other rules can refer to. |
| `keywords: ['Failed password']` / `condition: keywords` | Match the raw text anywhere in the event. |
| `correlation: type: event_count` | Count events of the referenced rule(s). |
| `rules: [ssh_failed_password]` | Which rule's hits to count. |
| `group-by: [src]` | Count separately per source IP. |
| `timespan: 5m` | ...within 5 minutes... |
| `condition: gte: 20` | ...and fire when the count is greater than or equal to 20. |
| `\| bin _time span=5m` (SPL) | Round every event's time down to its 5-minute bucket. |
| `\| stats count AS event_count by _time src` | Count per bucket and source. |
| `\| search event_count >= 20` | Keep only buckets that reach the threshold. |

**How this leads to the next step.** You now understand single-event rules, filters, pipelines and
correlations. How do you make sure none of them silently breaks when someone edits a file?

---

### Step 7 - Run the tests, then break a rule on purpose

**The idea.** `tests\expectations.yml` stores how many hits each rule must return on the scenario, per
engine. `.\lab sigma test` converts every rule, runs it on Splunk and Kusto, and compares. CI runs the
same check. A typo that makes a rule blind turns into a red **FAIL** before it reaches `main`.

**What we're going to do.** Run the test on clean rules, then (on a throw-away branch) break the
`wevtutil` rule, see the failure, and undo everything.

**Do it.** In PowerShell, in `C:\Users\omara\soc-lab`:

```powershell
.\lab sigma test
```

Now make a throw-away branch and open the rule:

```powershell
git branch --show-current
git switch -c break-a-rule
code detections\sigma\windows\process_creation\proc_creation_win_wevtutil_clear_log.yml
```

In **VS Code**, on line 9, change `'\wevtutil.exe'` to `'\wevtutil2.exe'` so the line reads:

```yaml
    Image|endswith: '\wevtutil2.exe'
```

Save (Ctrl+S). Back in **PowerShell**, in `C:\Users\omara\soc-lab`:

```powershell
.\lab sigma test
git restore detections\sigma\windows\process_creation\proc_creation_win_wevtutil_clear_log.yml
git switch -
git branch -d break-a-rule
```

**What you should see.** The first run: 40 lines, all `PASS` (trimmed):

```text
PASS  splunk lnx_sshd_failed_password                                hits=437 expected=437
PASS  splunk lnx_sshd_bruteforce_correlation                         hits=2 expected=2
PASS  splunk webserver_nikto_scanner                                 hits=132 expected=132
...
PASS  splunk registry_set_win_uac_bypass_ms_settings                 hits=2 expected=2
PASS  kusto  registry_set_win_uac_bypass_ms_settings                 hits=3 expected=3
...
PASS  kusto  win_system_psexec_service_install                       hits=2 expected=2
```

`git branch --show-current` prints the branch you are on (remember it; `git switch -` brings you back
to it). After breaking the rule, the second run has two `FAIL` lines among the `PASS` lines:

```text
FAIL  splunk proc_creation_win_wevtutil_clear_log                    hits=0 expected=1
FAIL  kusto  proc_creation_win_wevtutil_clear_log                    hits=0 expected=1
```

**What just happened.** Each line is one rule on one engine: `hits` is what the query returned **now**,
`expected` is the number from `tests\expectations.yml`. 22 rules, 18 of them also on Kusto = 40 lines.
Notice the UAC rule from step 5: `expected=3` on Kusto, because the expectation records the quirk.

With `wevtutil2.exe` the rule matches nothing (`hits=0`) where it must find the log-clearing command
(`expected=1`). The command exits with an error code, which is what fails the CI job (lesson 14). A
typo in a detection is caught before it ships, not months later when an attack goes unnoticed. The
pytest version of the same check shows `assert 0 == 1`: again *actual* on the left, *expected* on the
right.

`git restore` threw your edit away, `git switch -` went back to your previous branch, and
`git branch -d` deleted the throw-away branch.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `.\lab sigma test` | Convert all rules (in memory), run each on Splunk and Kusto, compare with `tests\expectations.yml`. |
| `PASS/FAIL  engine  rule  hits=N expected=M` | Result, engine, rule file name, actual hits, expected hits. |
| `git switch -c break-a-rule` | Create a new branch called `break-a-rule` and switch to it. |
| `Image\|endswith: '\wevtutil2.exe'` (in the YAML file) | The deliberate typo: no process has that name. |
| `git restore detections\sigma\windows\process_creation\proc_creation_win_wevtutil_clear_log.yml` | Undo your uncommitted changes to that file. |
| `git switch -` | Switch back to the branch you were on before. |
| `git branch -d break-a-rule` | Delete the throw-away branch (`-d` refuses if it holds unmerged commits). |

**How this leads to the next step.** You can read, tune and test rules. Time to write one that closes a
real gap: the attacker's discovery commands are not detected at all.

---

### Step 8 - Close a gap, part 1: what separates the attacker from the admin?

**The idea.** `docs\attack\coverage.md` lists the scenario techniques with no detection, including
**T1033** (System Owner/User Discovery: `whoami`), **T1016** (System Network Configuration Discovery:
`ipconfig`) and **T1135** (Network Share Discovery: `net view`). The hard part: the IT admin runs the same
commands on WS-IT-01. A rule on `whoami.exe` alone would alert on the admin every day. Before writing
anything, find a field that differs between the two. Look at *how* each `cmd.exe` was started.

**What we're going to do.** Put the attacker's and the admin's `whoami` side by side, with the command
line of their parent process.

**Do it.** In the Splunk search bar (All time):

```spl
index=sysmon EventID=1 Image="*\\whoami.exe"
| table _time Computer ParentImage ParentCommandLine CommandLine
```
<!-- expect: cmd.exe /c whoami; WS-IT-01.meridian.local -->

**What you should see.**

```text
_time                          Computer                  ParentImage                  ParentCommandLine                            CommandLine
-----------------------------  ------------------------  ---------------------------  -------------------------------------------  ---------------
2026-12-09T10:02:10.200+00:00  WS-FIN-07.meridian.local  C:\Windows\System32\cmd.exe  C:\Windows\system32\cmd.exe /c whoami  /all  whoami  /all
2026-12-09T09:14:09.000+00:00  WS-IT-01.meridian.local   C:\Windows\System32\cmd.exe  "C:\Windows\System32\cmd.exe"                whoami  /groups
```

**What just happened.** Both `whoami` processes have `cmd.exe` as parent, so `ParentImage` does not help.
`ParentCommandLine` does. The attacker's implant ran `cmd.exe /c whoami /all`: `/c` means "run this one
command and exit", which is how programs and scripts shell out. The admin opened a cmd window and *typed*
`whoami /groups` into it, so his `cmd.exe` was started without `/c`. That difference is the detection.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `index=sysmon EventID=1` | Sysmon process creations. |
| `Image="*\\whoami.exe"` | Only `whoami.exe`. |
| `ParentImage` | The program that started `whoami` (both: cmd.exe). |
| `ParentCommandLine` | The full command line of that parent: the difference (`/c` or not). |

**How this leads to the next step.** You have a field and a value that separate attacker from admin.
Now write them down as a Sigma rule.

---

### Step 9 - Close a gap, part 2: write the rule, lint and convert it

**The idea.** A new rule goes into the right folder for its log source, on its own git branch. It must
pass the linter, and it is converted like every other rule. The `id` must be unique; for your own future
rules, make a fresh one in PowerShell with `[guid]::NewGuid()`.

**What we're going to do.** Create the rule file, lint it, and convert all rules again.

**Do it.** In PowerShell, in `C:\Users\omara\soc-lab`, make a branch and open a **new** file:

```powershell
git switch -c add-discovery-rule
code detections\sigma\windows\process_creation\proc_creation_win_discovery_via_cmd_c.yml
```

In **VS Code**, paste this whole block into the empty file and save (Ctrl+S):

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

Back in PowerShell, in `C:\Users\omara\soc-lab`:

```powershell
.\lab sigma check
.\lab sigma convert
```

**What you should see.** `git switch` prints `Switched to a new branch 'add-discovery-rule'`. Then the
linter and the converter (trimmed):

```text
=== Summary ===
Found 0 errors, 0 condition errors and 0 issues.
...
ok   proc_creation_win_discovery_via_cmd_c                   SPL:yes KQL:yes
...
Wrote 23 SPL and 19 KQL queries to C:\Users\omara\soc-lab\detections\generated
```

If `sigma check` reports an error instead, the message names the file and the problem (often the
indentation: every line under `detection:` needs its exact number of leading spaces). Fix it in VS Code,
save, run the check again.

**What just happened.** The rule passed the linter, including its ATT&CK tags (they exist in v20.1).
The converter now writes **23** SPL and **19** KQL files: one more of each, because a `process_creation`
rule gets both. It also added the rule as an alert to Splunk's `savedsearches.conf`.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `git switch -c add-discovery-rule` | A new branch for your rule, so `main` stays untouched until you are done. |
| `code detections\sigma\windows\process_creation\proc_creation_win_discovery_via_cmd_c.yml` | Opens an empty editor tab for a file that does not exist yet; it exists once you save it. |
| `id: 2f6f5a3c-...` | A unique ID (UUID). |
| `description: >` | YAML: the indented lines below form one long text. |
| `tags: [attack.discovery, attack.t1033, ...]` | Tactic plus the four techniques these commands belong to (T1069.002 = `net group`). |
| `selection_img: Image\|endswith: [...]` | The program is one of six discovery tools (OR). |
| `selection_parent: ParentImage\|endswith: '\cmd.exe'` | Started by cmd.exe... |
| `ParentCommandLine\|contains: ' /c '` | ...and cmd.exe was given `/c` (with spaces around it). Same block = AND. |
| `condition: all of selection_*` | Both blocks must match. |
| `.\lab sigma check` / `.\lab sigma convert` | Lint all rules / convert all rules and write the generated files. |

**How this leads to the next step.** The rule is valid. Is it *right*? Check its hits on both engines,
then pin the number down so nobody can break it unnoticed.

---

### Step 10 - Close a gap, part 3: check both engines and record the expectation

**The idea.** Never trust a new rule until you have looked at every hit yourself, on every engine. When
the hits are right, write their number into `tests\expectations.yml`. From then on, the tests guard the
rule: any change that alters the number fails.

**What we're going to do.** Run the test, look at the hits in Splunk and KQL, add the expectation line,
and test again.

**Do it.** In PowerShell, in `C:\Users\omara\soc-lab`:

```powershell
.\lab sigma test --engine both
```

Check the converted queries yourself. In the Splunk search bar (All time):

```spl
index=sysmon EventID=1 Image IN ("*\\whoami.exe", "*\\ipconfig.exe", "*\\net.exe", "*\\nltest.exe", "*\\systeminfo.exe", "*\\netstat.exe") ParentImage="*\\cmd.exe" ParentCommandLine="* /c *"
| table _time Computer CommandLine
```
<!-- expect: whoami  /all; ipconfig  /all; nltest  /dclist:meridian.local; WS-FIN-07.meridian.local -->

In the KQL console:

```kql
DeviceProcessEvents
| where (FolderPath endswith "\\whoami.exe" or FolderPath endswith "\\ipconfig.exe" or FolderPath endswith "\\net.exe" or FolderPath endswith "\\nltest.exe" or FolderPath endswith "\\systeminfo.exe" or FolderPath endswith "\\netstat.exe") and (InitiatingProcessFolderPath endswith "\\cmd.exe" and InitiatingProcessCommandLine contains " /c ")
| project Timestamp, DeviceName, ProcessCommandLine
```
<!-- expect: ws-fin-07.meridian.local; whoami  /all; net  view -->

Now record the expectation. In PowerShell, `code tests\expectations.yml`, and in **VS Code** add this
line at the end of the `sigma:` list (two spaces at the start, like the lines above it), then save:

```yaml
  proc_creation_win_discovery_via_cmd_c:          {splunk: 5, kusto: 5}   # attacker's 5 commands; IT admin's interactive ones excluded
```

Run `.\lab sigma test` once more in PowerShell.

**What you should see.** The first test run has two new lines among the PASS lines; `expected=None`
means "no expectation yet", which counts as PASS:

```text
PASS  splunk proc_creation_win_discovery_via_cmd_c                   hits=5 expected=None
PASS  kusto  proc_creation_win_discovery_via_cmd_c                   hits=5 expected=None
```

Splunk (KQL shows the same five commands, oldest first and with `DeviceName` in lower case):

```text
_time                          Computer                  CommandLine
-----------------------------  ------------------------  ----------------------------------
2026-12-09T10:03:43.048+00:00  WS-FIN-07.meridian.local  net  view \\SRV-FILE-01
2026-12-09T10:03:25.852+00:00  WS-FIN-07.meridian.local  ipconfig  /all
2026-12-09T10:02:56.427+00:00  WS-FIN-07.meridian.local  nltest  /dclist:meridian.local
2026-12-09T10:02:27.244+00:00  WS-FIN-07.meridian.local  net  group "Domain Admins" /domain
2026-12-09T10:02:10.200+00:00  WS-FIN-07.meridian.local  whoami  /all
```

After adding the expectation line, the last run shows:

```text
PASS  splunk proc_creation_win_discovery_via_cmd_c                   hits=5 expected=5
PASS  kusto  proc_creation_win_discovery_via_cmd_c                   hits=5 expected=5
```

**What just happened.** **5 hits on each engine, all on WS-FIN-07, none on WS-IT-01**: the five discovery
commands of attack step A08, and nothing from the admin. That is the number you wrote into
`tests\expectations.yml`. It came from looking at the hits, not from guessing.

Without the expectation line, `.\.venv\Scripts\python -m pytest tests\test_detections.py` would fail with
`AssertionError: add proc_creation_win_discovery_via_cmd_c to tests/expectations.yml`: every rule must
state its expected hits.

To finish the job, commit the rule, the generated files and the expectation **together** (lesson 01):
`git add -A`, then `git commit -m "Detect discovery commands run through cmd /c (T1033, T1016, T1135)"`.
In lesson 11, `.\lab attack` will then show T1016, T1033 and T1135 leaving the gap list.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `.\lab sigma test --engine both` | Same as plain `test` (both is the default); `--engine splunk` or `--engine kusto` tests one engine. |
| `hits=5 expected=None` | 5 hits now; no expectation recorded yet. |
| `ParentCommandLine="* /c *"` (SPL) | `\|contains` became `*` on both sides. |
| `InitiatingProcessCommandLine contains " /c "` (KQL) | The pipeline's name for `ParentCommandLine`. |
| `code tests\expectations.yml` | Open the expectations file. |
| `{splunk: 5, kusto: 5}` | The hit counts this rule must keep returning on the scenario. |
| `# ...` | A YAML comment: say *why* the number is what it is. |

**How this leads to the next step.** One rule closed three gaps. A smaller one, **T1570** (Lateral Tool
Transfer), is a good second exercise with a different log source.

---

### Step 11 - Close another gap: a tool dropped into `C:\Users\Public` (T1570)

**The idea.** Before PsExec could run as `pe.exe`, the attacker had to put it somewhere. Attackers love
`C:\Users\Public`: every user can write there. An executable or script appearing in that folder is rare
in normal life. Sysmon EID 11 (file created) and Defender's `DeviceFileEvents` record it; in Sigma that
is the `file_event` log source.

**What we're going to do.** Write a `file_event` rule, convert it, and check one hit per engine.

**Do it.** In PowerShell, in `C:\Users\omara\soc-lab` (still on your `add-discovery-rule` branch, or a
new one):

```powershell
New-Item -ItemType Directory -Force detections\sigma\windows\file_event
code detections\sigma\windows\file_event\file_event_win_exe_in_users_public.yml
```

The first line creates the folder `file_event` (it does not exist yet). In **VS Code**, paste this into
the new file and save (Ctrl+S):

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

In PowerShell: `.\lab sigma check`, then `.\lab sigma convert`. Then in the Splunk search bar (All time):

```spl
index=sysmon EventID=11 TargetFilename="C:\\Users\\Public\\*" TargetFilename IN ("*.exe", "*.dll", "*.ps1", "*.bat", "*.vbs")
| table _time Computer Image TargetFilename
```
<!-- expect: pe.exe; msteamsupd.exe -->

And in the KQL console:

```kql
DeviceFileEvents
| where FolderPath startswith "C:\\Users\\Public\\" and (FolderPath endswith ".exe" or FolderPath endswith ".dll" or FolderPath endswith ".ps1" or FolderPath endswith ".bat" or FolderPath endswith ".vbs")
| project Timestamp, DeviceName, FolderPath, InitiatingProcessFileName
```
<!-- expect: pe.exe; ws-fin-07.meridian.local -->

Add the expectation to `tests\expectations.yml` in VS Code, as in step 10, and run `.\lab sigma test`:

```yaml
  file_event_win_exe_in_users_public:             {splunk: 1, kusto: 1}   # pe.exe staged by the implant
```

**What you should see.** `sigma check` with 0 issues, `Wrote 24 SPL and 20 KQL queries ...`, and one hit
per engine:

```text
_time                          Computer                  Image                                                                    TargetFilename
-----------------------------  ------------------------  -----------------------------------------------------------------------  ----------------------
2026-12-09T10:36:50.000+00:00  WS-FIN-07.meridian.local  C:\Users\j.harlow\AppData\Roaming\Microsoft\Teams\update\msteamsupd.exe  C:\Users\Public\pe.exe
```

```text
Timestamp             DeviceName                FolderPath              InitiatingProcessFileName
--------------------  ------------------------  ----------------------  -------------------------
2026-12-09T10:36:50Z  ws-fin-07.meridian.local  C:\Users\Public\pe.exe  msteamsupd.exe
```

The test run then shows `hits=1 expected=1` for `file_event_win_exe_in_users_public` on both engines.

**What just happened.** One hit: `pe.exe` written at **10:36:50**, about 80 seconds before it ran as
renamed PsExec (step 2). The process that wrote it is the elevated implant **`msteamsupd.exe`**, which
links this event straight back to the C2. `lsass.dmp` in the same folder (the credential dump) does not
match the extension list; it has its own rule (the comsvcs dump). The pipeline mapped `TargetFilename`
to `FolderPath` in `DeviceFileEvents`.

Commit the rule, the generated files and the expectation together, like in step 10.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `New-Item -ItemType Directory -Force detections\sigma\windows\file_event` | Create the folder (and do nothing if it already exists). |
| `logsource: {category: file_event, product: windows}` | File-creation events: Sysmon EID 11 / `DeviceFileEvents`. |
| `TargetFilename\|startswith: 'C:\Users\Public\'` | The new file is directly or deeper inside `C:\Users\Public\`. |
| `TargetFilename\|endswith: [...]` | ...and has one of five executable or script extensions. Same block = AND. |
| `condition: selection` | Only one block, so the condition is just its name. |
| `tags: [..., attack.t1570, ..., attack.t1105]` | Lateral Tool Transfer, and Ingress Tool Transfer. |
| `TargetFilename="C:\\Users\\Public\\*"` (SPL) | `startswith` became a trailing `*`. |
| `FolderPath startswith "C:\\Users\\Public\\"` (KQL) | In `DeviceFileEvents`, `FolderPath` is the full path of the file. |
| `InitiatingProcessFileName` | The process that wrote the file. |

**How this leads to the next step.** You have written and tested two new detections. Lesson 11 shows
how they change the ATT&CK coverage map.

---

## What you learned

- A Sigma rule = `logsource` + named selections + one `condition`. Fields in a block are ANDed, list
  values are ORed, modifiers like `|endswith` change the comparison. Rules are edited in VS Code.
- `.\lab sigma check` lints, `.\lab sigma convert` writes 22 SPL + 18 KQL files. The `microsoft_xdr`
  pipeline renames fields (`Image` → `FolderPath`) and picks Defender tables; process-access and DNS rules
  use the `Sysmon` parser instead.
- Measure a filter before trusting or removing it: 144 SCCM runs vs. 1 attack. Filters on a path ending
  can be abused; tighten them.
- Pipelines can change a rule's meaning: `registry_set` in KQL also returned a key deletion (3 vs. 2).
- Correlation rules count building-block hits; fixed 5-minute buckets split one attack into two rows.
- `.\lab sigma test` compares `hits` (now) with `expected` (`tests\expectations.yml`); a broken rule
  shows `FAIL ... hits=0 expected=1`.
- New rules: find a real difference between attacker and admin, write the rule, lint, convert, check
  both engines, record the expectation, commit everything together.

## Practice on your own

**1. Rewrite the condition of the Renamed PsExec rule without the `1 of` wildcard.**

<details><summary>Answer</summary>

The rule has one filter block, `filter_main_real_name`, so in the YAML file the condition becomes:

```yaml
  condition: selection and not filter_main_real_name
```

`not 1 of filter_main_*` means "none of the blocks named `filter_main_...` matches". With only one such
block, that is the same as `not filter_main_real_name`. The converted SPL stays identical.
</details>

**2. Without changing any file, how many times would the "Office spawns a shell" rule fire if you
removed `\cmd.exe` from `selection_child`?** (Splunk.)

<details><summary>Answer</summary>

```spl
index=sysmon EventID=1 ParentImage IN ("*\\EXCEL.EXE", "*\\WINWORD.EXE", "*\\POWERPNT.EXE", "*\\OUTLOOK.EXE", "*\\MSACCESS.EXE") Image IN ("*\\powershell.exe", "*\\pwsh.exe", "*\\wscript.exe", "*\\cscript.exe", "*\\mshta.exe", "*\\rundll32.exe", "*\\regsvr32.exe")
| stats count
```
<!-- expect: 0 -->

0. The macro started `cmd.exe`, which then started PowerShell. Without `\cmd.exe` the rule would miss the
attack completely, and `.\lab sigma test` would show `hits=0 expected=1`.
</details>

**3. On SRV-FILE-01 (where the attacker landed with PsExec) the attacker also ran `net.exe`. Does your
step 9 rule see those runs?** (Splunk.)

<details><summary>Answer</summary>

```spl
index=sysmon EventID=1 Computer="SRV-FILE-01*" Image IN ("*\\whoami.exe", "*\\ipconfig.exe", "*\\net.exe", "*\\nltest.exe", "*\\systeminfo.exe", "*\\netstat.exe")
| table _time ParentImage ParentCommandLine CommandLine
```
<!-- expect: svc_bkp; Domain Admins -->

No. The two rows are `net user svc_bkp P@ssw0rd!2026 /add /domain` and
`net group "Domain Admins" svc_bkp /add /domain`, and their parent command line is plain `cmd.exe`: the
interactive shell PsExec opened, without `/c`. The rule does not see them. They are covered by other
rules (Domain User Created with net.exe, Member Added to a Privileged Group). A detection never has to
catch everything alone. (Note the backdoor account's password in clear text: reset it.)
</details>

## Clean up

When you are done with this lesson, in PowerShell in `C:\Users\omara\soc-lab`:

```powershell
.\lab lesson stop 09
```

This stops the services this lesson started, resets the lesson state and frees the memory. Your data is
kept, so the next start is quick. `.\lab lesson stop 09 --wipe` also deletes the stored data, so the next
start rebuilds everything from scratch (slower).

Your two new rules stay on the branch `add-discovery-rule` if you committed them. To go back to the
branch you came from: `git switch -`. Lesson 11 counts coverage gaps: with your rules merged it shows
fewer gaps than without them, and says so where it matters.

## Next lesson

[10 - YARA: identify the files the attackers used](10-yara.md)
