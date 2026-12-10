# 02 · Windows telemetry: Sysmon and the Security log

## Goal
Know what Windows endpoint telemetry looks like before you hunt in it: which event IDs exist, which
fields matter, what normal looks like at Meridian Freight, and how to follow a process tree.

## You will use
- Splunk (http://localhost:8000, *All time*): `index=sysmon`, `index=wineventlog`, macros `` `sysmon` ``, `` `winsec` ``, `` `winsys` ``
- PowerShell or CyberChef (https://gchq.github.io/CyberChef/) for decoding
- Reference: [Sysmon event IDs](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon#events),
  [Windows security audit events](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/security-auditing-overview),
  [Logon types](https://learn.microsoft.com/en-us/windows-server/identity/securing-privileged-access/reference-tools-logon-types)

## Time
60-90 minutes

## Background
Two endpoint sources cover the Windows hosts:
- **Sysmon** (`index=sysmon`, sourcetype `sysmon:json`) - Microsoft's free system monitor. Rich process,
  network, file, registry and DNS events, with hashes and process GUIDs.
- **Windows event logs** (`index=wineventlog`) - the built-in Security log (logons, 4688 process creation,
  account changes), the System log (7045 service installs) and Defender's operational log.

The lab keeps native field names (`Image`, `CommandLine`, `ParentImage`, `TargetUserName`...), the same
names Sigma rules use. `EventCode` is an alias of `EventID`.

Every Sysmon process event has a `ProcessGuid` and a `ParentProcessGuid`. Process IDs get reused; GUIDs
do not, so GUIDs are the reliable way to stitch a process tree.

## Tasks

1. **Inventory the Sysmon events.** Which Sysmon event IDs exist in the lab, how many of each, and what
   does each ID mean? Deliverable: a table ID -> name -> count.

2. **Inventory the Windows logs.** Which event IDs exist in `index=wineventlog`, split by `source`?
   Explain in one line each: 4624, 4625, 4648, 4672, 4688, 4698, 4720, 4728, 1102, 5140, 7045, 5001.

3. **Baseline the hosts.** Which host starts the most processes? Which account starts the most
   processes overall, and why is it not a person?

4. **Office children.** List every process started by EXCEL.EXE, WINWORD.EXE or OUTLOOK.EXE. What is
   the normal child, and which child does not belong? Give its time, host and user.
   <details><summary>Hint</summary>The props in the lab app create `process_name` and
   `parent_process_name` for you.</details>

5. **Follow the tree with GUIDs.** Take the suspicious child from task 4. Using `ProcessGuid` and
   `ParentProcessGuid`, find its own child, and that child's children. Write the chain
   `parent > child > grandchild > ...` for the first three levels.
   <details><summary>Hint</summary>Copy the `ProcessGuid` of one event and search for it in
   `ParentProcessGuid`.</details>

6. **Sysmon 1 vs Security 4688.** Find the PowerShell process from task 5 in both Sysmon (EventID 1) and
   the Security log (4688). Which useful fields does Sysmon have that 4688 lacks? How does 4688 show the
   token elevation and integrity level?

7. **Encoded PowerShell is normal here (mostly).** Count every PowerShell run that uses `-enc` /
   `-EncodedCommand`, grouped by parent process and user. Decode one command from each group. Which is
   benign and which is not?
   <details><summary>Hint</summary>The `-enc` argument is base64 of **UTF-16LE** text. PowerShell:
   `[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('<b64>'))`. CyberChef:
   *From Base64* then *Decode text (UTF-16LE)*.</details>

8. **Logon types.** Count successful logons (4624) by `LogonType`. Which type appears only once? Who
   logged on, to which host, from where - and why could that single logon matter later?

9. **Run keys.** List every registry write (Sysmon 13) under `\CurrentVersion\Run\`. Which entries are
   normal, and which one would you escalate? Justify it in one sentence.

10. **DNS volume.** For Sysmon DNS events (22), show queries and distinct names per host. One host stands
    out. Which, and what is strange about its numbers?

Done? Check your answers in [solutions/02-windows-telemetry-sysmon.md](../solutions/02-windows-telemetry-sysmon.md).

Next: [03 · Splunk SPL triage](03-splunk-spl-triage.md)
