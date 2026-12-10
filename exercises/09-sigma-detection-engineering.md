# 09 · Sigma: write a detection once, run it in Splunk and Sentinel

## Goal
Read, convert, tune and test Sigma rules like a detection engineer: one YAML rule becomes SPL and KQL,
every conversion is checked against real data, and you close an ATT&CK coverage gap with a rule of your own.

## You will use
- `detections/sigma/**.yml`, `detections/generated/{splunk,kql}/`, `tests/expectations.yml`
- `lab sigma check | convert | test`, `lab spl "..."`, `lab kql "..."`, the KQL console (http://localhost:5000/kql - SOAR container, `lab up soar` if stopped)
- `labctl/sigma.py` (log source → index/table mapping)
- Docs: [Sigma specification](https://sigmahq.io/docs/basics/rules.html), [modifiers](https://sigmahq.io/docs/basics/modifiers.html), [correlation rules](https://sigmahq.io/docs/meta/correlations.html), [pySigma](https://sigmahq-pysigma.readthedocs.io/)

## Time
2-3 hours

## Background
- A Sigma rule has a **logsource** (what kind of log) and a **detection** (named selections + a condition).
  Field names follow Sysmon/Windows naming (`Image`, `CommandLine`, `ParentImage`...).
- **Backends** turn rules into a query language; **pipelines** rename fields and pick tables. The lab uses
  the Splunk backend (Sysmon field names kept) and the Kusto backend with the `microsoft_xdr` pipeline
  (`Image` → `FolderPath` in `DeviceProcessEvents`, and so on).
- `tests/expectations.yml` stores how many hits each rule must return on the scenario, per engine.
  `lab sigma test` (and CI) fails if a number changes.

## Tasks

1. **Read a rule.** Open `windows/process_creation/proc_creation_win_office_spawns_shell.yml`. What does
   `all of selection_*` mean? Rewrite the condition without the wildcard.

2. **Lint and convert.** Run `lab sigma check` and `lab sigma convert`. Compare the generated SPL and KQL
   for `proc_creation_win_renamed_psexec`. Which field did the pipeline rename, and to what?

3. **Where does each rule run?** From the table at the top of `labctl/sigma.py`, say which KQL table or
   function the `process_access` and `dns_query` rules use, and why they cannot use the Defender pipeline.

4. **Tune a noisy rule.** `proc_creation_win_powershell_encoded_command.yml` has a `filter_optional_sccm`.
   Without changing files, write SPL that shows how many hits the rule would have *without* the filter,
   grouped by parent process. Is the filter safe? What could an attacker do to abuse it?

5. **A pipeline quirk.** `tests/expectations.yml` says the UAC-bypass rule returns 2 hits in Splunk but 3 in
   KQL. Find the extra KQL row, explain why the `microsoft_xdr` pipeline returns it, and fix the KQL.

6. **Correlation rules.** Explain `linux/lnx_sshd_bruteforce_correlation.yml` and the building-block rule it
   references. Run its generated SPL. Why does it return two rows for one attack?

7. **Run the test.** Run `lab sigma test`. Then (on a branch) change a value in one rule so it matches
   nothing and run it again. What does a failing line look like, and why is that useful in CI?

8. **Close a gap.** `docs/attack/coverage.md` lists scenario techniques with no detection, including
   T1033 (System Owner/User Discovery), T1016 (System Network Configuration) and T1135 (Network Share
   Discovery). Write one Sigma rule that catches the attacker's discovery commands on WS-FIN-07 but **not**
   the IT admin's similar commands on WS-IT-01. Convert it, check the hit count on both engines, and add the
   expectations line.
   <details><summary>Hint</summary>Compare the parent process command line of the attacker's whoami with the admin's. How did each <code>cmd.exe</code> start?</details>

9. **Close another gap (bonus).** Write a `file_event` rule for T1570 (Lateral Tool Transfer): an executable
   or script written to `C:\Users\Public\`.

Done? Check your answers in [solutions/09-sigma-detection-engineering.md](../solutions/09-sigma-detection-engineering.md)

Next: [10 · YARA](10-yara.md)
