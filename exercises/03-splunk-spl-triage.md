# 03 · Splunk SPL: triage an endpoint alert to a full incident

## Goal
Start from one alert and, using only Splunk, reconstruct the whole intrusion on the Windows side:
initial access, execution, persistence, C2, privilege escalation, credential theft, lateral movement,
staging, exfiltration and cleanup. Learn the SPL commands you will use every day on the way.

## You will use
- Splunk Search & Reporting (http://localhost:8000, admin / SocLab!2026), time picker **All time**
- Macros: `` `sysmon` ``, `` `winsec` ``, `` `winsys` ``, `` `zeek(conn)` ``, `` `email` ``, `` `ti_match(field)` ``, `` `asset_enrich(field)` ``
- Lookups: `soclab_threat_intel`, `soclab_assets`, `soclab_identities`
- Commands: `search`, `table`, `stats`, `eval`, `where`, `sort`, `rex`, `streamstats`, `lookup`, subsearches
- Docs: [SPL search reference](https://docs.splunk.com/Documentation/Splunk/latest/SearchReference/WhatsInThisManual)

## Time
2-3 hours

## The alert
> **SOC Lab - Office Application Spawning a Shell or Script Host** · severity high · host WS-FIN-07
> ParentImage `...\Office16\EXCEL.EXE` → Image `C:\Windows\System32\cmd.exe`

Your job: decide whether it is real, scope it, and write the timeline.

## Background
- Splunk extracts the lab's JSON fields at search time (`KV_MODE = json` in
  `stacks/splunk/apps/soclab/default/props.conf`). Read the comment at the top of that file before task 1.
- A macro is saved SPL: `` `sysmon` `` expands to `index=sysmon sourcetype="sysmon:json"`. Press
  Ctrl+Shift+E in the search bar to see the expansion.
- To filter on a time of day without a date (the scenario day changes when you regenerate), use
  `| eval tod=strftime(_time, "%H:%M:%S") | where tod>="09:31:00" AND tod<="09:33:00"`.

## Tasks

1. **Know your tool (two gotchas).**
   a) Splunk ships a stanza `[source::WinEventLog...]` with `KV_MODE = none`. The lab's Windows events
   use sources like `WinEventLog:Security`. Explain why, without the override in the lab's props.conf,
   searches like `` `winsec` EventID=4720 `` would return nothing, even though `sysmon:json` has
   `KV_MODE = json`. Prove which value is active with a `| rest` search.
   b) Before running it, predict what
   `index=sysmon EventID=3 OR EventID=22 Computer="SRV-FILE-01*" | stats count by Computer EventID`
   returns. Then run it. What does it tell you about `OR` and the implicit `AND` in SPL?

2. **Is the alert real?** Show the cmd.exe event (time, user, full command line) and decode what it runs.
   Decide true or false positive and say why in two sentences.

3. **First two minutes.** Build one table of everything on WS-FIN-07 between 09:31:00 and 09:32:10 from
   Sysmon events 1, 11, 13 and 22, with columns `tod EventID Image what`, where `what` is whichever of
   `CommandLine`, `TargetFilename`, `TargetObject`, `QueryName` exists. Explain each row in a few words.
   <details><summary>Hint</summary>`eval what=coalesce(CommandLine, TargetFilename, TargetObject, QueryName)`</details>

4. **Where did the document come from?** Which file did Outlook save just before Excel opened? Find the
   email in `` `email` ``: sender, sender IP, subject, attachment SHA256, every recipient, and how many
   reached an inbox.
   <details><summary>Hint</summary>JSON arrays become field names ending in `{}`: `"AttachmentNames{}"`.</details>

5. **The payload.** Which domain/IP served the second stage? What file was dropped, where, and what is its
   SHA256? Is that hash known to the team's threat intel?
   <details><summary>Hint</summary>`` | `ti_match(QueryName)` `` and `| inputlookup soclab_threat_intel`</details>

6. **Persistence.** Find both persistence mechanisms (one registry, one scheduled task) and the Security
   event that confirms the task.

7. **C2.** Which process talks to which destination, how many times, from when to when? Using
   `streamstats`, compute the average interval and its standard deviation. What jitter does that imply?

8. **Hands on keyboard.** List, in order, every process the implant started. Map each to a MITRE ATT&CK
   technique ID.

9. **Getting SYSTEM-level power.** The implant later runs with **High** integrity. Show the registry
   events and the process chain that got it there. Which technique is this?

10. **Credentials.** What did the attacker dump, with which tool, from which PID, and where was the file
    written? What did they do to Microsoft Defender a few minutes before, and what large transfer
    happened right after? (Zeek `conn` has byte counts.)

11. **Lateral movement.** Which account, which tool (and what was it renamed to), from where, to where?
    Give four independent pieces of evidence from different event types. What is the worst thing in
    that command line?

12. **The file server, and the timeline.** On SRV-FILE-01, what happened between 10:38 and 11:56 UTC?
    (account changes on DC01, archive, exfiltration, cleanup). The Security log on SRV-FILE-01 was cleared
    - why can you still see its events? Finish with a timeline of 12+ key events: time (UTC), host,
    what happened, ATT&CK ID.

Done? Check your answers in [solutions/03-splunk-spl-triage.md](../solutions/03-splunk-spl-triage.md).

Next: [04 · KQL in Sentinel and Defender XDR](04-kql-sentinel-defender.md)
