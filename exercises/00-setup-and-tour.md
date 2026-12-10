# 00 · Setup and lab tour

## Goal
Get every part of the lab running at least once, know where each tool lives, and understand the
company you are defending. No hunting yet - this is your first day at the SOC.

## You will use
- PowerShell in `C:\Users\omara\soc-lab` and the launcher `.\lab` (it runs `lab.cmd`)
- Docker Desktop
- Splunk Web http://localhost:8000 · SOAR + KQL console http://localhost:5000 · Wazuh dashboard https://localhost:8443

## Time
45-60 minutes

## Background

### How the lab is put together
Everything comes from one simulated day at **Meridian Freight**, a logistics company with an
office in London. All timestamps are **UTC**. The day is always "yesterday", so in every tool set the
time picker to **All time** or **Last 7 days**.

```
lab generate   ->  data/out/        one incident day as Sysmon, Windows, Linux, web, email,
                                     Entra ID, Defender XDR tables and a real network capture (pcap)
lab network    ->  data/out/network Zeek + Suricata run on the pcap (RITA too)
lab start X    ->  starts a stack in Docker and loads the data into it
```

`lab start splunk` and `lab start sentinel` (the Kusto engine behind Microsoft Sentinel and Defender
XDR advanced hunting) run `generate` and `network` for you the first time.

### One heavy stack at a time
Your laptop has 16 GB of RAM and Docker gets 10 GB of it. Rough memory use:

| Stack | RAM | What it gives you |
|---|---|---|
| Splunk | ~2.5 GB | SPL, dashboards, alerts |
| Kusto (Sentinel/Defender tables) | ~2 GB | KQL |
| Wazuh (manager + indexer + dashboard) | ~4 GB | HIDS rules, agents, active response |
| RITA (ClickHouse) | ~0.7 GB | beacon hunting |
| Ollama (AI) | ~1 GB RAM + GPU | local LLM |

Splunk and Kusto together are fine. Wazuh plus one other is fine. All three at once is not.

### Logins
| Tool | URL | User / password |
|---|---|---|
| Splunk | http://localhost:8000 | admin / SocLab!2026 |
| SOAR + KQL "Logs" console | http://localhost:5000 (always-on container `soclab-soar`; `.\lab up soar` if it is stopped) | - |
| Wazuh | https://localhost:8443 (accept the self-signed certificate) | admin / SecretPassword |
| Kusto REST endpoint | http://localhost:8080 (used by tools, not a web UI) | - |

### Scenario briefing (what you are defending)
| Host | IP | Role | Main user |
|---|---|---|---|
| DC01 | 10.10.10.10 | Domain controller and internal DNS | - |
| SRV-FILE-01 | 10.10.10.20 | File server (Finance share) | - |
| WS-FIN-07 | 10.10.20.57 | Workstation | j.harlow (Finance) |
| WS-FIN-02 | 10.10.20.52 | Workstation | p.nakamura (Finance) |
| WS-FIN-04 | 10.10.20.54 | Workstation | d.whitfield (Finance) |
| WS-HR-03 | 10.10.20.33 | Workstation | a.okafor (HR) |
| WS-SALES-11 | 10.10.20.71 | Workstation | t.brennan (Sales) |
| WS-IT-01 | 10.10.20.11 | Admin workstation | m.reyes (IT, domain admin) |
| WEB-01 | 10.10.30.5 | Public web server (Ubuntu, nginx) | - |

Domain: `meridian.local` (NetBIOS `MERIDIAN`). Email: `@meridianfreight.com`. The office reaches the
internet from 192.0.2.10. The company uses ConfigMgr (SCCM), Teams, OneDrive and Microsoft 365.
IT uses Sysinternals tools. Something bad happened yesterday - finding out what is the rest of the course.

## Tasks

1. **Health check.** Run `.\lab doctor`. Write down how much RAM Docker has, whether
   `vm.max_map_count` is OK for Wazuh, and any warnings.
   <details><summary>Hint</summary>If PowerShell says the command is not found, you are not in the
   `soc-lab` folder. Use `.\lab`, not `lab`.</details>

2. **What is running?** Run `.\lab status`. List the containers that are up and the URLs it prints.

3. **Splunk first look.** Run `.\lab start splunk` (it waits until the data is loaded), log in, open
   *Search & Reporting*, set the time picker to *All time*, and find how many events each lab index
   holds. Deliverable: a table index -> event count.
   <details><summary>Hint</summary>`tstats` counts indexed events very fast: `| tstats count where index=* by index`</details>

4. **KQL first look.** Run `.\lab start sentinel`, then open the console at http://localhost:5000/kql (the SOAR container is always on; `.\lab up soar` if stopped).
   Open http://localhost:5000/kql. Which tables exist, and which three have the most rows? Which
   *functions* are listed under the tables?
   <details><summary>Hint</summary>`union withsource=TableName * | summarize Rows = count() by TableName`</details>

5. **Same question, two languages.** Answer "how many processes were started on each host?" once in
   Splunk and once in KQL. Do the numbers match? Why might two products disagree in real life?

6. **Memory plan.** Run `docker stats --no-stream`. Which container uses the most memory? Write the
   two "profiles" you will use most (which stacks run together) so you never overload the laptop.

7. **Wazuh.** Stop Kusto (`.\lab down kusto`), then `.\lab start wazuh` (first start takes a few
   minutes). Log in, open *Threat Hunting* (or *Discover* with the `wazuh-alerts-*` index) and find
   one alert with rule level 12 or higher. Write down the rule ID, level and description.

8. **Command line queries.** Run one SPL and one KQL query from PowerShell with `.\lab spl "..."` and
   `.\lab kql "..."`. When is the terminal handier than the web UI?

9. **The data lifecycle.** In your own words: what does `lab generate` do, what does `lab network`
   do, and what does `lab load splunk --force` do? If you run `lab generate` tomorrow, what changes
   in the data and what stays the same?
   <details><summary>Hint</summary>Look at `default_base()` in `labctl/scenario/generate.py` and the
   `--seed` option.</details>

10. **Stop and start safely.** What is the difference between `.\lab down splunk` and
    `.\lab down splunk --wipe`? Which one would you use at the end of a study session?

Done? Check your answers in [solutions/00-setup-and-tour.md](../solutions/00-setup-and-tour.md).

Next: [01 · Git and GitHub](01-git-and-github.md)
