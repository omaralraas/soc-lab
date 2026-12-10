# Solutions · 00 Setup and lab tour

## 1. Health check
`.\lab doctor` checks four things: the Docker engine (version, CPUs, RAM), the kernel setting
`vm.max_map_count` (must be at least 262144 or the Wazuh indexer refuses to start), the Docker images,
and whether the lab ports are free. On this laptop Docker has about 10 GB of RAM and 12 CPUs because
`%USERPROFILE%\.wslconfig` sets `memory=10GB` and the kernel parameter.

Why it matters: when a tool "just doesn't start", the cause is almost always memory, a port already in
use, or Docker itself. Checking those first saves an hour of guessing.

## 2. What is running
`.\lab status` lists every container whose name starts with `soclab-` and prints the URL of each
running stack. Typical list: `soclab-splunk`, `soclab-kusto`, `soclab-wazuh-manager`,
`soclab-wazuh-indexer`, `soclab-wazuh-dashboard`, `soclab-ollama`.

## 3. Splunk first look
```spl
| tstats count where index=* by index
```
<!-- expect: sysmon; wineventlog; zeek; suricata; linux; azure; email; web; defender -->

Approximate counts: zeek ~10,700 · suricata ~7,200 · sysmon ~2,860 · linux ~1,100 · wineventlog ~800 ·
web ~390 · email ~170 · azure ~90 · defender 6.

`tstats` reads the index metadata instead of the raw events, which is why it is instant. `index=*` does
not include Splunk's own internal indexes (they start with `_`).

## 4. KQL first look
```kql
union withsource=TableName *
| summarize Rows = count() by TableName
| order by Rows desc
```
<!-- expect: Suricata_CL; Zeek_Conn_CL; DeviceNetworkEvents; SigninLogs; SecurityEvent -->

The biggest tables are `Suricata_CL`, `Zeek_Conn_CL` and `Event`. Tables ending in `_CL` are
"custom logs" - in real Sentinel that suffix marks data you bring yourself. The `Device*`, `Email*` and
`Alert*` tables are Defender XDR advanced hunting tables; `SecurityEvent`, `SigninLogs`, `Syslog` and
`Event` are classic Sentinel tables.

Functions listed under the tables: `Sysmon` (parses Sysmon XML out of the `Event` table),
`SystemEvents` (same for the System channel) and `_GetWatchlist` (emulates Sentinel watchlists).

## 5. Same question, two languages
```spl
index=sysmon EventID=1 | stats count by Computer | sort - count
```
<!-- expect: WS-FIN-07.meridian.local; DC01.meridian.local -->

```kql
DeviceProcessEvents
| summarize Processes = count() by DeviceName
| order by Processes desc
```
<!-- expect: ws-fin-07.meridian.local; dc01.meridian.local -->

The counts match (WS-FIN-07 is the busiest host with 106) because both come from the same endpoints.
Notice the host name format differs: Sysmon uses `WS-FIN-07.meridian.local`, Defender uses lower case
`ws-fin-07.meridian.local`. In real life two products disagree because they have different collection
rules (a Sysmon config filters events, Defender keeps its own sampling), different clocks, and
different ideas of what a "process" or "host" is. Always know which source you are counting.

## 6. Memory plan
`docker stats --no-stream`: Splunk is usually the largest (2.5-3 GB), then the Wazuh indexer
(~1.5 GB, it is OpenSearch/Java), then Kusto (~1-2 GB). Two sensible profiles:
- **SIEM profile:** Splunk + Kusto + SOAR (exercises 02-07, 09, 12-14)
- **HIDS profile:** Wazuh + Kusto or Wazuh + Splunk (exercise 08)

## 7. Wazuh
Any alert at level 12+ is a correct answer. Examples you should see after `lab start wazuh` (it replays
the scenario logs):
- 100111 (level 14) LSASS dumped with comsvcs.dll MiniDump on WS-FIN-07
- 100130 (level 13) rundll32.exe opened LSASS with 0x1FFFFF
- 40112 (level 12) Multiple authentication failures followed by a success (built-in rule)
- 100210 (level 12) Webshell command via /uploads/img.php?c=...

Rules 100100-100299 are the lab's custom rules in `detections/wazuh/local_rules.xml`; lower numbers are
Wazuh's built-in ruleset.

## 8. Command line queries
```powershell
.\lab spl "index=linux sourcetype=linux_secure action=failure | stats count by src | sort - count | head 3"
.\lab kql "SigninLogs | summarize count() by ResultType"
```
The terminal is handy for quick counts, for scripting, and when the browser is busy. The web UI is better
for exploring fields, timelines and visualisations.

## 9. The data lifecycle
- `lab generate` builds the incident day from a fixed random seed (default 1337) and writes every
  format to `data/out/`. The day is always "yesterday" (`default_base()`), so if you run it tomorrow
  the **date** moves but times of day, hosts, users, hashes, counts and IPs are identical.
- `lab network` runs Zeek and Suricata on `data/out/network/lab.pcap` and converts their output for
  Splunk and KQL (and runs RITA unless `--no-rita`).
- `lab load splunk --force` deletes the lab events in Splunk and loads `data/out` again. Use it after
  regenerating. Without `--force` it refuses to load twice (no duplicates).

## 10. Stop and start safely
`.\lab down splunk` stops the containers but keeps their Docker volumes, so the data is still there next
time. `--wipe` also deletes the volumes: Splunk forgets everything and starts fresh (you would need to
load again). End a study session with plain `down`.
