# Solutions · 07 RITA beacon hunting

## 1. Run it
```powershell
.\lab up rita          # ClickHouse for RITA
.\lab rita             # import data/out/network/zeek-tsv, write data/out/network/rita.csv
.\lab rita view        # interactive TUI (q to quit)
.\lab down rita        # free the memory afterwards
```
Columns in `rita.csv`:

| Column | Meaning |
|---|---|
| Severity | RITA's overall rating (Critical/High/Medium/Low/None) |
| Source IP / Destination IP / FQDN | the pair; for HTTP/TLS, RITA groups by the server name, so the destination IP shows as `::` |
| Beacon Score | 0-1, how beacon-like the connections are (timing, data size, coverage) |
| Strobe | very high connection counts that RITA does not score as beacons |
| Total Duration | seconds of connection time summed over the pair |
| Long Connection Score | long-lived single connections |
| Subdomains / C2 Over DNS Score | DNS: unique subdomains queried under a domain, and how C2-like that is |
| Threat Intel | destination is in a configured feed (`lab_feed.txt`) |
| Prevalence | share of internal hosts that talk to the destination (low = rare) |
| First Seen | when the pair first appeared |
| Missing Host Header | HTTP without a Host header |
| Connection Count / Total Bytes / Port:Proto:Service | volume and protocol |
| Modifiers | extra observations, e.g. `rare_signature` = a user agent few hosts use |

## 2. The top result
`High, 10.10.20.57 -> sync.cloudmetrics-api.test, Beacon Score 0.994, Threat Intel true, Prevalence 0.25,
867 connections, 80:tcp:http, modifier rare_signature: Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.1; Trident/4.0)`.
WS-FIN-07 connects to one rare domain almost perfectly regularly, over plain HTTP, with an obsolete user agent
nobody else uses, and the domain is in threat intel. Four independent signals agree - that is what makes it
convincing, not the score alone.

## 3. Six more "High" beacons
Teams presence (`presence.teams.microsoft.com`, scores ~0.91-0.97) is benign:
- **Prevalence 0.875** - almost every workstation does it; the C2 has 0.25.
- **Threat Intel false**, a Microsoft domain over TLS (443:tcp:ssl), no rare-signature modifier.
- Interval ~300 s (Teams' presence heartbeat), starting when each user logs on - it follows working hours.
- The SIEM confirms the process is the real Teams client:

```kql
DeviceNetworkEvents
| where RemoteUrl == "presence.teams.microsoft.com"
| summarize Connections = count(), Devices = dcount(DeviceName) by InitiatingProcessFileName, InitiatingProcessFolderPath
```
<!-- expect: ms-teams.exe; MSTeams_; 6 -->

In practice you add such destinations to a RITA/SIEM allowlist *after* checking them once, and record why.

## 4. Mediums
Outlook keeps its mailbox in sync by connecting every few minutes (6-15 here). Any client that polls a
server - mail, calendar, update checkers, EDR agents, NTP - is "regular" by design. Jitter from user activity
keeps the score at Medium (~0.78-0.87).

## 5. C2 over DNS
- `exfil-dns.test`: **Subdomains 636**, C2 Over DNS Score ~0.49, Severity Medium. RITA counts how many unique
  names were queried under one domain; normal domains have a handful, tunnels have hundreds.
- `10.10.10.20 -> 203.0.113.53`: 636 connections (`53:udp:dns`), beacon score ~0.46. The exfiltration ran in
  one 28-minute burst with irregular 1.5-3.8 s gaps (the script sleeps a random time), so the timing is not
  very regular and it covers a tiny part of the day. Low coverage and irregular gaps lower the beacon score
  even though this is the actual data theft. Beacon scoring finds *persistent* C2; bursts need other signals
  (subdomain counts, bytes, the unusual resolver).

## 6. Rebuild the timing score in SPL
```spl
`zeek(conn)` local_orig=true local_resp=false
| eval dest='id.resp_h'
| sort 0 id.orig_h dest _time
| streamstats current=f last(_time) AS prev by id.orig_h dest
| eval delta=_time-prev
| stats count avg(delta) AS avg_s stdev(delta) AS stdev_s by id.orig_h dest service
| where count>=50
| eval cv=round(stdev_s/avg_s, 3), avg_s=round(avg_s, 1)
| sort cv
| table id.orig_h dest service count avg_s cv
```
<!-- expect: 203.0.113.66; 867; 52.114.88.29; 203.0.113.53 -->

| Pair | Connections | Avg gap | CV |
|---|---|---|---|
| 10.10.20.57 -> 203.0.113.66 (http) | 867 | 60.0 s | **0.067** |
| 10.10.20.57 -> 52.114.88.29 (Teams) | 115 | ~296 s | **0.068** |
| other workstations -> Teams | 112-128 | ~287-296 s | 0.09-0.17 |
| 10.10.10.20 -> 203.0.113.53 (dns) | 636 | 2.6 s | 0.25 |
| ... Outlook pairs | 50-60 | | higher |

The surprise: by timing alone the C2 and Teams on the same workstation are **equally regular** (CV ~0.07).
A ±10 % jitter does not hide a beacon, but it also does not make it stand out from legitimate heartbeats.
Timing finds candidates; context decides.

## 7. The same in KQL
```kql
Zeek_Conn_CL
| where local_orig == true and local_resp == false
| order by id_orig_h asc, id_resp_h asc, TimeGenerated asc
| extend Delta = iff(prev(id_orig_h) == id_orig_h and prev(id_resp_h) == id_resp_h,
                     datetime_diff('millisecond', TimeGenerated, prev(TimeGenerated)) / 1000.0, real(null))
| summarize Connections = count(), AvgSec = avg(Delta), StdevSec = stdev(Delta) by id_orig_h, id_resp_h, service
| where Connections >= 50
| extend CV = round(StdevSec / AvgSec, 3), AvgSec = round(AvgSec, 1)
| order by CV asc
```
<!-- expect: 203.0.113.66; 867; 0.067 -->

`prev()` needs the rows sorted (serialized) first, and the `iff(prev(...) == ...)` guard stops a gap being
computed across two different pairs.

## 8. Prevalence
```spl
`zeek(conn)` local_orig=true local_resp=false
| stats dc(id.orig_h) AS internal_hosts count by id.resp_h service
| where count>=50
| sort internal_hosts
```
<!-- expect: 203.0.113.66; 203.0.113.53; 52.114.88.29; 6 -->

```kql
Zeek_Conn_CL
| where local_orig == true and local_resp == false
| summarize InternalHosts = dcount(id_orig_h), Connections = count() by id_resp_h, service
| where Connections >= 50
| order by InternalHosts asc
```
<!-- expect: 203.0.113.66; 1; 52.114.88.29; 6 -->

The C2 (203.0.113.66) and the DNS-tunnel resolver (203.0.113.53) are each reached by **one** internal host; Teams
(52.114.88.29) and Outlook (52.96.88.146) by **six**. Business software is everywhere; a targeted implant is
usually on few machines. Prevalence separates what timing could not ("long tail" analysis).

## 9. Data size
```spl
`zeek(conn)` local_orig=true local_resp=false (id.resp_h="203.0.113.66" OR id.resp_h="52.114.88.29") id.orig_h="10.10.20.57"
| stats count avg(orig_bytes) AS avg_bytes stdev(orig_bytes) AS stdev_bytes median(orig_bytes) AS median_bytes max(orig_bytes) AS max_bytes by id.resp_h
```
<!-- expect: 203.0.113.66; 3200200; 52.114.88.29 -->

Teams sends ~600 bytes per heartbeat with a stdev of ~25 bytes - very consistent. The C2's **median** is ~320
bytes (each check-in is tiny), but its average is ~4,000 and its stdev ~108,000 because of **one 3.2 MB
connection at 10:16:31** (the LSASS dump upload). A single outlier destroys mean/stdev; robust statistics
(median, MAD, percentiles) or excluding the top 1 % keep the beacon visible - and the outlier itself is the
most important event in the pair.

## 10. Combine the signals
```kql
let beacons = Zeek_Conn_CL
    | where local_orig == true and local_resp == false
    | order by id_orig_h asc, id_resp_h asc, TimeGenerated asc
    | extend Delta = iff(prev(id_orig_h) == id_orig_h and prev(id_resp_h) == id_resp_h,
                         datetime_diff('millisecond', TimeGenerated, prev(TimeGenerated)) / 1000.0, real(null))
    | summarize Connections = count(), AvgSec = avg(Delta), StdevSec = stdev(Delta) by id_orig_h, id_resp_h
    | where Connections >= 50 and StdevSec < 0.2 * AvgSec;
let prevalence = Zeek_Conn_CL
    | where local_orig == true and local_resp == false
    | summarize InternalHosts = dcount(id_orig_h) by id_resp_h;
beacons
| join kind=inner prevalence on id_resp_h
| join kind=leftouter (ThreatIntelligenceIndicator | where isnotempty(NetworkIP) | project id_resp_h = NetworkIP, ThreatType) on id_resp_h
| project id_orig_h, id_resp_h, Connections, AvgSec = round(AvgSec, 1), InternalHosts, ThreatType
| order by InternalHosts asc, Connections desc
```
<!-- expect: 10.10.20.57; 203.0.113.66; QuillBeacon C2 -->

First row: 10.10.20.57 -> 203.0.113.66, 867 connections every 60 s, 1 internal host, `QuillBeacon C2`. The
six Teams pairs follow with prevalence 6 and no TI. This is essentially the lab's Sentinel analytics rule
`detections/sentinel/beaconing_interval.yaml` plus a prevalence and TI join.

## 11. Without threat intel
Still suspicious: one host only (prevalence), plain HTTP to a raw-looking domain on port 80 in 2026, an IE 8
user agent from Windows 11 (rare modifier), POSTs every minute around the clock including night hours when the
user was not working, and a multi-MB upload in the middle. First endpoint checks:
1. **Which process** owns the connections (Sysmon EID 3 / `DeviceNetworkEvents`) - here `msteamsupd.exe` in
   `AppData\Roaming`, not the real Teams path.
2. **How that process got there** - its parent and file creation (PowerShell after an Excel macro) and its hash
   (submit to VirusTotal / sandbox).
3. **Persistence and other hosts** - Run keys / scheduled tasks pointing at it, and whether any other host has
   the same hash or contacts the same destination.

## 12. Long connections
```spl
`zeek(conn)` id.resp_p=22 | sort - duration | head 3 | table _time id.orig_h id.resp_h duration orig_bytes resp_bytes
```
<!-- expect: 198.51.100.23; 10.10.30.5 -->

At 02:06:30, **198.51.100.23** held an SSH session to WEB-01 (10.10.30.5) for **~1,300 s (~22 minutes)** -
the interactive session right after its brute force succeeded as `deploy`. The hundreds of failed attempts
each lasted a fraction of a second. RITA's long-connection analysis looks for connections lasting an hour or more, and the lab's RITA
config filters external-to-internal traffic (`filter_external_to_internal: true` in `stacks/rita/config.hjson`), so this inbound 22-minute session does not score - another reason to
hunt in Zeek directly. (Module 08 follows this session on the host with Wazuh.)
