# Lesson 07 - RITA beacon hunting

The C2 in this lab was caught by threat intel and a custom Suricata rule. What if neither existed? Malware
that phones home still has to connect **on a schedule**, and that rhythm is visible in Zeek's connection
log. **RITA** scores every internal-to-external pair for beacon-like behaviour. In this lesson you read
RITA's results, decide which high scores are malware and which are normal software, and rebuild RITA's
core math yourself in SPL and KQL so the score is no longer a black box.

## What you'll learn

- What RITA measures (timing, data size, coverage) and what each column of its results means
- Why a high beacon score means "regular", not "malicious", and how to tell the C2 from Teams
- How to compute beacon timing yourself: average gap and coefficient of variation, in SPL and KQL
- How prevalence ("how many hosts talk to it") and data size separate malware from business software
- How to combine timing, prevalence and threat intel in one KQL hunt
- What to check when a beacon has no threat-intel hit, and where RITA is blind (long connections)

## Tools

- **RITA v5** (Active Countermeasures). Its results are in `data\out\network\rita.csv`;
  `.\lab rita view` opens its interactive terminal viewer.
- **PowerShell**, to read the CSV
- **Splunk** at http://localhost:8000 (user `admin`, password `SocLab!2026`), `` `zeek(conn)` ``
- The **KQL console** at http://localhost:5000/kql, tables `Zeek_Conn_CL`, `DeviceNetworkEvents`,
  `ThreatIntelligenceIndicator`

## Time

60-90 minutes.

## Before you start

1. **Start this lesson's services.** Open PowerShell, go to the lab folder and run:

   ```powershell
   cd C:\Users\omara\soc-lab
   .\lab lesson start 07
   ```

   This starts only what lesson 07 needs (Splunk, the Kusto engine and the KQL console) and stops the
   other services to save memory. It also prepares the data: the logs, the Zeek output, the Splunk and
   Kusto loads, and the **RITA results** (`data\out\network\rita.csv`). When it prints **Ready** with
   the URLs, you can begin.

2. **Check what is running.** In the same PowerShell window:

   ```powershell
   .\lab status
   ```

   Look for these lines (other lines may appear too). All three must say `Up`:

   ```
     soclab-kusto                     Up 11 hours
     soclab-soar                      Up About an hour
     soclab-splunk                    Up 11 hours (healthy)
   ```

3. **Keep one PowerShell window open** in `C:\Users\omara\soc-lab` for Steps 1-5. Step 1 loads RITA's
   results into a variable called `$rita`, and Steps 2-5 use it. A variable lives only in the window where
   you created it: if you open a new window, run `cd C:\Users\omara\soc-lab` and the `$rita = ...` line
   from Step 1 again.

4. **Splunk:** http://localhost:8000, log in, open **Search & Reporting**, set the time picker to
   **`All time`**, paste each SPL block into the search bar, press **Enter**. **KQL:**
   http://localhost:5000/kql, clear the box (Ctrl+A, Delete), paste, press **Ctrl+Enter**.

5. **How to read the outputs.** Outputs are text tables captured with PowerShell, `.\lab spl` and
   `.\lab kql`. Long values are cut and end with `...`. All times are **UTC**. The scenario day is
   "yesterday" from when your lab data was generated; your date may differ from `2026-12-09`, but every
   time of day is the same. RITA's `First Seen` column says "14 hours ago" relative to when RITA ran, so
   yours will show other numbers.

## New words

| Word | Meaning |
|---|---|
| **RITA** | Real Intelligence Threat Analytics: imports Zeek logs and scores connection pairs for beacons, DNS tunnels and long connections. |
| **Beacon** | Regular "phone home" connections from malware to its C2 server. |
| **Pair** | One source (internal host) talking to one destination (IP or domain). RITA scores pairs. |
| **Jitter** | Random variation added to a beacon's timer so it is not perfectly regular. |
| **Interval / gap** | Time between one connection and the next. |
| **Standard deviation (stdev)** | How much values spread around their average. Small = consistent. |
| **Coefficient of variation (CV)** | stdev / average. A unit-free "how regular" score: 0.07 means gaps vary by about 7 %. |
| **Prevalence** | How many internal hosts talk to a destination. Low = rare = interesting. |
| **Median** | The middle value when sorted. Unlike the average, one huge value does not move it. |
| **TUI** | Text user interface: an interactive screen inside a terminal. |

---

### Step 1 - RITA's results: open them and learn the columns

**The idea.** RITA imports Zeek's TSV logs into its own database (ClickHouse) and scores every
source/destination pair on three things:
- **timing:** how regular the gaps between connections are (with tolerance for jitter),
- **data size:** whether each connection sends a similar number of bytes,
- **coverage:** whether the connections spread across the whole observation period.

It combines these into a **Beacon Score** from 0 to 1 and adds context: prevalence, threat-intel hits,
rare user agents, long connections and DNS subdomain counts. The lab saves the results as a CSV file.

**What we're going to do.** Look at the raw file, then load it into PowerShell as a table.

**Do it.** For reference, this is how the results are made. `.\lab lesson start 07` already did the
first two for you; you do not need to run them:

```text
.\lab up rita          # start RITA's ClickHouse database (~0.7 GB of memory)
.\lab rita             # import data\out\network\zeek-tsv, write data\out\network\rita.csv
.\lab rita view        # RITA's interactive viewer (TUI)
.\lab down rita        # stop RITA's database to free memory
```

`.\lab rita view` opens a full-screen table in the terminal: move with the **arrow keys**, press **`/`**
to search, **`?`** for help and **`q`** to quit. It shows the same rows as the CSV. You may try it; the
rest of this lesson uses the CSV, which is easier to filter.

Now, in PowerShell in `C:\Users\omara\soc-lab`, run these three lines one at a time:

```powershell
Get-Content data\out\network\rita.csv -TotalCount 2
$rita = Get-Content data\out\network\rita.csv | Select-Object -Skip 1 | ConvertFrom-Csv
$rita.Count
```

**What you should see.** The first two lines of the file, then (after the second command, which prints
nothing) the row count:

```
Viewing database: lab
Severity,Source IP,Destination IP,FQDN,Beacon Score,Strobe,Total Duration,Long Connection Score,Subdomains,C2 Over DNS Score,Threat Intel,Prevalence,First Seen,Missing Host Header,Connection Count,Total Bytes,Port:Proto:Service,Modifiers
44
```

**What just happened.** The file's first line is a note from RITA (`Viewing database: lab`), not data.
The second line is the column header. `Select-Object -Skip 1` drops the note so `ConvertFrom-Csv` can read
the rest as a table of **44 rows**, stored in `$rita`. (To look at the file by eye, `code
data\out\network\rita.csv` opens it in VS Code.)

The columns:

| Column | Meaning |
|---|---|
| Severity | RITA's overall rating: Critical / High / Medium / Low / None |
| Source IP / Destination IP / FQDN | The pair. For HTTP/TLS, RITA groups by server name (FQDN), so the destination IP shows as `::` |
| Beacon Score | 0-1, how beacon-like the connections are (timing, data size, coverage) |
| Strobe | Very high connection counts that RITA does not score as beacons |
| Total Duration | Seconds of connection time summed over the pair |
| Long Connection Score | Long-lived single connections |
| Subdomains / C2 Over DNS Score | DNS: unique subdomains queried under a domain, and how C2-like that is |
| Threat Intel | The destination is in a configured feed (the lab writes `stacks\rita\deployment\threat_intel_feeds\lab_feed.txt`) |
| Prevalence | Share of internal hosts that talk to the destination (low = rare) |
| First Seen | When the pair first appeared (relative to when RITA ran) |
| Missing Host Header | HTTP without a Host header |
| Connection Count / Total Bytes / Port:Proto:Service | Volume and protocol |
| Modifiers | Extra observations, e.g. `rare_signature` = a user agent few hosts use |

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `Get-Content data\out\network\rita.csv -TotalCount 2` | Prints the first 2 lines of `rita.csv`. |
| `$rita = ...` | Stores the result in a variable named `rita`. Variables start with `$`. |
| `Get-Content data\out\network\rita.csv` | Reads the file line by line. |
| `\| Select-Object -Skip 1` | Drops the first line (RITA's note). |
| `\| ConvertFrom-Csv` | Turns CSV text into objects with one property per column. |
| `$rita.Count` | Number of rows in the variable. |

**How this leads to the next step.** The file is sorted by severity and score. Start with the top row.

---

### Step 2 - The top result

**The idea.** A good analyst can describe a finding in one sentence: who, to where, how often, and why
it is suspicious. `Format-List` shows one row as a list, one column per line, which is easier to read than
a wide table.

**What we're going to do.** Show RITA's highest-scored row with every column.

**Do it.** In the same PowerShell window:

```powershell
$rita | Select-Object -First 1 | Format-List
```

**What you should see.**

```
Severity              : High
Source IP             : 10.10.20.57
Destination IP        : ::
FQDN                  : sync.cloudmetrics-api.test
Beacon Score          : 0.994
Strobe                : false
Total Duration        : 124.54502700000002
Long Connection Score : 0
Subdomains            : 0
C2 Over DNS Score     : 0
Threat Intel          : true
Prevalence            : 0.25
First Seen            : 14 hours ago
Missing Host Header   : false
Connection Count      : 867
Total Bytes           : 4494283
Port:Proto:Service    : 80:tcp:http
Modifiers             : rare_signature:Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.1; Trident/4.0)
```

**What just happened.** In one sentence: **WS-FIN-07 (10.10.20.57) connects to `sync.cloudmetrics-api.test`
almost perfectly regularly (beacon score 0.994, 867 connections), over plain HTTP on port 80, with an
obsolete IE 8 user agent nobody else uses, and the domain is in threat intel.**

Four independent signals agree: near-perfect timing, a threat-intel match, a rare user agent
(`rare_signature`), and low prevalence (0.25, against 0.875 for Microsoft services in the next step).
That agreement is what makes it convincing, not the score alone.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `$rita` | The 44 rows from Step 1. |
| `\| Select-Object -First 1` | Keeps the first row. |
| `\| Format-List` | Shows each column on its own line as `name : value`. |

**How this leads to the next step.** The C2 is not alone at the top: six more rows are rated **High**.

---

### Step 3 - Six more "High" beacons: Teams

**The idea.** Plenty of legitimate software connects on a timer: chat clients, mail, updaters, EDR
agents. RITA cannot know which is which. You decide, using RITA's own context columns and a check in the
SIEM: **which process** makes those connections?

**What we're going to do.** List all High rows, then ask Defender which process talks to the Teams
presence service.

**Do it.** In the same PowerShell window:

```powershell
$rita | Where-Object Severity -eq 'High' | Format-Table 'Source IP', FQDN, 'Beacon Score', 'Threat Intel', Prevalence, 'Connection Count', 'Port:Proto:Service'
```

Then in the KQL console:

```kql
DeviceNetworkEvents
| where RemoteUrl == "presence.teams.microsoft.com"
| summarize Connections = count(), Devices = dcount(DeviceName) by InitiatingProcessFileName, InitiatingProcessFolderPath
```
<!-- expect: ms-teams.exe; MSTeams_; 6 -->

**What you should see.** PowerShell:

```
Source IP   FQDN                         Beacon Score Threat Intel Prevalence Connection Count Port:Proto:Service
---------   ----                         ------------ ------------ ---------- ---------------- ------------------
10.10.20.57 sync.cloudmetrics-api.test   0.994        true         0.25       867              80:tcp:http
10.10.20.33 presence.teams.microsoft.com 0.971        false        0.875      117              443:tcp:ssl
10.10.20.57 presence.teams.microsoft.com 0.968        false        0.875      115              443:tcp:ssl
10.10.20.54 presence.teams.microsoft.com 0.933        false        0.875      112              443:tcp:ssl
10.10.20.52 presence.teams.microsoft.com 0.928        false        0.875      117              443:tcp:ssl
10.10.20.71 presence.teams.microsoft.com 0.918        false        0.875      117              443:tcp:ssl
10.10.20.11 presence.teams.microsoft.com 0.907        false        0.875      128              443:tcp:ssl
```

KQL (folder cut):

```
InitiatingProcessFileName  InitiatingProcessFolderPath                                                 Connections  Devices
-------------------------  --------------------------------------------------------------------------  -----------  -------
ms-teams.exe               C:\Program Files\WindowsApps\MSTeams_24335.208.3315.1951_x64__8wekyb3d...  692          6
msedge.exe                 C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe                10           4
chrome.exe                 C:\Program Files\Google\Chrome\Application\chrome.exe                       4            2
```

**What just happened.** The six Teams rows (scores 0.907-0.971) are **benign**:
- **Prevalence 0.875**: almost every workstation does it; the C2 has 0.25.
- **Threat Intel false**, a Microsoft domain over TLS (`443:tcp:ssl`), and no `rare_signature` modifier.
- **Interval about 300 s**: Teams' presence heartbeat, starting when each user logs on, so it follows
  working hours.
- **The SIEM confirms the process**: `ms-teams.exe` from `C:\Program Files\WindowsApps\MSTeams_...`, the
  real Teams client, on all 6 devices (692 connections). A browser touches the domain a few times too.

In practice you add such destinations to a RITA/SIEM **allowlist** after checking them once, and write
down why.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `Where-Object Severity -eq 'High'` | Keeps rows whose `Severity` equals `High`. `-eq` = equals. |
| `Format-Table 'Source IP', FQDN, ...` | Shows only these columns. Names with spaces or colons need quotes. |
| `where RemoteUrl == "presence.teams.microsoft.com"` | Defender connections to the Teams presence service. |
| `summarize Connections = count(), Devices = dcount(DeviceName)` | Connections, and how many different devices. |
| `by InitiatingProcessFileName, InitiatingProcessFolderPath` | Per process name and its folder. The folder separates real software from look-alikes. |

**How this leads to the next step.** Below the Highs sit the **Mediums**. Mostly mail.

---

### Step 4 - The Mediums: mail clients

**The idea.** Any client that **polls** a server is regular by design: mail checking for new messages,
calendar sync, update checks, NTP. User activity adds randomness to the rhythm, which lowers the score.

**What we're going to do.** List the Medium rows.

**Do it.** In the same PowerShell window:

```powershell
$rita | Where-Object Severity -eq 'Medium' | Format-Table 'Source IP', FQDN, 'Beacon Score', Subdomains, Prevalence, 'Connection Count'
```

**What you should see.**

```
Source IP   FQDN                  Beacon Score Subdomains Prevalence Connection Count
---------   ----                  ------------ ---------- ---------- ----------------
10.10.20.52 outlook.office365.com 0.868        0          0.875      57
10.10.20.33 outlook.office365.com 0.861        0          0.875      55
10.10.20.54 outlook.office365.com 0.836        0          0.875      54
10.10.20.11 outlook.office365.com 0.833        0          0.875      62
10.10.20.71 outlook.office365.com 0.828        0          0.875      59
::          exfil-dns.test        0            636        0.125      0
10.10.20.57 outlook.office365.com 0.776        0          0.875      59
```

**What just happened.** Six of the seven Mediums are **Outlook** (`outlook.office365.com`) on every
workstation, scores 0.776-0.868, 54-62 connections each. Outlook keeps the mailbox in sync by connecting
every few minutes (6-15 minutes here). Jitter from user activity keeps the score at Medium. Same verdict
as Teams: high prevalence, known Microsoft service, benign.

The seventh row is different: `exfil-dns.test` with a beacon score of **0** but **636 subdomains**. It is
rated Medium for a different reason, which the next step explains.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `Where-Object Severity -eq 'Medium'` | Medium rows only. |
| `Format-Table ... Subdomains ...` | Includes `Subdomains`, which matters for DNS rows. |

**How this leads to the next step.** One Medium row has no connections and 636 subdomains. That is RITA's
DNS analysis, and it points at the data theft from lesson 05.

---

### Step 5 - C2 over DNS

**The idea.** RITA also looks at DNS. For each base domain it counts how many **unique subdomains** were
queried. Normal domains have a handful (`www`, `mail`, ...); a DNS tunnel has hundreds, because every
query carries new data in its name. It turns that into a **C2 Over DNS Score**.

**What we're going to do.** Show the `exfil-dns.test` row and the row for the pair
`10.10.10.20 -> 203.0.113.53`.

**Do it.** In the same PowerShell window:

```powershell
$rita | Where-Object { $_.FQDN -eq 'exfil-dns.test' -or $_.'Destination IP' -eq '203.0.113.53' } | Format-List Severity, 'Source IP', 'Destination IP', FQDN, 'Beacon Score', Subdomains, 'C2 Over DNS Score', 'Connection Count', 'Port:Proto:Service'
```

**What you should see.**

```
Severity           : Medium
Source IP          : ::
Destination IP     : ::
FQDN               : exfil-dns.test
Beacon Score       : 0
Subdomains         : 636
C2 Over DNS Score  : 0.49066666666666664
Connection Count   : 0
Port:Proto:Service :

Severity           : None
Source IP          : 10.10.10.20
Destination IP     : 203.0.113.53
FQDN               :
Beacon Score       : 0.458
Subdomains         : 0
C2 Over DNS Score  : 0
Connection Count   : 636
Port:Proto:Service : 53:udp:dns
```

**What just happened.**
- **`exfil-dns.test`: 636 subdomains**, C2 Over DNS Score ~0.49, Severity Medium. 636 unique names under
  one domain is the tunnel's fingerprint (lesson 05 found the same 636 queries).
- **`10.10.10.20 -> 203.0.113.53`: 636 connections** (`53:udp:dns`), beacon score only **0.458**,
  Severity **None**, although this is the actual data theft.

Why so low? The exfiltration ran in **one 28-minute burst** (11:20 to 11:48) with **irregular gaps of
1.5-3.8 seconds** (the script sleeps a random time). The timing is not very regular, and the burst covers a
tiny part of the day. Low coverage and irregular gaps lower the beacon score. **Beacon scoring finds
persistent C2; short bursts need other signals**: subdomain counts, bytes, the unusual resolver.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `Where-Object { ... }` | Keeps rows for which the script block in braces is true. |
| `$_` | The current row inside the braces. |
| `$_.FQDN -eq 'exfil-dns.test'` | The FQDN column equals that domain. |
| `-or` | Either condition. |
| `$_.'Destination IP'` | A column name with a space needs quotes after the dot. |
| `Format-List Severity, ...` | Shows only these columns, one per line. |

**How this leads to the next step.** You have read RITA's verdicts. Now rebuild the core of its timing
math yourself, so you know what the score means and can hunt without RITA.

---

### Step 6 - Rebuild the timing score in SPL

**The idea.** A beacon's gaps are nearly equal. Measure that with the **coefficient of variation**:
CV = standard deviation of the gaps / average gap. CV near 0 = clockwork; CV near 1 or more = random. CV
has no unit, so you can compare a 60-second beacon with a 300-second one.

**What we're going to do.** For every internal-to-external pair with 50+ connections, compute the
connection count, the average gap and the CV, and rank by CV.

**Do it.** In the Splunk search bar (All time):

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

**What you should see.** 14 rows:

```
id.orig_h    dest          service  count  avg_s  cv
-----------  ------------  -------  -----  -----  -----
10.10.20.57  203.0.113.66  http     867    60.0   0.067
10.10.20.57  52.114.88.29  ssl      115    296.5  0.068
10.10.20.54  52.114.88.29  ssl      112    296.3  0.090
10.10.20.11  52.114.88.29  ssl      128    295.2  0.108
10.10.20.33  52.114.88.29  ssl      117    295.7  0.120
10.10.20.71  52.114.88.29  ssl      117    291.9  0.131
10.10.20.52  52.114.88.29  ssl      117    287.3  0.174
10.10.10.20  203.0.113.53  dns      636    2.6    0.252
10.10.20.54  52.96.88.146  ssl      54     610.7  0.276
10.10.20.57  52.96.88.146  ssl      59     572.2  0.307
10.10.20.11  52.96.88.146  ssl      62     613.4  0.325
10.10.20.52  52.96.88.146  ssl      57     597.9  0.332
10.10.20.33  52.96.88.146  ssl      55     629.8  0.338
10.10.20.71  52.96.88.146  ssl      59     584.1  0.348
```

**What just happened.**

| Pair | Connections | Avg gap | CV |
|---|---|---|---|
| 10.10.20.57 -> 203.0.113.66 (http, the C2) | 867 | 60.0 s | **0.067** |
| 10.10.20.57 -> 52.114.88.29 (Teams) | 115 | ~296 s | **0.068** |
| other workstations -> Teams | 112-128 | ~287-296 s | 0.09-0.17 |
| 10.10.10.20 -> 203.0.113.53 (dns, the tunnel) | 636 | 2.6 s | 0.25 |
| all workstations -> 52.96.88.146 (Outlook) | 54-62 | ~570-630 s | 0.28-0.35 |

**The surprise:** by timing alone, the C2 and Teams on the **same workstation** are **equally regular**
(CV ~0.07). A ±10 % jitter does not hide a beacon, but it does not make it stand out from legitimate
heartbeats either. **Timing finds candidates; context decides.**

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `local_orig=true local_resp=false` | Inside to outside only. |
| `eval dest='id.resp_h'` | Copies the server IP into a field without dots, easier to use below. |
| `sort 0 id.orig_h dest _time` | Groups each pair's connections together, oldest first. `0` = no row limit. |
| `streamstats current=f last(_time) AS prev by id.orig_h dest` | The previous connection's time, **within the same pair** (`by`). |
| `eval delta=_time-prev` | The gap in seconds. |
| `stats count avg(delta) AS avg_s stdev(delta) AS stdev_s by id.orig_h dest service` | Per pair: connections, average gap, stdev of gaps. |
| `where count>=50` | Enough connections to judge regularity. |
| `eval cv=round(stdev_s/avg_s, 3), avg_s=round(avg_s, 1)` | CV with 3 decimals; average rounded. |
| `sort cv` | Most regular first. |
| `table ...` | The columns to show. |

**How this leads to the next step.** Same math, other engine: KQL on `Zeek_Conn_CL`.

---

### Step 7 - The same in KQL

**The idea.** KQL's `prev()` reads the previous row, but only after the rows are **sorted**. When many
pairs sit in one sorted list, the first row of a new pair would compute a gap from the last row of the
previous pair, which is wrong. A guard with `iff()` stops that.

**What we're going to do.** Compute connections, average gap, stdev and CV per pair in KQL.

**Do it.** In the KQL console:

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

**What you should see.** 14 rows, the same as SPL (trimmed):

```
id_orig_h    id_resp_h     service  Connections  AvgSec  StdevSec            CV
-----------  ------------  -------  -----------  ------  ------------------  -----
10.10.20.57  203.0.113.66  http     867          60.0    3.999494812423189   0.067
10.10.20.57  52.114.88.29  ssl      115          296.5   20.034010328848293  0.068
10.10.20.54  52.114.88.29  ssl      112          296.3   26.62985307921544   0.09
10.10.20.11  52.114.88.29  ssl      128          295.2   31.960774898342187  0.108
...
10.10.10.20  203.0.113.53  dns      636          2.6     0.665590381616201   0.252
10.10.20.54  52.96.88.146  ssl      54           610.7   168.60979047051302  0.276
...
10.10.20.71  52.96.88.146  ssl      59           584.1   203.26849961539983  0.348
```

**What just happened.** KQL gives exactly the same CVs as SPL: 0.067 for the C2, 0.068 for Teams on the
same host. Two engines, one answer. The C2's stdev is 4 seconds on a 60-second timer; Teams' is 20 seconds
on a 296-second timer: the same *relative* jitter, which is why CV ties them.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `where local_orig == true and local_resp == false` | Inside to outside. In KQL the dots became underscores. |
| `order by id_orig_h asc, id_resp_h asc, TimeGenerated asc` | Groups each pair's rows together, oldest first. `prev()` needs this. |
| `prev(id_orig_h) == id_orig_h and prev(id_resp_h) == id_resp_h` | Is the previous row the same pair? |
| `datetime_diff('millisecond', TimeGenerated, prev(TimeGenerated)) / 1000.0` | Gap in seconds, with decimals. |
| `iff(cond, gap, real(null))` | Use the gap only within a pair; otherwise an empty number, which `avg`/`stdev` ignore. |
| `summarize ... by id_orig_h, id_resp_h, service` | Per pair. |
| `extend CV = round(StdevSec / AvgSec, 3), AvgSec = round(AvgSec, 1)` | Adds CV; rounds the average (overwriting the column). |
| `order by CV asc` | Most regular first. |

**How this leads to the next step.** Timing could not separate the C2 from Teams. **Prevalence** can:
how many internal hosts talk to each destination?

---

### Step 8 - Prevalence

**The idea.** Business software is installed **everywhere**; a targeted implant is usually on **few**
machines. Counting how many distinct internal hosts talk to a destination is called "long tail" analysis:
the rare destinations at the tail are the interesting ones.

**What we're going to do.** For destinations with 50+ connections, count distinct internal hosts, in SPL
and KQL.

**Do it.** In the Splunk search bar (All time):

```spl
`zeek(conn)` local_orig=true local_resp=false
| stats dc(id.orig_h) AS internal_hosts count by id.resp_h service
| where count>=50
| sort internal_hosts
```
<!-- expect: 203.0.113.66; 203.0.113.53; 52.114.88.29; 6 -->

The same in the KQL console:

```kql
Zeek_Conn_CL
| where local_orig == true and local_resp == false
| summarize InternalHosts = dcount(id_orig_h), Connections = count() by id_resp_h, service
| where Connections >= 50
| order by InternalHosts asc
```
<!-- expect: 203.0.113.66; 1; 52.114.88.29; 6 -->

**What you should see.** Splunk:

```
id.resp_h     service  internal_hosts  count
------------  -------  --------------  -----
203.0.113.53  dns      1               636
203.0.113.66  http     1               867
52.114.88.29  ssl      6               706
52.96.88.146  ssl      6               346
```

KQL:

```
id_resp_h     service  InternalHosts  Connections
------------  -------  -------------  -----------
203.0.113.66  http     1              867
203.0.113.53  dns      1              636
52.114.88.29  ssl      6              706
52.96.88.146  ssl      6              346
```

**What just happened.** The C2 (**203.0.113.66**) and the DNS-tunnel resolver (**203.0.113.53**) are each
reached by **one** internal host. Teams (52.114.88.29) and Outlook (52.96.88.146) are reached by **six**.
Prevalence separates what timing could not.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `stats dc(id.orig_h) AS internal_hosts count by id.resp_h service` | Per destination and protocol: distinct internal clients, and connections. |
| `where count>=50` | Only busy destinations (where beaconing is possible). |
| `sort internal_hosts` | Rarest first. |
| KQL `dcount(id_orig_h)` | Distinct count, the KQL way. |
| KQL `order by InternalHosts asc` | Rarest first. |

**How this leads to the next step.** RITA also scores **data size**: beacons send similar amounts each
time. Is that true for the C2?

---

### Step 9 - Data size: one connection ruins the average

**The idea.** A beacon's check-ins are small and similar in size. So the bytes sent per connection
should have a low standard deviation. But **average and standard deviation are fragile**: one huge value
drags both. The **median** (the middle value) is robust: one outlier hardly moves it.

**What we're going to do.** Compare bytes sent per connection for the C2 and for Teams, from the same
workstation.

**Do it.** In the Splunk search bar (All time):

```spl
`zeek(conn)` local_orig=true local_resp=false (id.resp_h="203.0.113.66" OR id.resp_h="52.114.88.29") id.orig_h="10.10.20.57"
| stats count avg(orig_bytes) AS avg_bytes stdev(orig_bytes) AS stdev_bytes median(orig_bytes) AS median_bytes max(orig_bytes) AS max_bytes by id.resp_h
```
<!-- expect: 203.0.113.66; 3200200; 52.114.88.29 -->

**What you should see.**

```
id.resp_h     count  avg_bytes           stdev_bytes         median_bytes  max_bytes
------------  -----  ------------------  ------------------  ------------  ---------
203.0.113.66  867    4009.4567474048445  108673.66639021541  319           3200200
52.114.88.29  115    612.8782608695652   24.15815863280638   612           836
```

**What just happened.**
- **Teams:** about 613 bytes per heartbeat, stdev about 24, median 612. Very consistent.
- **C2:** median **319 bytes** (each check-in is tiny), but the average is about **4,009** and the stdev
  about **108,674**, because of **one 3.2 MB connection** (max 3,200,200 bytes): the LSASS-dump upload at
  10:16:31 that you found in lessons 05 and 06.

One outlier destroyed the mean and stdev, and with them the C2's "data size" consistency. Robust
statistics (median, MAD, percentiles) or excluding the top 1 % keep the beacon visible. And the outlier
itself is the most important event in the pair.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `(id.resp_h="203.0.113.66" OR id.resp_h="52.114.88.29")` | The C2 or the Teams IP. Brackets group the `OR`. |
| `id.orig_h="10.10.20.57"` | Only WS-FIN-07, so both pairs come from the same machine. |
| `avg(orig_bytes)`, `stdev(orig_bytes)` | Average and spread of bytes sent per connection. |
| `median(orig_bytes)` | The middle value: half the connections sent less, half more. |
| `max(orig_bytes)` | The biggest single connection. |
| `by id.resp_h` | One row per destination. |

**How this leads to the next step.** Each signal alone is weak: timing tied the C2 with Teams, data size
was spoiled by one upload. Combined, they are strong. Next, one query that does it all.

---

### Step 10 - Combine the signals in one KQL hunt

**The idea.** A good hunt query stacks signals: **regular** (timing), **rare** (prevalence) and
**known bad** (threat intel, if any), then sorts so the most suspicious row comes first. KQL's `let`
lets you build each part separately and join them.

**What we're going to do.** Return regular pairs (50+ connections, stdev under 20 % of the mean) with
their prevalence and any threat-intel match on the destination IP.

**Do it.** In the KQL console:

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

**What you should see.** `7 row(s)`:

```
id_orig_h    id_resp_h     Connections  AvgSec  InternalHosts  ThreatType
-----------  ------------  -----------  ------  -------------  --------------
10.10.20.57  203.0.113.66  867          60.0    1              QuillBeacon C2
10.10.20.11  52.114.88.29  128          295.2   6
10.10.20.71  52.114.88.29  117          291.9   6
10.10.20.52  52.114.88.29  117          287.3   6
10.10.20.33  52.114.88.29  117          295.7   6
10.10.20.57  52.114.88.29  115          296.5   6
10.10.20.54  52.114.88.29  112          296.3   6
```

**What just happened.** The first row is the answer: **10.10.20.57 -> 203.0.113.66, 867 connections every
60 s, 1 internal host, `QuillBeacon C2`**. The six Teams pairs follow with prevalence 6 and no threat intel.
The DNS tunnel (CV 0.25) and Outlook (CV ~0.3) dropped out at the "stdev < 20 % of the mean" filter.

This is essentially the lab's Sentinel analytics rule `detections/sentinel/beaconing_interval.yaml`,
plus a prevalence and a TI join.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `let beacons = ...;` | Step 7's timing per pair, saved as `beacons`. |
| `where Connections >= 50 and StdevSec < 0.2 * AvgSec` | Regular pairs: CV below 0.2. |
| `let prevalence = ... summarize InternalHosts = dcount(id_orig_h) by id_resp_h;` | Step 8's prevalence per destination. |
| `beacons \| join kind=inner prevalence on id_resp_h` | Adds `InternalHosts` to each regular pair. |
| `join kind=leftouter ( ... ) on id_resp_h` | Adds TI where it exists. `leftouter` keeps pairs with **no** TI match (ThreatType stays empty). |
| `where isnotempty(NetworkIP) \| project id_resp_h = NetworkIP, ThreatType` | IP indicators only, with the IP column renamed so the join can use `on id_resp_h`. |
| `project ..., AvgSec = round(AvgSec, 1), ...` | Final columns. |
| `order by InternalHosts asc, Connections desc` | Rarest first; among equals, busiest first. |

**How this leads to the next step.** The TI column made the top row easy. Real C2 is often brand new and
in no feed. Would you still have caught it?

---

### Step 11 - Without threat intel: what would still make you investigate?

**The idea.** Threat intel only knows what someone already reported. Your hunt has to stand on its own.
List the evidence that does **not** depend on TI, then go to the endpoint: which process makes the
connections, how it got there, and whether it will survive a reboot.

**What we're going to do.** Find the process behind the beacon, then look for persistence that points at
it.

**Do it.** In the KQL console, first the process (check 1):

```kql
DeviceNetworkEvents
| where RemoteIP == "203.0.113.66"
| summarize Connections = count(), First = min(Timestamp), Last = max(Timestamp)
    by DeviceName, InitiatingProcessFileName, InitiatingProcessFolderPath
```
<!-- expect: msteamsupd.exe; ws-fin-07.meridian.local; 867 -->

Then persistence in the registry (check 3):

```kql
DeviceRegistryEvents
| where RegistryValueData has "msteamsupd.exe"
| project Timestamp, DeviceName, RegistryKey, RegistryValueName, RegistryValueData
```
<!-- expect: TeamsUpdater; msteamsupd.exe -->

**What you should see.** Process (folder cut):

```
DeviceName                InitiatingProcessFileName  InitiatingProcessFolderPath                                                 Connections  First                 Last
------------------------  -------------------------  --------------------------------------------------------------------------  -----------  --------------------  ---------------------------
ws-fin-07.meridian.local  msteamsupd.exe             C:\Users\j.harlow\AppData\Roaming\Microsoft\Teams\update\msteamsupd.exe    867          2026-12-09T09:32:05Z  2026-12-09T23:58:13.515106Z
```

Registry (keys cut):

```
Timestamp             DeviceName                RegistryKey                                                      RegistryValueName  RegistryValueData
--------------------  ------------------------  ---------------------------------------------------------------  -----------------  ---------------------------------------------------------------
2026-12-09T09:31:52Z  ws-fin-07.meridian.local  HKEY_CURRENT_USER\S-1-5-21-...-1104\SOFTWARE\Microsoft\Windows\CurrentVersion\Run     TeamsUpdater       C:\Users\j.harlow\AppData\Roaming\Microsoft\Teams\update\msteams...
2026-12-09T10:10:20Z  ws-fin-07.meridian.local  HKEY_CURRENT_USER\S-1-5-21-...-1104_Classes\ms-settings\Shell\Open\command  (Default)          C:\Users\j.harlow\AppData\Roaming\Microsoft\Teams\update\msteams...
```

**What just happened.** Even with an empty TI column, this beacon is suspicious because of:
- **prevalence**: one host only;
- **plain HTTP** to a raw-looking domain on port 80, in 2026;
- an **IE 8 user agent** from Windows 11 (RITA's `rare_signature` modifier);
- **POSTs every minute around the clock**, from 09:32 until midnight, long after the user's working day;
- a **multi-MB upload** in the middle (Step 9).

The first three things to check on the endpoint:
1. **Which process** owns the connections (Sysmon event 3 / `DeviceNetworkEvents`): here `msteamsupd.exe`
   in `AppData\Roaming`, not the real Teams path you saw in Step 3.
2. **How that process got there**: its parent and its file creation (PowerShell after an Excel macro,
   lesson 04) and its hash (submit to VirusTotal or a sandbox).
3. **Persistence and other hosts**: Run keys or scheduled tasks pointing at it, and whether any other
   host has the same hash or contacts the same destination. Here a **Run key `TeamsUpdater`** (09:31:52)
   starts it at every logon; the second registry write (10:10:20, `ms-settings\Shell\Open\command`) is the
   fodhelper UAC-bypass hijack that launched it again with higher rights. Lesson 04 showed the hash on one
   device only.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `where RemoteIP == "203.0.113.66"` | Defender connections to the C2 IP (no domain or TI needed). |
| `by DeviceName, InitiatingProcessFileName, InitiatingProcessFolderPath` | Which device, which program, from which folder. |
| `DeviceRegistryEvents` | Defender's registry changes. |
| `where RegistryValueData has "msteamsupd.exe"` | Registry values whose data mentions the implant. |
| `RegistryKey`, `RegistryValueName`, `RegistryValueData` | Where the value is, its name, and what it points to. |

**How this leads to the next step.** One RITA column stayed at 0 for every row: **Long Connection
Score**. Is nothing long-lived, or is RITA not looking?

---

### Step 12 - Long connections: where RITA is blind

**The idea.** Some C2 and interactive sessions keep **one** connection open for a long time instead of
many short ones. RITA has a long-connection analysis for that, but its score is 0 for every row here. Two
reasons: RITA looks for connections lasting **an hour or more**, and the lab's RITA config filters
external-to-internal traffic (`filter_external_to_internal: true` in `stacks/rita/config.hjson`). Zeek
has every connection's `duration`, so you can hunt directly.

**What we're going to do.** Find the longest connections to port 22 (SSH) on WEB-01.

**Do it.** In the Splunk search bar (All time):

```spl
`zeek(conn)` id.resp_p=22 | sort - duration | head 3 | table _time id.orig_h id.resp_h duration orig_bytes resp_bytes
```
<!-- expect: 198.51.100.23; 10.10.30.5 -->

**What you should see.**

```
_time                          id.orig_h      id.resp_h   duration             orig_bytes  resp_bytes
-----------------------------  -------------  ----------  -------------------  ----------  ----------
2026-12-09T02:06:30.102+00:00  198.51.100.23  10.10.30.5  1301.5082190036774   7522        15042
2026-12-09T09:05:02.000+00:00  10.10.20.11    10.10.30.5  0.17966294288635254  18033       52038
2026-12-09T02:06:08.493+00:00  198.51.100.23  10.10.30.5  0.14997410774230957  1720        2142
```

**What just happened.** At **02:06:30**, **198.51.100.23** held an SSH session to WEB-01 (10.10.30.5) for
**about 1,300 seconds (~22 minutes)**. That is the interactive session right after its brute force
succeeded as `deploy` (lesson 05, Step 12: `Accepted password for deploy` at 02:06:31). The hundreds of
failed attempts before it each lasted a fraction of a second (the third row is one of them).

RITA scored nothing here because the session was **inbound** (filtered out by the lab's config) and
shorter than RITA's hour-long threshold. Another reason to hunt in Zeek directly. Lesson 08 follows this
session on the host with Wazuh.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `id.resp_p=22` | Connections to port 22 (SSH). |
| `sort - duration` | Longest first. |
| `head 3` | The top three. |
| `table _time id.orig_h id.resp_h duration orig_bytes resp_bytes` | When, who, to where, how long (seconds), bytes each way. |

**How this leads to the next step.** You have hunted the network with three tools: Zeek, Suricata and
RITA. Lesson 08 moves back to the hosts with **Wazuh**, and follows the attacker into WEB-01.

---

## What you learned

- RITA imports Zeek's TSV logs and scores each pair on **timing, data size and coverage**; results are in
  `data\out\network\rita.csv` and in the `.\lab rita view` TUI.
- A high **Beacon Score** means regular, not malicious: the C2 scored **0.994** (with a threat-intel match
  and a rare user agent), but six benign **Teams presence** pairs also scored High (0.907-0.971) and Outlook
  scored Medium.
- Timing alone ties the C2 and Teams (CV ~0.07 both). **Prevalence** (1 host vs 6) separates them;
  **threat intel**, the **user agent** and the **process path** confirm.
- The coefficient of variation (stdev / mean of the gaps) is a simple, unit-free beacon measure you can
  compute in SPL (`streamstats`) and KQL (`prev()` with a pair guard).
- One outlier (the 3.2 MB upload) wrecks mean and stdev; the median stays at 319 bytes. Use robust
  statistics, and look at the outlier.
- DNS tunnels show up as **many subdomains** (636), not as beacons; short bursts score low on timing.
- RITA's long-connection view missed the 22-minute inbound SSH session; Zeek's `duration` found it.

## Practice on your own

**Challenge 1.** In PowerShell, count RITA's rows per severity. How many rows are not rated at all?

<details><summary>Answer</summary>

In the PowerShell window where `$rita` is loaded (Step 1):

```powershell
$rita | Group-Object Severity | Format-Table Name, Count
```

```
Name   Count
----   -----
High       7
Medium     7
None      30
```

30 of 44 rows are `None`: most pairs are not beacon-like at all. The 14 rated rows are 1 C2, 6 Teams,
6 Outlook and the DNS tunnel domain.
</details>

**Challenge 2.** In KQL, count connections to the C2 IP per hour. What does the shape tell you?

<details><summary>Answer</summary>

```kql
Zeek_Conn_CL
| where id_resp_h == "203.0.113.66"
| summarize Connections = count() by Hour = bin(TimeGenerated, 1h)
| order by Hour asc
```
<!-- expect: 09:00:00; 23:00:00; 63 -->

15 hours, from the 09:00 hour (28 connections, it started at 09:32) to the 23:00 hour, with 58-63
connections every hour. A flat line at 60 per hour, evenings included: a machine, not a person. (The 63 in
the 10:00 hour includes the extra upload and download connections.)
</details>

**Challenge 3.** Prevalence from DNS: which internal hosts looked up `sync.cloudmetrics-api.test`, and
which looked up `presence.teams.microsoft.com`?

<details><summary>Answer</summary>

```spl
`zeek(dns)` query="sync.cloudmetrics-api.test" | stats count by id.orig_h
```
<!-- expect: 10.10.20.57; 158 -->

```spl
`zeek(dns)` query="presence.teams.microsoft.com" | stats count by id.orig_h
```
<!-- expect: 10.10.20.11; 10.10.20.71 -->

Only 10.10.20.57 resolved the C2 domain (158 lookups). All six workstations resolved the Teams presence
domain (2-6 lookups each). The same long-tail picture as Step 8, from a different log.
</details>

## Clean up

When you finish, run in PowerShell in `C:\Users\omara\soc-lab`:

```powershell
.\lab lesson stop 07
```

This stops lesson 07's services, resets the lesson's state and frees memory. Your data is kept, so the next start is quick. To also delete the stored data, so the
next `.\lab lesson start 07` rebuilds everything (including the RITA results) from scratch, add `--wipe`:

```powershell
.\lab lesson stop 07 --wipe
```

Check with `.\lab status` that the containers are gone.

## Next lesson: [08 - Wazuh HIDS](08-wazuh-hids.md)
