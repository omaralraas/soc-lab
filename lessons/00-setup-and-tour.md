# Lesson 00 - Setup and lab tour

Your first day at the SOC of **Meridian Freight**. No hunting yet: you check that every tool works,
learn where each one lives, and meet the company you are defending.

## What you'll learn

- Check the lab's health and see which parts are running
- Open Splunk and the KQL console and count what data each one holds
- Ask the same question in SPL and in KQL and compare the answers
- Run queries from PowerShell instead of the browser
- Find a high-severity alert in Wazuh
- Know what `generate`, `network`, `load`, `down` and `--wipe` do, so you never lose data by accident

## Tools

- PowerShell, in the folder `$HOME\soc-lab`, and the lab launcher `.\lab`. `$HOME` is your user folder
  (e.g. `C:\Users\you`); the lessons assume you cloned the lab there. If you put it somewhere else,
  use your own folder wherever a lesson says `$HOME\soc-lab`.
- Docker Desktop (it runs every tool in a container)
- Splunk Web http://localhost:8000 (`admin` / `SocLab!2026`)
- KQL console http://localhost:5000/kql (no login)
- Wazuh dashboard https://localhost:8443 (`admin` / `SecretPassword`)

## Time

45-60 minutes

## Before you start

1. Open **PowerShell** (Start menu, type `PowerShell`, press Enter) and go to the lab folder. Every
   `.\lab` command in this course is typed here:

   ```powershell
   cd $HOME\soc-lab
   .\lab lesson start 00
   ```

   `.\lab lesson start 00` starts only the services this lesson needs (and stops the ones it doesn't, to
   save memory), prepares the lesson's data, and prints **Ready** followed by the URLs to open. The first
   time it can take about 5 minutes. Wait for **Ready** before you continue.

2. Check what is running, still in PowerShell in `$HOME\soc-lab`:

   ```powershell
   .\lab status
   ```

   You want to see `soclab-splunk`, `soclab-kusto` and `soclab-soar` with `Up` next to them. Step 2
   explains this output line by line.

> **`.\lab`, not `lab`.** PowerShell only runs programs from the current folder if you put `.\` in front.
> If you see "The term 'lab' is not recognized", you typed `lab` or you are not in `$HOME\soc-lab`.

## New words

| Word | Meaning |
|---|---|
| **Container** | A small, isolated box that runs one program (Splunk, Kusto, Wazuh...). Docker runs the containers. |
| **Stack** | The group of containers that make up one tool. The Wazuh stack is three containers. |
| **SIEM** | Security Information and Event Management: the system that collects logs and lets you search them (Splunk, Microsoft Sentinel). |
| **Index** (Splunk) | A named bucket of events, like `sysmon` or `zeek`. You choose it with `index=sysmon`. |
| **Table** (KQL) | KQL's equivalent of an index, like `DeviceProcessEvents`. |
| **SPL** | Search Processing Language, Splunk's query language. |
| **KQL** | Kusto Query Language, used by Microsoft Sentinel and Defender XDR. |
| **UTC** | Coordinated Universal Time. Every timestamp in this lab is UTC. |
| **Time picker** | The drop-down next to a search bar that limits which time range is searched. |
| **Scenario day** | The simulated day of logs you investigate. It is always **yesterday**. |

---

### Step 1 - Check the machine

**The idea.** When a security tool "just doesn't start", the cause is almost always one of three
things: Docker is not running, there is not enough memory, or another program is using the port the tool
needs. A health check finds those in seconds instead of an hour of guessing.

**What we're going to do.** Run the lab's built-in health check and read every line it prints.

**Do it.** In PowerShell, in `$HOME\soc-lab`:

```powershell
.\lab doctor
```

**What you should see.**

```text
Docker
  [ OK ] engine 29.5.3 - 12 CPUs, 9.7 GB RAM
  [ OK ] vm.max_map_count = 262144 (Wazuh indexer OK)
Images
  [ OK ] Splunk
  [ OK ] Kusto emulator (KQL)
  ...
  [ OK ] Wazuh dashboard
Ports (free or used by the lab)
  [ OK ] 8000 Splunk Web (in use)
  [ OK ] 8089 Splunk REST (in use)
  ...
  [ OK ] 5000 SOAR / lab console (in use)
Lab data
  [ OK ] scenario generated
  [ OK ] network sensors ran (Zeek/Suricata)

All good.
```

**What just happened.** The doctor checked four areas:

- **Docker**: the engine runs, and it may use 12 CPUs and **9.7 GB of RAM** (the file
  `$HOME\.wslconfig` gives Docker 10 GB). `vm.max_map_count = 262144` is a Linux kernel
  setting the Wazuh indexer needs; below 262144 the indexer refuses to start.
- **Images**: the downloaded "templates" each container is built from. A `[WARN]` here only means it
  will download on first start.
- **Ports**: `(in use)` next to a lab port is good: it means the lab is using it. A `[WARN]` would mean
  another program has taken the port.
- **Lab data**: the scenario day has been generated and the network sensors have processed it.

`[ OK ]` is fine, `[WARN]` is worth reading, `[FAIL]` comes with a `fix:` line telling you what to do.
Write down the RAM figure and whether `vm.max_map_count` is OK: you need both in step 8.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `.\` | "Run the program in this folder." PowerShell needs it for local programs. |
| `lab` | The lab launcher (`lab.cmd`). The first time, it creates the Python environment in `.venv`. |
| `doctor` | The sub-command: check Docker, memory, `vm.max_map_count`, images, ports and data. |

**How this leads to the next step.** The doctor says the machine *can* run the lab. It does not say
which tools are running right now. That is the next question.

---

### Step 2 - See what is running

**The idea.** Each tool runs in one or more Docker containers, and every lab container's name starts
with `soclab-`. Knowing what is running tells you which URLs will work and how much memory you are using.

**What we're going to do.** List the running lab containers and the URLs they serve.

**Do it.** In PowerShell, in `$HOME\soc-lab`:

```powershell
.\lab status
```

**What you should see.** (Your list depends on what the lesson started. This is a machine with
everything running.)

```text
  soclab-kusto                     Up 11 hours
  soclab-ollama                    Up 6 hours
  soclab-soar                      Up About an hour
  soclab-splunk                    Up 11 hours (healthy)
  soclab-wazuh-dashboard           Up 6 hours
  soclab-wazuh-indexer             Up 6 hours
  soclab-wazuh-manager             Up 6 hours

  Splunk Web      http://localhost:8000   (admin / SocLab!2026)
  Kusto (KQL)     http://localhost:8080   (query it in the console at http://localhost:5000/kql)
  Wazuh dashboard https://localhost:8443  (admin / SecretPassword)
  Ollama (AI)     http://localhost:11434   (lab ai kql "...")
  SOAR + KQL      http://localhost:5000    (cases, playbooks, Logs/KQL console)
```

**What just happened.** The top block is one line per container: its name and how long it has been
up. `(healthy)` means Splunk passed its own internal check. The bottom block prints the URL (and login)
of every stack that is up.

| Container | Tool |
|---|---|
| `soclab-splunk` | Splunk (SPL) |
| `soclab-kusto` | The Kusto engine behind the Sentinel and Defender XDR tables (KQL) |
| `soclab-soar` | The SOAR and the KQL "Logs" console on port 5000 |
| `soclab-wazuh-manager`, `-indexer`, `-dashboard` | Wazuh (three containers, one stack) |
| `soclab-ollama` | The local AI model (lesson 13) |

If nothing runs you see ``No lab containers running. Start one with e.g. `lab start splunk`.``

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `.\lab` | The lab launcher in this folder. |
| `status` | Lists containers whose name starts with `soclab-`, then the URL of each running stack. |

**How this leads to the next step.** You now know where each tool lives. Before opening any of them,
you need to know *what* you are protecting: the company, its machines and its people.

---

### Step 3 - Meet Meridian Freight

**The idea.** An analyst who doesn't know the environment cannot tell normal from strange. "A
PowerShell script on a file server" means nothing until you know what that server is for and who uses
it. Every SOC keeps a short briefing like this for new analysts.

**What we're going to do.** Open the scenario briefing and learn the hosts, users and normal activity.

**Do it.** In PowerShell, in `$HOME\soc-lab`:

```powershell
code docs\scenario-briefing.md
```

**What you should see.** VS Code opens the file. The key part is this table:

```text
| Host        | IP          | Role                               | Primary user                     |
| DC01        | 10.10.10.10 | Domain controller + internal DNS   | -                                |
| SRV-FILE-01 | 10.10.10.20 | File server (Finance share)        | -                                |
| WS-FIN-07   | 10.10.20.57 | Workstation                        | j.harlow (Accounts Payable)      |
| WS-FIN-02   | 10.10.20.52 | Workstation                        | p.nakamura (Finance)             |
| WS-FIN-04   | 10.10.20.54 | Workstation                        | d.whitfield (Finance Manager)    |
| WS-HR-03    | 10.10.20.33 | Workstation                        | a.okafor (HR)                    |
| WS-SALES-11 | 10.10.20.71 | Workstation                        | t.brennan (Sales)                |
| WS-IT-01    | 10.10.20.11 | Admin workstation                  | m.reyes (Systems Administrator)  |
| WEB-01      | 10.10.30.5  | Public web server (Ubuntu, nginx)  | -                                |
```

**What just happened.** You now know the playing field:

- Domain `meridian.local` (old-style name `MERIDIAN`), email addresses end in `@meridianfreight.com`.
- The office reaches the internet from **192.0.2.10**.
- **Normal business**: Office, browsers, Teams and Outlook all day; an **SCCM agent runs a PowerShell
  health check every hour**; IT (m.reyes) uses RDP, PsExec, SSH and scripts; the website gets visitors
  and the odd scanner. Remember these - several "suspicious" things later turn out to be on this list.
- All logs are **UTC** and cover yesterday from 00:00 to 24:00. Because the day is always yesterday, in
  every tool set the time picker to **All time** (or **Last 7 days**). "Last 24 hours" can miss events.

Something bad happened yesterday. Finding out what is the rest of the course.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `code` | Opens VS Code (the editor). |
| `docs\scenario-briefing.md` | The file to open, relative to the folder you are in. |

**How this leads to the next step.** You know the hosts. Now look at the logs those hosts produced,
starting with the biggest tool: Splunk.

---

### Step 4 - Splunk first look: what data is there?

**The idea.** Before searching, an analyst checks *which* data exists and *how much*. If an index is
empty, every search against it returns nothing, and you might wrongly conclude "nothing happened".

**What we're going to do.** Log in to Splunk and count the events in every lab index.

**Do it.** Open http://localhost:8000 and log in as `admin` / `SocLab!2026`. Click **Apps → Search &
Reporting**. Set the time picker (the drop-down to the right of the search bar) to **All time**. Paste
this into the search bar and press Enter:

```spl
| tstats count where index=* by index
```
<!-- expect: sysmon; wineventlog; zeek; suricata; linux; azure; email; web; defender -->

**What you should see.**

```text
index        count
-----------  -----
azure        92
defender     6
email        168
linux        1106
suricata     7195
sysmon       2864
web          393
wineventlog  801
zeek         10678
```

**What just happened.** Nine indexes, about 23,300 events in total:

| Index | What it holds |
|---|---|
| `zeek` (10,678) | Network connections, DNS, HTTP, TLS seen by the Zeek sensor |
| `suricata` (7,195) | Suricata IDS alerts and network records |
| `sysmon` (2,864) | Sysmon: processes, network, files, registry, DNS on Windows hosts |
| `linux` (1,106) | The web server's SSH/sudo log |
| `wineventlog` (801) | Windows Security, System and Defender logs |
| `web` (393) | nginx access log of the public website |
| `email` (168) | Microsoft 365 message trace |
| `azure` (92) | Entra ID (Azure AD) sign-ins |
| `defender` (6) | Defender XDR alerts |

The network sensors produce the most events. The endpoint (Sysmon) data is smaller but much richer.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `\|` at the start | A search that starts with `\|` begins with a *generating command* instead of reading raw events. |
| `tstats` | Counts from the index summary data instead of reading every event, which is why it is instant. |
| `count` | The statistic to compute: number of events. |
| `where index=*` | All your indexes. `*` does not include Splunk's internal ones (they start with `_`). |
| `by index` | One row per index. |

**How this leads to the next step.** Splunk is one SIEM. Many SOCs use Microsoft Sentinel and
Defender XDR instead, which use KQL. The same logs are loaded into a local Kusto engine: let's check
that side too.

---

### Step 5 - KQL first look: tables and functions

**The idea.** In KQL, data lives in **tables** with fixed column names. Sentinel and Defender XDR use
well-known table names (`SigninLogs`, `DeviceProcessEvents`...), so queries you learn here work in a
real workspace. KQL also has **functions**: saved queries you call by name, like Splunk macros.

**What we're going to do.** Count the rows in every table, then look at the functions.

**Do it.** Open the KQL console at http://localhost:5000/kql. Delete the example text in the big box,
paste this, and press **Run** (or Ctrl+Enter):

```kql
union withsource=TableName *
| summarize Rows = count() by TableName
| order by Rows desc
```
<!-- expect: Suricata_CL; Zeek_Conn_CL; DeviceNetworkEvents; SigninLogs; SecurityEvent -->

**What you should see.** (25 rows, trimmed.)

```text
TableName                    Rows
---------------------------  ----
Suricata_CL                  6756
Zeek_Conn_CL                 4333
Event                        2868
DeviceNetworkEvents          2171
Zeek_Files_CL                2146
...
SecurityEvent                797
DeviceProcessEvents          582
...
SigninLogs                   92
...
Zeek_Notice_CL               3
```

**What just happened.** The three biggest tables are `Suricata_CL`, `Zeek_Conn_CL` and `Event`. Three
families of tables:

- Names ending in **`_CL`** are "custom logs". In real Sentinel that suffix marks data you bring
  yourself (here: Zeek and Suricata).
- **`Device*`, `Email*`, `Alert*`** are Defender XDR "advanced hunting" tables.
- **`SecurityEvent`, `SigninLogs`, `Syslog`, `Event`** are classic Sentinel tables.

The left sidebar lists 26 tables; the query shows 25 because `SecurityIncident` is empty (no rows,
so `union` has nothing to count). Scroll to the bottom of the sidebar: under **Functions** you find
`Sysmon()` (pulls Sysmon fields out of the raw `Event` table), `SystemEvents()` (the same for the
Windows System log) and `_GetWatchlist()` (emulates Sentinel watchlists). A function is used like a
table. Try it:

```kql
Sysmon
| summarize Events = count() by EventID
| order by EventID asc
```
<!-- expect: 582; 946; 939 -->

```text
EventID  Events
-------  ------
1        582
3        946
10       1
11       293
12       1
13       102
22       939
```

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `union *` | Stacks every table into one big result. |
| `withsource=TableName` | Adds a column `TableName` saying which table each row came from. |
| `\| summarize Rows = count() by TableName` | Counts rows per table and names the count column `Rows`. |
| `\| order by Rows desc` | Biggest first (`desc` = descending). |
| `Sysmon` | Calls the `Sysmon` function; its output behaves like a table. |
| `summarize Events = count() by EventID` | One row per Sysmon event type, with how many there are. |

**How this leads to the next step.** Both SIEMs hold the same day. Do they give the same answer to the
same question? That is worth checking before you trust either.

---

### Step 6 - Same question, two languages

**The idea.** Real SOCs often have two products that see the same thing (for example Sysmon in Splunk
and Defender for Endpoint in Sentinel). When their numbers disagree, you need to know why before you
trust a count in a report.

**What we're going to do.** Answer "how many processes were started on each host?" in SPL and in KQL.

**Do it.** In Splunk (Search & Reporting, time picker **All time**):

```spl
index=sysmon EventID=1 | stats count by Computer | sort - count
```
<!-- expect: WS-FIN-07.meridian.local; DC01.meridian.local -->

Then in the KQL console (http://localhost:5000/kql):

```kql
DeviceProcessEvents
| summarize Processes = count() by DeviceName
| order by Processes desc
```
<!-- expect: ws-fin-07.meridian.local; dc01.meridian.local -->

**What you should see.**

```text
Splunk                            KQL
Computer                    count DeviceName                  Processes
WS-FIN-07.meridian.local    106   ws-fin-07.meridian.local    106
WS-IT-01.meridian.local     93    ws-it-01.meridian.local     93
WS-SALES-11.meridian.local  85    ws-sales-11.meridian.local  85
WS-HR-03.meridian.local     78    ws-hr-03.meridian.local     78
WS-FIN-02.meridian.local    75    ws-fin-04.meridian.local    75
WS-FIN-04.meridian.local    75    ws-fin-02.meridian.local    75
SRV-FILE-01.meridian.local  40    srv-file-01.meridian.local  40
DC01.meridian.local         30    dc01.meridian.local         30
```

**What just happened.** The counts match: both come from the same endpoints. **WS-FIN-07 is the
busiest host with 106** process starts - j.harlow's workstation. Keep that in mind.

Notice the host name format: Sysmon writes `WS-FIN-07.meridian.local`, Defender writes lower case
`ws-fin-07.meridian.local`. In real life two products disagree because they have different collection
rules (a Sysmon config filters events, Defender keeps its own sampling), different clocks, and different
ideas of what a "process" or a "host" is. Always know which source you are counting.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `index=sysmon` | Search only the Sysmon index. |
| `EventID=1` | Sysmon event 1 = "process created". |
| `\| stats count by Computer` | Count events per value of the `Computer` field (the host name). |
| `\| sort - count` | Sort by `count`, highest first (`-` means descending). |
| `DeviceProcessEvents` | Defender XDR's table of process starts (one row per process). |
| `\| summarize Processes = count() by DeviceName` | KQL's `stats count by`; the column is named `Processes`. |
| `\| order by Processes desc` | KQL's `sort - count`. |

**How this leads to the next step.** Clicking around a browser is fine for exploring, but for a quick
count it is faster to stay in the terminal. The lab can run both languages from PowerShell.

---

### Step 7 - Run queries from PowerShell

**The idea.** A command-line query is quick, easy to repeat, and can be put in a script. Many
analysts keep a terminal open next to the SIEM for exactly this.

**What we're going to do.** Run one SPL and one KQL query from PowerShell.

**Do it.** In PowerShell, in `$HOME\soc-lab`:

```powershell
.\lab spl "index=linux sourcetype=linux_secure action=failure | stats count by src | sort - count | head 3"
.\lab kql "SigninLogs | summarize count() by ResultType"
```

**What you should see.**

```text
src            count
-------------  -----
198.51.100.23  411
103.236.98.21  6
45.99.24.156   5

ResultType  count_
----------  ------
0           49
50126       40
50034       3
```

**What just happened.** The first query counts failed SSH logins on the web server per source IP:
**198.51.100.23 failed 411 times**, far more than anyone else (an SSH brute-force, a later lesson).
The second counts Entra ID sign-in results: `0` is success, `50126` is "wrong password" (40 times),
`50034` is "user does not exist". `.\lab spl` always searches **All time**, so you don't need a time picker.

The terminal is handy for quick counts, for scripts, and when the browser is busy. The web UI is better
for exploring fields, timelines and charts.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `.\lab spl "..."` | Sends the SPL between the double quotes to Splunk and prints the table. |
| `index=linux sourcetype=linux_secure` | The Linux auth log. |
| `action=failure` | Only failed logins (`action` is a field the lab app creates). |
| `stats count by src` / `sort - count` / `head 3` | Count per source IP, biggest first, keep 3 rows. |
| `.\lab kql "..."` | Sends the KQL to the Kusto engine. |
| `SigninLogs \| summarize count() by ResultType` | Count sign-ins per result code. KQL names the column `count_`. |
| `"..."` (double quotes) | Keep the whole query as one argument, so PowerShell does not treat `\|` as its own pipe. If the query itself contains `"`, wrap it in single quotes instead: `.\lab spl 'index=sysmon Image="*\\powershell.exe" \| stats count'`. |

**How this leads to the next step.** You now have Splunk and Kusto working. Each one costs memory, and
the next tool, Wazuh, is the heaviest. Time to see what everything costs.

---

### Step 8 - Plan your memory

**The idea.** The laptop has 16 GB of RAM and Docker gets 10 GB of it. Run too many stacks at once and
everything slows down or containers restart. Knowing what each stack costs lets you plan.

**What we're going to do.** Take one snapshot of how much memory each container uses.

**Do it.** In PowerShell (any folder):

```powershell
docker stats --no-stream
```

**What you should see.** (Columns trimmed.)

```text
NAME                     CPU %     MEM USAGE / LIMIT     MEM %
soclab-ollama            0.00%     2.833GiB / 9.712GiB   29.17%
soclab-wazuh-dashboard   0.12%     183.7MiB / 1GiB       17.94%
soclab-wazuh-manager     5.42%     512MiB / 1.5GiB       33.33%
soclab-wazuh-indexer     0.84%     1.262GiB / 2GiB       63.10%
soclab-soar              0.15%     54.73MiB / 512MiB     10.69%
soclab-splunk            15.00%    1.53GiB / 4GiB        38.24%
soclab-kusto             0.27%     578.3MiB / 4GiB       14.12%
```

**What just happened.** `MEM USAGE` is what the container uses now; `LIMIT` is the most it may use.
Here the AI model (`soclab-ollama`) uses the most because a model was loaded in memory; it frees that
after 5 idle minutes. Without it, **Splunk** is normally the biggest (1.5-3 GB), then the **Wazuh
indexer** (~1.3-1.5 GB, it is Java), then **Kusto** (0.6-2 GB). Rough steady-state costs:

| Stack | RAM |
|---|---|
| Splunk | ~2.5 GB |
| Kusto | ~2 GB |
| Wazuh (3 containers) | ~4 GB |
| RITA | ~0.7 GB |
| AI (Ollama) | ~1 GB plus GPU |

Two "profiles" cover almost the whole course:

- **SIEM profile:** Splunk + Kusto + SOAR (lessons 02-07, 09, 12-14)
- **HIDS profile:** Wazuh + Kusto, or Wazuh + Splunk (lesson 08)

Splunk and Kusto together are fine. Wazuh plus one other is fine. All three plus the AI is too much
when the laptop is busy. `.\lab lesson start NN` picks the right profile for you.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `docker stats` | Live CPU, memory, network and disk use of every running container. |
| `--no-stream` | Print one snapshot and exit (without it, it refreshes until you press Ctrl+C). |

**How this leads to the next step.** With a memory plan, you can safely open the last tool on the
tour: Wazuh, the host-based intrusion detection system.

---

### Step 9 - Wazuh: find a high-severity alert

**The idea.** Wazuh is a HIDS (host-based intrusion detection system): agents on each host send logs,
and Wazuh rules turn suspicious lines into **alerts** with a **level** from 0 to 15. Level 12 and above
means "look at this now". Wazuh is a "second opinion" next to the SIEM.

**What we're going to do.** Open the Wazuh dashboard and list alerts of level 12 or higher.

**Do it.** First check Wazuh is running. In PowerShell, in `$HOME\soc-lab`:

```powershell
.\lab status
```

If you don't see the three `soclab-wazuh-*` containers, start Wazuh (if the laptop is slow, stop Kusto
first with `.\lab down kusto`; the first start takes a few minutes):

```powershell
.\lab start wazuh
```

Then open https://localhost:8443 in the browser. You get a certificate warning because the lab uses a
self-signed certificate: click **Advanced → Continue to localhost**. Log in as `admin` /
`SecretPassword`. Open the menu (☰, top left) → **Threat intelligence → Threat Hunting** (or
**Discover** with the `wazuh-alerts-*` index pattern). Set the time range to **Last 7 days**, then type
this into the search bar and press Enter:

```text
rule.level >= 12
```

**What you should see.** Alerts like these (the description column, trimmed):

```text
rule.id  level  description
100111   14     LSASS dumped with comsvcs.dll MiniDump on WS-FIN-07.meridian.local
100130   13     C:\Windows\System32\rundll32.exe opened LSASS with 0x1FFFFF on WS-FIN-07.meridian.local
100141   13     DNS tunnelling: 20+ long-label DNS queries in 2 minutes from SRV-FILE-01.meridian.local
40112    12     Multiple authentication failures followed by a success.
100210   12     Webshell command via /uploads/img.php?c=cat%20/etc/passwd from 198.51.100.23
100110   12     Office application ...\EXCEL.EXE started C:\Windows\System32\cmd.exe on WS-FIN-07.meridian.local
100151   12     Security audit log cleared on SRV-FILE-01.meridian.local
```

**What just happened.** Any one of these is a correct answer: write down its rule ID, level and
description. Rules **100100-100299** are the lab's own custom rules in
`detections/wazuh/local_rules.xml`; lower numbers such as **40112** come from Wazuh's built-in ruleset.

Why "Last 7 days" and not "All time" like Splunk? Wazuh stamps alerts with the time it *processed* the
replayed logs, not yesterday's event time. If you see nothing, widen the time range.

Look at the hosts in those descriptions: WS-FIN-07 (busiest host in step 6) and SRV-FILE-01 again.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `.\lab start wazuh` | Starts the three Wazuh containers, waits until they are ready, then replays the scenario logs into Wazuh. |
| `rule.level` | The alert's severity field (0-15). |
| `>= 12` | Greater than or equal to 12. |

**How this leads to the next step.** You have now touched every tool. Before working with the data for
real, you must know where it comes from, so you never delete or duplicate it by accident.

---

### Step 10 - Understand the data lifecycle

**The idea.** All the lab data is *generated* by a program, not recorded from a real company. Knowing
which command creates what lets you rebuild the lab, and tells you which numbers will stay the same.

**What we're going to do.** Look at the generator's options and at the data folder. Do **not** run
`lab generate` now: it would rebuild the data while the SIEMs hold the old copy.

**Do it.** In PowerShell, in `$HOME\soc-lab`:

```powershell
.\lab generate --help
Get-ChildItem data\out
Select-String -Path labctl\scenario\generate.py -Pattern "def default_base" -Context 0,3
```

**What you should see.**

```text
usage: lab generate [-h] [--seed SEED]

options:
  -h, --help   show this help message and exit
  --seed SEED

Mode  Name          Length
----  ----          ------
d---- kusto
d---- network
d---- splunk
d---- wazuh
d---- wazuh-live
-a--- scenario.json 12321

> labctl\scenario\generate.py:15:def default_base() -> datetime:
  labctl\scenario\generate.py:16:    """Midnight UTC yesterday: the whole incident day lies in the past, times of day are stable."""
  labctl\scenario\generate.py:17:    today = datetime.now(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
  labctl\scenario\generate.py:18:    return today - timedelta(days=1)
```

**What just happened.** Three commands make up the lifecycle:

- **`lab generate`** builds the incident day from a fixed random **seed** (default 1337) and writes every
  format into `data\out\`: one folder per destination (`splunk`, `kusto`, `wazuh`...) and
  `scenario.json`, the ground truth. `default_base()` sets the day to **midnight UTC yesterday**. So if
  you run it tomorrow, the **date** moves, but times of day, hosts, users, hashes, counts and IPs are
  identical. A different `--seed` would build a different day.
- **`lab network`** runs Zeek and Suricata on the packet capture `data\out\network\lab.pcap` (61.5 MB)
  and converts their output for Splunk and KQL (and runs RITA unless `--no-rita`).
- **`lab load splunk --force`** deletes the lab events in Splunk and loads `data\out` again. Use it after
  regenerating. Without `--force` it refuses to load twice ("Splunk already holds 23,303 lab events. Use
  --force to wipe the lab indexes and reload.") so you never get duplicates.

`lab start splunk` and `lab start sentinel` run `generate` and `network` for you the first time.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `.\lab generate --help` | Shows the options of `generate` without running it. |
| `Get-ChildItem data\out` | Lists the folder (PowerShell's `dir`/`ls`). |
| `Select-String -Path <file> -Pattern "..."` | Searches a file for text (PowerShell's `grep`). Here the file is `labctl\scenario\generate.py`. |
| `-Context 0,3` | Also print 0 lines before and 3 lines after each match. |

**How this leads to the next step.** Generating and loading create data. The last thing to learn is
how to stop the tools at the end of a session without destroying that data.

---

### Step 11 - Stop and start safely

**The idea.** Stopping a container and deleting its data are two very different things. A wrong flag
at the end of a session can mean reloading everything next time.

**What we're going to do.** Read the options of `lab down` and learn when to use `--wipe`. Just read
it: don't stop anything yet (the Clean up section at the end does that).

**Do it.** In PowerShell, in `$HOME\soc-lab`:

```powershell
.\lab down --help
```

**What you should see.**

```text
usage: lab down [-h] [--wipe]
                {splunk,kusto,wazuh,rita,ai,soar,all}
                [{splunk,kusto,wazuh,rita,ai,soar,all} ...]

positional arguments:
  {splunk,kusto,wazuh,rita,ai,soar,all}

options:
  -h, --help            show this help message and exit
  --wipe
```

**What just happened.** `lab down` takes one or more stack names (or `all`) and one optional flag:

- **`.\lab down splunk`** stops the Splunk container but keeps its Docker **volume** (the disk where
  Splunk stores its indexes). Next time `up`/`start` brings it back with all data. **Use this at the end
  of a study session.**
- **`.\lab down splunk --wipe`** also deletes the volume: Splunk forgets everything and starts fresh, so
  you would have to load the data again. Use it only when you *want* a clean slate (for example, the
  Splunk trial license expired).

The same idea applies to the lesson commands: `.\lab lesson stop NN` stops and frees memory,
`--wipe` also deletes stored data.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `down` | Stop the named stacks (`docker compose down`). |
| `{splunk,kusto,...,all}` | Which stacks; `all` means every lab stack. |
| `--wipe` | Also delete the stacks' data volumes (`docker compose down -v`). |
| `--help` | Print the usage and exit without doing anything. |

**How this leads to the next step.** You can now start, check, use and stop every tool. The next
lesson teaches the way detection teams manage their rules: git.

---

## What you learned

- `.\lab doctor` checks Docker, memory, `vm.max_map_count`, images, ports and data; `.\lab status` shows
  what runs and the URLs.
- Meridian Freight: 9 hosts, domain `meridian.local`, egress 192.0.2.10, SCCM health checks every hour,
  IT uses RDP/PsExec. All times UTC, the scenario day is yesterday: use **All time**.
- Splunk holds nine indexes (zeek and suricata biggest); `| tstats count where index=* by index` counts
  them instantly.
- The Kusto side has 26 tables (`_CL` custom logs, `Device*` Defender XDR, classic Sentinel tables) and
  three functions (`Sysmon`, `SystemEvents`, `_GetWatchlist`).
- SPL and KQL agree here (WS-FIN-07: 106 processes), but host names are written differently. Always
  know your source.
- `.\lab spl "..."` / `.\lab kql "..."` run queries from the terminal.
- Plan memory with `docker stats --no-stream`: SIEM profile vs HIDS profile.
- Wazuh alerts of level 12+ already point at WS-FIN-07 and SRV-FILE-01.
- `generate` (seed 1337, day = yesterday), `network`, `load --force`; `down` keeps data, `--wipe`
  deletes it.

## Practice on your own

**1. How many events does the `web` index hold, and what is its sourcetype?** (Splunk, All time.)

<details><summary>Answer</summary>

```spl
| tstats count where index=web by sourcetype
```
<!-- expect: access_combined; 393 -->

393 events of sourcetype `access_combined` (the standard nginx/Apache access log format).
</details>

**2. How many rows does the `SigninLogs` table have?** (KQL console.)

<details><summary>Answer</summary>

```kql
SigninLogs
| count
```
<!-- expect: 92 -->

92 rows, the same as the `azure` index in Splunk.
</details>

**3. Which host starts the *fewest* processes?** (Splunk.)

<details><summary>Answer</summary>

```spl
index=sysmon EventID=1 | stats count by Computer | sort count | head 1
```
<!-- expect: DC01.meridian.local; 30 -->

`DC01.meridian.local` with 30. `sort count` (no minus) sorts smallest first. A domain controller runs
few user programs, so that is normal.
</details>

**4. What does `.\lab status` print when nothing is running?**

<details><summary>Answer</summary>

``No lab containers running. Start one with e.g. `lab start splunk`.`` (it comes from `labctl\stacks.py`).
</details>

## Clean up

When you are done with this lesson, in PowerShell in `$HOME\soc-lab`:

```powershell
.\lab lesson stop 00
```

This stops the services this lesson started, resets the lesson's state and frees the memory. Your data
is kept, so the next `.\lab lesson start` is quick. `.\lab lesson stop 00 --wipe` also deletes the
stored data, so the next start rebuilds everything from scratch (slower; use it only when you want a
clean slate).

## Next lesson: [01 - Git and GitHub for detection engineers](01-git-and-github.md)
