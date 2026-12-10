# Lesson 05 - Zeek network forensics

Lessons 02-04 looked at the day from the endpoints. Now you look at the wire. A network sensor watched
all internet and core traffic and recorded it in a capture file (a **pcap**). **Zeek** turned that
capture into tidy logs: one row per connection, per HTTP request, per DNS query, per file. You will
confirm the endpoint story from the network, and find what only the network can show: byte counts,
servers, DNS paths.

## What you'll learn

- What each Zeek log holds (`conn`, `http`, `dns`, `ssl`, `ssh`, `files`, `notice`, `weird`)
- How to find exfiltration by bytes sent, and a beacon by the gaps between connections
- A classic Splunk trap: Zeek field names that clash with Splunk's own fields
- How the lab's custom Zeek scripts raise notices, and how to read one
- How to find DNS tunnelling, and what TLS shows you without decryption
- How a responder works with Zeek logs on the command line, without a SIEM

## Tools

- **Splunk** at http://localhost:8000 (user `admin`, password `SocLab!2026`), index `zeek`
- The **KQL console** at http://localhost:5000/kql, tables `Zeek_Conn_CL`, `Zeek_Http_CL`,
  `Zeek_Dns_CL`, `Zeek_Ssl_CL`, `Zeek_Files_CL`, `Zeek_Notice_CL`
- **Docker** with the `zeek/zeek:8.0` image, for `zeek-cut`
- **VS Code**, to read a Zeek script

## Time

90-120 minutes.

## Before you start

1. **Start this lesson's services.** Open PowerShell, go to the lab folder and run:

   ```powershell
   cd C:\Users\omara\soc-lab
   .\lab lesson start 05
   ```

   This starts only what lesson 05 needs (Splunk, the Kusto engine and the KQL console) and stops the
   other services to save memory. It also prepares the data: the logs, the Zeek and Suricata output,
   and the Splunk and Kusto loads. When it prints **Ready** with the URLs, you can begin.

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

3. **Open Splunk the right way.** Go to http://localhost:8000 and log in. Open **Search & Reporting**.
   Every SPL block in this lesson goes into the search bar at the top. **Before your first search, set
   the time picker (right of the search bar) to `All time`**: the scenario day is in the past, and the
   default "Last 24 hours" may miss it. Press **Enter** to run. Searches that end in `stats` or `table`
   show their result on the **Statistics** tab.

4. **KQL blocks** go into the KQL console at http://localhost:5000/kql: clear the box (Ctrl+A,
   Delete), paste, press **Ctrl+Enter**.

5. **How to read the outputs.** Outputs are shown as text tables, captured with `.\lab spl` and
   `.\lab kql`. Long values are cut and end with `...`. The terminal prints `_time` as
   `2026-12-09T11:22:05.156+00:00`; the Splunk page shows the same moment as `2026-12-09 11:22:05.156`.
   All times are **UTC**. The scenario day is "yesterday" from when your lab data was generated; your
   date may differ from `2026-12-09`, but every time of day is the same.

## New words

| Word | Meaning |
|---|---|
| **pcap** | A packet capture file: a recording of network traffic. The lab's is `data\out\network\lab.pcap`. |
| **Zeek** | A passive network monitor. It reads traffic and writes one log per protocol. It never blocks anything. |
| **Originator / responder** | Zeek's words for client and server. `id.orig_h` = client IP, `id.resp_h` = server IP, `_p` = port. |
| **uid** | Zeek's ID for one connection. The same `uid` appears in `conn.log`, `http.log` and `files.log`, so you can link them. |
| **Exfiltration** | Stealing data by sending it out of the network. |
| **Beacon** | Malware connecting to its server on a timer ("phoning home"). |
| **C2** | Command and control: the attacker's server that the malware talks to. |
| **SNI** | Server Name Indication: the website name a client sends in clear text at the start of a TLS (HTTPS) connection. |
| **DNS tunnelling** | Hiding data inside DNS queries, for example as long random-looking names. |
| **Macro (Splunk)** | A saved piece of search. `` `zeek(conn)` `` expands to `index=zeek sourcetype="zeek:conn"`. |

---

### Step 1 - Inventory: what does Zeek log?

**The idea.** Zeek writes a separate log per protocol. In Splunk each log is a **sourcetype** in the
`zeek` index (`zeek:conn`, `zeek:http`, ...). Knowing the logs and their sizes tells you which questions
you can answer. Every row carries a `uid`, so rows about the same connection can be linked across logs.

**What we're going to do.** Count Zeek entries per log.

**Do it.** In the Splunk search bar (time picker **All time**):

```spl
index=zeek | stats count by sourcetype | sort - count
```
<!-- expect: zeek:conn; 4333; zeek:files; zeek:http; zeek:notice -->

**What you should see.** 9 rows on the Statistics tab:

```
sourcetype   count
-----------  -----
zeek:conn    4333
zeek:files   2146
zeek:http    1280
zeek:ssl     1278
zeek:dns     1190
zeek:ssh     439
zeek:weird   8
zeek:notice  3
zeek:pe      1
```

**What just happened.** Each log answers a different question:

| Log | Entries | What it holds |
|---|---|---|
| conn | 4,333 | one row per TCP/UDP connection: who, to whom, port, bytes, duration, state |
| files | 2,146 | every file seen inside a protocol (here HTTP bodies), with MIME type and hashes |
| http | 1,280 | HTTP requests: method, host, URI, user agent, status, body sizes |
| ssl | 1,278 | TLS handshakes: version, cipher, server name (SNI) |
| dns | 1,190 | DNS queries and answers |
| ssh | 439 | SSH sessions: client and server banners |
| weird | 8 | protocol oddities Zeek noticed (malformed or unexpected traffic) |
| notice | 3 | alerts raised by Zeek scripts (the lab's detections) |
| pe | 1 | details of Windows executables (.exe) seen in transfers |

The same logs exist as files: JSON in `data\out\network\zeek\` (what Splunk and Kusto loaded) and
classic tab-separated text in `data\out\network\zeek-tsv\` (you use those in Step 13).

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `index=zeek` | All events in the `zeek` index. |
| `\|` | Sends the events to the next command. |
| `stats count by sourcetype` | Counts events per sourcetype (per Zeek log). |
| `sort - count` | Sorts by `count`, biggest first (`-` = descending). |

**How this leads to the next step.** `conn.log` is the biggest and most basic log: who talked to whom
and how much. Start there, with the oldest exfiltration question: who sends the most data out?

---

### Step 2 - Who sends the most data out?

**The idea.** Normal workstations **download** far more than they upload: web pages, mail, updates.
A client that **uploads** a lot, to one rare external IP, is a classic exfiltration pattern. In
`conn.log`, `orig_bytes` is what the client sent and `resp_bytes` what the server sent back.
`local_orig` / `local_resp` say whether each side is inside the company network (10.0.0.0/8).

**What we're going to do.** Rank internal hosts by bytes sent to the internet, then rank external
destinations by bytes received from us.

**Do it.** In the Splunk search bar (All time), first the senders:

```spl
`zeek(conn)` local_orig=true local_resp=false
| stats count sum(orig_bytes) AS bytes_out sum(resp_bytes) AS bytes_in by id.orig_h
| sort - bytes_out | head 5
```
<!-- expect: 10.10.20.57; 1081 -->

Then the destinations:

```spl
`zeek(conn)` local_orig=true local_resp=false
| stats sum(orig_bytes) AS bytes_out count by id.resp_h service
| sort - bytes_out | head 5
```
<!-- expect: 203.0.113.66; 3476199; 867 -->

**What you should see.** First search:

```
id.orig_h    count  bytes_out  bytes_in
-----------  -----  ---------  --------
10.10.20.57  1081   3705464    4352888
10.10.20.11  235    260185     4105881
10.10.20.52  216    231945     4195964
10.10.20.71  208    225422     3710995
10.10.20.54  210    223358     3937707
```

Second search:

```
id.resp_h     service  bytes_out  count
------------  -------  ---------  -----
203.0.113.66  http     3476199    867
52.96.88.146  ssl      669699     346
52.114.88.29  ssl      439493     706
203.0.113.53  dns      55222      636
20.42.65.92   ssl      36496      35
```

**What just happened.** **10.10.20.57 (WS-FIN-07)** sent about **3.7 MB** out, more than ten times any
other workstation (they each send about 0.25 MB). Almost all of it, **3.48 MB in 867 connections**, went to
**203.0.113.66 over plain HTTP**. The next destinations are Microsoft services over TLS (`ssl`) used by
every workstation, and 203.0.113.53 over DNS, which you will meet in Step 10.

The pair **10.10.20.57 -> 203.0.113.66** stands out: upload-heavy, one rare external IP, plain HTTP. (All
connections in the lab end normally, `conn_state` = `SF`, because the capture is clean.)

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `` `zeek(conn)` `` | Macro: expands to `index=zeek sourcetype="zeek:conn"`. The backticks are part of it. |
| `local_orig=true local_resp=false` | Client inside, server outside: traffic from us to the internet. |
| `stats count sum(orig_bytes) AS bytes_out sum(resp_bytes) AS bytes_in by id.orig_h` | Per client IP: number of connections, total bytes sent, total bytes received. `AS` renames a result. |
| `id.orig_h` | The client IP. In Splunk, Zeek's field names keep their dots. |
| `by id.resp_h service` | Second search: per server IP and protocol. |
| `sort - bytes_out \| head 5` | Biggest senders first, keep the top 5. |

**How this leads to the next step.** You know the C2 IP. Zeek's `http.log` also has the C2's **domain**
in a field called `host`. Searching for it looks easy, but there is a trap.

---

### Step 3 - A field-name trap: `host`

**The idea.** Splunk gives **every** event a few built-in fields of its own: `host` (the machine that sent
the log), `source` (the file it came from), `sourcetype`, `index`. Zeek's `http.log` also has a field
called `host`: the HTTP Host header, which is the website name. Two fields, one name. In the base search,
`host=...` matches **Splunk's** field.

**What we're going to do.** Run the "obvious" search, see it fail, and find out why.

**Do it.** In the Splunk search bar (All time), first the search that looks right:

```spl
`zeek(http)` host="sync.cloudmetrics-api.test" | stats count
```
<!-- expect: 0 -->

Then look at what `host` really holds:

```spl
`zeek(http)` | stats count by host
```
<!-- expect: zeek-sensor -->

**What you should see.** First search:

```
count
-----
0
```

Second search:

```
host         count
-----------  -----
zeek-sensor  1280
```

**What just happened.** Zero results, although Step 2 showed 867 connections to that server. The second
search explains it: for Splunk, the `host` of all 1,280 HTTP events is **`zeek-sensor`**, the name of the
machine that sent the logs. `host="sync.cloudmetrics-api.test"` asked "events sent by a machine called
sync.cloudmetrics-api.test", and there are none.

The search did not error. It returned a confident, wrong zero. That is the dangerous kind of mistake:
always sanity-check a zero against something you already know.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `` `zeek(http)` `` | Expands to `index=zeek sourcetype="zeek:http"`. |
| `host="sync.cloudmetrics-api.test"` | In the base search, this filters Splunk's built-in `host` field, not Zeek's. |
| `stats count` | One number: how many events matched. With no matches it still returns one row, `0`. |
| `stats count by host` | Shows which values `host` has, and how often. |

**How this leads to the next step.** Now that you know the cause, fix the search, two different ways.

---

### Step 4 - Fix the trap two ways

**The idea.** Two ways around a name clash: (1) skip the field and search the **raw text** of the event,
or (2) pull the JSON key out yourself under a **new, unique name** with `spath`. Real Zeek add-ons for
Splunk rename clashing fields for exactly this reason.

**What we're going to do.** Count the C2 requests with a raw-text search, then list the top HTTP hosts
with `spath`.

**Do it.** In the Splunk search bar (All time), fix 1, a raw-text term:

```spl
`zeek(http)` "sync.cloudmetrics-api.test" | stats count by method uri
```
<!-- expect: /api/v2/telemetry; 865 -->

Fix 2, `spath` into a new field name:

```spl
`zeek(http)` | spath output=http_host path=host | stats count by http_host | sort - count | head 5
```
<!-- expect: sync.cloudmetrics-api.test; 867; files.dropzone-share.test -->

**What you should see.** Fix 1:

```
method  uri                count
------  -----------------  -----
GET     /api/v2/res/pe     1
POST    /api/v2/telemetry  865
POST    /api/v2/upload     1
```

Fix 2:

```
http_host                   count
--------------------------  -----
sync.cloudmetrics-api.test  867
www.meridianfreight.com     393
ocsp.digicert.com           10
ctldl.windowsupdate.com     8
files.dropzone-share.test   2
```

**What just happened.** Both fixes work. The C2 domain had **867** HTTP requests (865 + 1 + 1). It is the
busiest HTTP destination of the day, more than the company's own website. `files.dropzone-share.test`,
the stager server from lesson 04, shows up with 2 requests.

**Bonus: `files.log` has the same problem with `source`.** Zeek's `files.log` has a field `source` (the
protocol the file came over, `HTTP`), which clashes with Splunk's `source` (the log file path). When you
show it, you get both values in one field, and filtering on it fails:

```spl
`zeek(files)` mime_type="application/x-dosexec" | table _time source mime_type
```
<!-- expect: HTTP; /opt/zeek/logs/files.log -->

```
_time                          source                    mime_type
-----------------------------  ------------------------  ---------------------
2026-12-09T09:31:46.094+00:00  /opt/zeek/logs/files.log  application/x-dosexec
                               HTTP
```

And `` `zeek(files)` source="HTTP" | stats count `` returns `0`, although every row says `"source":"HTTP"`.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `"sync.cloudmetrics-api.test"` | A quoted term on its own: search the raw text of each event for it. |
| `stats count by method uri` | Count per HTTP method and URI. |
| `spath` | Reads JSON from the raw event. |
| `path=host` | The JSON key to read (Zeek's `host`). |
| `output=http_host` | Store it in a new field with a name nothing else uses. |
| `table _time source mime_type` | Shows these fields; a field with two values shows both, stacked. |
| `mime_type="application/x-dosexec"` | Files that are Windows executables. |

**How this leads to the next step.** You have the C2's URIs. Next, look at *how* the malware talks:
method, user agent and status per URI.

---

### Step 5 - C2 over HTTP: the user agent gives it away

**The idea.** The **user agent** is a short text every HTTP client sends to say what it is (browser,
version, operating system). Malware often hard-codes one, and gets it wrong. A user agent that no
normal machine in the company uses is one of the cheapest, best network hunts.

**What we're going to do.** For the C2's API paths, count requests by method, URI, user agent and status.

**Do it.** In the Splunk search bar (All time):

```spl
`zeek(http)` uri="/api/v2/*" | stats count by method uri user_agent status_code
```
<!-- expect: POST; /api/v2/telemetry; 865; MSIE 8.0; /api/v2/upload; /api/v2/res/pe -->

**What you should see.**

```
method  uri                user_agent                                                       status_code  count
------  -----------------  ---------------------------------------------------------------  -----------  -----
GET     /api/v2/res/pe     Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.1; Trident/4.0)  200          1
POST    /api/v2/telemetry  Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.1; Trident/4.0)  200          865
POST    /api/v2/upload     Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.1; Trident/4.0)  200          1
```

**What just happened.** Three kinds of request:
- **865 `POST /api/v2/telemetry`**: the check-ins (beacons), one a minute.
- **1 `POST /api/v2/upload`**: data sent out (Step 9 looks at it).
- **1 `GET /api/v2/res/pe`**: a resource fetched from the C2.

All use `Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.1; Trident/4.0)`: **Internet Explorer 8 on
Windows 7**. IE 8 was retired more than a decade ago, and the company's PCs run Windows 11. No real browser
on these hosts sends that. The malware hard-codes an old user agent.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `uri="/api/v2/*"` | URIs that start with `/api/v2/`. In Splunk, `*` is a wildcard in field values. |
| `stats count by method uri user_agent status_code` | One row per combination of these four fields, with how many requests had it. |
| `status_code` | The server's HTTP answer. `200` = OK. |

**How this leads to the next step.** Before the beacon, the implant had to be downloaded. The lab
ships Zeek scripts that flag suspicious downloads. Let's see what they caught.

---

### Step 6 - Downloads without a User-Agent: Zeek's own notices

**The idea.** Zeek is programmable. Scripts can watch traffic and raise a **notice** (an alert) into
`notice.log`. The lab adds two scripts from `detections/zeek/`:
`http-download-no-ua.zeek` raises `HTTPDownload::No_User_Agent` when an internal host downloads a
script or executable from the internet **without a User-Agent header** (browsers always send one; .NET
`WebClient`, many loaders and stagers do not), and `dns-tunnel.zeek` raises
`DNSTunnel::Long_Label_Burst` (Step 14 reads it).

**What we're going to do.** Show the notices, then the matching `http.log` rows.

**Do it.** In the Splunk search bar (All time), first the notices:

```spl
`zeek(notice)` | table _time note msg src
```
<!-- expect: HTTPDownload::No_User_Agent; DNSTunnel::Long_Label_Burst -->

Then the HTTP requests that had no user agent at all:

```spl
`zeek(http)` NOT user_agent=* | table _time id.orig_h id.resp_h uri method status_code
```
<!-- expect: /a.ps1; /dl/msteamsupd.exe; 203.0.113.80 -->

**What you should see.** Notices (msg cut):

```
_time                          note                         msg                                                                         src
-----------------------------  ---------------------------  --------------------------------------------------------------------------  -----------
2026-12-09T11:22:05.156+00:00  DNSTunnel::Long_Label_Burst  10.10.10.20 sent 50+ DNS queries with labels >= 40 chars for *.exfil-dns...  10.10.10.20
2026-12-09T09:31:46.038+00:00  HTTPDownload::No_User_Agent  10.10.20.57 downloaded files.dropzone-share.test/dl/msteamsupd.exe wit...  10.10.20.57
2026-12-09T09:31:43.231+00:00  HTTPDownload::No_User_Agent  10.10.20.57 downloaded files.dropzone-share.test/a.ps1 with no User-Agent  10.10.20.57
```

HTTP rows:

```
_time                          id.orig_h    id.resp_h     uri                 method  status_code
-----------------------------  -----------  ------------  ------------------  ------  -----------
2026-12-09T09:31:46.038+00:00  10.10.20.57  203.0.113.80  /dl/msteamsupd.exe  GET     200
2026-12-09T09:31:43.231+00:00  10.10.20.57  203.0.113.80  /a.ps1              GET     200
```

**What just happened.** At **09:31:43** and **09:31:46**, 10.10.20.57 fetched `/a.ps1` and
`/dl/msteamsupd.exe` from **files.dropzone-share.test (203.0.113.80)** with **no User-Agent**. That is
the decoded PowerShell from lesson 04 (`(New-Object Net.WebClient).DownloadString(...)`) seen from the
wire: .NET `WebClient` sends no user agent by default. The third notice (11:22, DNS) is for Step 10.

In KQL the same notices are in `Zeek_Notice_CL`.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `` `zeek(notice)` `` | Zeek's notice log: the output of Zeek scripts. |
| `table _time note msg src` | Shows these fields as columns. `note` = notice type, `msg` = text, `src` = the host it is about. |
| `NOT user_agent=*` | `user_agent=*` means "the field exists with any value"; `NOT` flips it: events with **no** user agent. |
| `id.orig_h id.resp_h` | Client and server IP. |

**How this leads to the next step.** Zeek also saw the **files** inside those two responses, and
computed their hashes. Is the executable's hash known bad?

---

### Step 7 - The downloaded files and the implant hash

**The idea.** `files.log` lists every file Zeek saw inside a protocol, with its type (`mime_type`), size
(`seen_bytes`) and hashes (`md5`, `sha256`). A hash lets you check a file against threat intel without
having the file. In KQL, Zeek's dotted names become **underscores** (`id.orig_h` -> `id_orig_h`),
because KQL column names cannot contain dots.

**What we're going to do.** Find the executable in `files.log`, then join its hash with the TI table in KQL.

**Do it.** In the Splunk search bar (All time):

```spl
`zeek(files)` mime_type="application/x-dosexec" | table _time id.orig_h id.resp_h mime_type seen_bytes md5 sha256
```
<!-- expect: 12152; 88a8cccf1402de2accc7ff68c028b073e5d2357421d20f83a95ce9c17a372987 -->

Then in the KQL console (http://localhost:5000/kql):

```kql
Zeek_Files_CL
| where mime_type == "application/x-dosexec"
| join kind=inner (ThreatIntelligenceIndicator | where FileHashType == "SHA256") on $left.sha256 == $right.FileHashValue
| project TimeGenerated, id_orig_h, id_resp_h, seen_bytes, sha256, ThreatType, ConfidenceScore
```
<!-- expect: QuillBeacon implant; 95 -->

**What you should see.** Splunk (hashes cut):

```
_time                          id.orig_h    id.resp_h     mime_type              seen_bytes  md5                               sha256
-----------------------------  -----------  ------------  ---------------------  ----------  --------------------------------  ----------------------------------------------------------------
2026-12-09T09:31:46.094+00:00  10.10.20.57  203.0.113.80  application/x-dosexec  12152       8acfee1f94e177e1cb25ad3afea3f050  88a8cccf1402de2accc7ff68c028b073e5d2357421d20f83a95ce9c17a372987
```

KQL:

```
TimeGenerated                id_orig_h    id_resp_h     seen_bytes  sha256            ThreatType           ConfidenceScore
---------------------------  -----------  ------------  ----------  ----------------  -------------------  ---------------
2026-12-09T09:31:46.094627Z  10.10.20.57  203.0.113.80  12152       88a8cccf1402...   QuillBeacon implant  95
```

**What just happened.** Zeek saw a **12,152-byte Windows executable** coming from 203.0.113.80 at
09:31:46 and hashed it. Its SHA256 `88a8ccc...2987` matches the **QuillBeacon implant** indicator
(confidence 95), and it is the same hash Defender recorded for `msteamsupd.exe` in lesson 04.
Network and endpoint agree.

A detail: the server sent the file **gzip-compressed**. Zeek decompressed it before hashing, which is
why the hash matches the file on disk.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `mime_type="application/x-dosexec"` | Files whose content is a Windows executable (Zeek looks at the bytes, not the name). |
| `seen_bytes` | How many bytes of the file Zeek saw. |
| `md5 sha256` | The file's hashes. |
| `Zeek_Files_CL` | The same `files.log` in Kusto. `_CL` = custom log. |
| `ThreatIntelligenceIndicator \| where FileHashType == "SHA256"` | TI indicators that are SHA256 hashes. |
| `on $left.sha256 == $right.FileHashValue` | Join where Zeek's hash equals the TI hash. |
| `ThreatType`, `ConfidenceScore` | What the indicator is and how sure the feed is (0-100). |

**How this leads to the next step.** After the download the implant started beaconing. Can you measure
the beacon from the network alone?

---

### Step 8 - Beacon math on the wire

**The idea.** A beacon connects on a timer. To measure it you need the **gap** between each connection and
the one before. Splunk's `streamstats` carries a value from the previous event forward; KQL's `prev()`
reads the previous row. The **average** gap is the timer; the **standard deviation** says how much the
gaps vary (small = very regular).

**What we're going to do.** Compute connections, average gap and standard deviation to the C2 IP, in SPL
and in KQL, from Zeek's `conn` log only.

**Do it.** In the Splunk search bar (All time):

```spl
`zeek(conn)` | where 'id.resp_h'="203.0.113.66"
| sort 0 _time
| streamstats current=f last(_time) AS prev
| eval delta=_time-prev
| stats count avg(delta) AS avg_interval stdev(delta) AS stdev_interval by id.orig_h
```
<!-- expect: 10.10.20.57; 867 -->

The same in the KQL console:

```kql
Zeek_Conn_CL
| where id_resp_h == "203.0.113.66"
| order by TimeGenerated asc
| extend Delta = datetime_diff('millisecond', TimeGenerated, prev(TimeGenerated)) / 1000.0
| summarize Connections = count(), AvgInterval = avg(Delta), StdevInterval = stdev(Delta) by id_orig_h
```
<!-- expect: 10.10.20.57; 867 -->

**What you should see.** Splunk:

```
id.orig_h    count  avg_interval       stdev_interval
-----------  -----  -----------------  ------------------
10.10.20.57  867    60.00983268586923  3.9994734066129243
```

KQL:

```
id_orig_h    Connections  AvgInterval         StdevInterval
-----------  -----------  ------------------  -----------------
10.10.20.57  867          60.009832563510344  3.999494812423189
```

**What just happened.** **867 connections**, one every **60.0 seconds** on average, with a standard
deviation of only **~4.0 seconds**: a 60-second timer with a little random jitter. This is exactly what
Sysmon event 3 gave you in lesson 03. Two independent sensors, same answer: that is how you get
confidence.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `where 'id.resp_h'="203.0.113.66"` | In `where` and `eval`, a field name with dots must be in **single quotes**; the value in double quotes. |
| `sort 0 _time` | Oldest first. `0` = sort all events (without it Splunk stops at 10,000). |
| `streamstats current=f last(_time) AS prev` | For each event, the `_time` of the event before it. `current=f` = do not include the current event. |
| `eval delta=_time-prev` | Seconds since the previous connection. |
| `stats count avg(delta) ... stdev(delta) ... by id.orig_h` | Count, average gap and standard deviation per client. |
| `order by TimeGenerated asc` | KQL: sort first; `prev()` only works on sorted rows. |
| `datetime_diff('millisecond', A, B) / 1000.0` | Gap in milliseconds, divided into seconds with decimals. |
| `id_orig_h` | The same field as `id.orig_h`, with underscores in Kusto. |

**How this leads to the next step.** A beacon carries tiny check-ins. But Step 2 showed 3.48 MB going to
the C2. Somewhere there is one much bigger connection.

---

### Step 9 - The big upload

**The idea.** Exfiltration often happens over the C2 channel itself (ATT&CK T1041). Look for a single
connection to the C2 that sent far more than a check-in. The `uid` then links that connection in
`conn.log` to its HTTP request in `http.log`.

**What we're going to do.** Find connections to the C2 that sent over 1 MB, then the matching HTTP upload.

**Do it.** In the Splunk search bar (All time):

```spl
`zeek(conn)` | where 'id.resp_h'="203.0.113.66" AND orig_bytes>1000000
| table _time id.orig_h id.resp_h orig_bytes resp_bytes duration uid
```
<!-- expect: 3200200; 10.10.20.57 -->

Then the HTTP side:

```spl
`zeek(http)` method=POST uri="/api/v2/upload" | table _time id.orig_h uri request_body_len user_agent
```
<!-- expect: 3200000 -->

**What you should see.** First search:

```
_time                          id.orig_h    id.resp_h     orig_bytes  resp_bytes  duration            uid
-----------------------------  -----------  ------------  ----------  ----------  ------------------  ------------------
2026-12-09T10:16:31.000+00:00  10.10.20.57  203.0.113.66  3200200     149         2.1089210510253906  CR0FxB4KA4WBYAqQY3
```

Second search (user agent cut):

```
_time                          id.orig_h    uri             request_body_len  user_agent
-----------------------------  -----------  --------------  ----------------  ---------------------------------------------
2026-12-09T10:16:31.032+00:00  10.10.20.57  /api/v2/upload  3200000           Mozilla/4.0 (compatible; MSIE 8.0; Windows...
```

Your `uid` will be a different random string if Zeek was re-run; that is normal.

**What just happened.** At **10:16:31**, WS-FIN-07 sent **~3.2 MB** to the C2 in about **2 seconds**
(`POST /api/v2/upload`, body 3,200,000 bytes). One minute earlier, at **10:15:03**, rundll32 dumped LSASS
to `C:\Users\Public\lsass.dmp` (lesson 04, Step 9). This is the credential dump **leaving the network**:
ATT&CK T1041, Exfiltration Over C2 Channel.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `where 'id.resp_h'="203.0.113.66" AND orig_bytes>1000000` | Connections to the C2 where the client sent more than 1,000,000 bytes. |
| `orig_bytes` / `resp_bytes` | Bytes sent by the client / by the server. |
| `duration` | Seconds the connection lasted. |
| `uid` | The connection's ID. Search `` `zeek(http)` `` for the same `uid` to get its HTTP row. |
| `method=POST uri="/api/v2/upload"` | The upload request. |
| `request_body_len` | Bytes in the HTTP request body: the uploaded data. |

**How this leads to the next step.** The C2 used HTTP. But Step 2 also showed **636 connections to
203.0.113.53 over DNS**, and Step 6 had a DNS notice. Time to look at DNS.

---

### Step 10 - DNS tunnelling

**The idea.** Every Windows host in the company should ask the **domain controller (10.10.10.10)** to
resolve names. **DNS tunnelling** hides data in DNS queries: the data is encoded into long, random-looking
names like `fmeknlq6s4er....635.t.exfil-dns.test`, and the attacker's DNS server receives every query.
Signs: very long first labels (the part before the first dot), many **unique** names, odd record types
such as `TXT`, and a host talking to an **external resolver** directly.

**What we're going to do.** List the resolvers internal hosts use, then find queries whose first label is
40+ characters, in SPL and KQL.

**Do it.** In the Splunk search bar (All time), first the resolvers:

```spl
`zeek(dns)` | stats count by id.resp_h | sort - count
```
<!-- expect: 203.0.113.53; 10.10.10.10 -->

Then the long labels:

```spl
`zeek(dns)`
| eval first_label=mvindex(split(query, "."), 0), label_len=len(first_label)
| where label_len>=40
| stats count dc(query) AS unique max(label_len) AS longest by id.orig_h id.resp_h qtype_name
```
<!-- expect: 10.10.10.20; 203.0.113.53; TXT; 636; 48 -->

The same in the KQL console:

```kql
Zeek_Dns_CL
| extend FirstLabel = tostring(split(query, ".")[0])
| where strlen(FirstLabel) >= 40
| summarize Queries = count(), Unique = dcount(query) by id_orig_h, id_resp_h, qtype_name
```
<!-- expect: 10.10.10.20; 203.0.113.53; 636 -->

**What you should see.** Resolvers:

```
id.resp_h     count
------------  -----
203.0.113.53  636
10.10.10.10   554
```

Long labels (Splunk):

```
id.orig_h    id.resp_h     qtype_name  count  unique  longest
-----------  ------------  ----------  -----  ------  -------
10.10.10.20  203.0.113.53  TXT         636    636     48
```

KQL:

```
id_orig_h    id_resp_h     qtype_name  Queries  Unique
-----------  ------------  ----------  -------  ------
10.10.10.20  203.0.113.53  TXT         636      636
```

**What just happened.** Two resolvers appear: the domain controller **10.10.10.10** (correct) and
**203.0.113.53**, a resolver on the internet. **SRV-FILE-01 (10.10.10.20)** sent **636 TXT queries,
every one unique**, with 48-character first labels (base32 data) under `t.exfil-dns.test`, from **11:20 to
11:48**. The data rides in the names; the TXT answers carry acknowledgements back. This is the file
server's data being stolen.

Using an external resolver directly is **a finding on its own**: it bypasses the corporate DNS (and any
DNS filtering or logging on DC01). A firewall rule "only DC01 may talk to port 53 on the internet" would
have blocked this channel.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `stats count by id.resp_h` | Queries per DNS server. |
| `split(query, ".")` | Splits a name into its labels: `a.b.c` -> `a`, `b`, `c` (a multivalue field). |
| `mvindex(..., 0)` | Takes the first label. |
| `len(first_label)` | Its length in characters. |
| `where label_len>=40` | Keeps only long first labels. |
| `dc(query) AS unique` | Distinct count: how many different names. |
| `max(label_len) AS longest` | The longest first label. |
| `qtype_name` | DNS record type asked for (A, AAAA, TXT, ...). |
| KQL `tostring(split(query, ".")[0])`, `strlen(...)` | The same: first label, as text, and its length. |

**How this leads to the next step.** DNS and HTTP are readable. Most traffic today is **encrypted**
(TLS). What can Zeek still tell you about it?

---

### Step 11 - TLS without decryption

**The idea.** Zeek cannot read encrypted content. But at the start of a TLS connection the client
sends the **server name** it wants (SNI) in clear text, and both sides agree a TLS version. `ssl.log`
records that. It tells you **which service** a client used, when and how often.

**What we're going to do.** Count TLS sessions and distinct clients per server name, in SPL and KQL.

**Do it.** In the Splunk search bar (All time):

```spl
`zeek(ssl)` | stats count dc(id.orig_h) AS clients values(version) AS versions by server_name | sort - count | head 6
```
<!-- expect: presence.teams.microsoft.com; outlook.office365.com; TLSv12 -->

The same in the KQL console:

```kql
Zeek_Ssl_CL
| summarize Sessions = count(), Clients = dcount(id_orig_h) by server_name
| top 5 by Sessions
```
<!-- expect: presence.teams.microsoft.com; 706 -->

**What you should see.** Splunk:

```
server_name                     count  clients  versions
------------------------------  -----  -------  --------
presence.teams.microsoft.com    706    6        TLSv12
outlook.office365.com           346    6        TLSv12
v10.events.data.microsoft.com   35     6        TLSv12
meridianfreight.sharepoint.com  24     6        TLSv12
login.microsoftonline.com       22     6        TLSv12
teams.microsoft.com             17     5        TLSv12
```

KQL:

```
server_name                     Sessions  Clients
------------------------------  --------  -------
presence.teams.microsoft.com    706       6
outlook.office365.com           346       6
v10.events.data.microsoft.com   35        6
meridianfreight.sharepoint.com  24        6
login.microsoftonline.com       22        6
```

**What just happened.** The encrypted traffic is ordinary business: Teams presence (**706 sessions from 6
clients**), Outlook (346), Windows telemetry, SharePoint, the Entra sign-in page, all from every
workstation.

What SNI can and can't do:
- **Can:** show which service each client asked for, when, how often. Enough to spot rare destinations
  and beacons.
- **Can't:** show what was sent. And SNI can be **faked** (domain fronting) or **hidden** (Encrypted
  Client Hello).

The C2 here used plain HTTP, which is the only reason you could read its URIs at all.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `` `zeek(ssl)` `` | Zeek's TLS log (it is still called `ssl`). |
| `dc(id.orig_h) AS clients` | How many different client IPs. |
| `values(version) AS versions` | The list of distinct TLS versions seen. |
| `by server_name` | One row per SNI. |
| `sort - count \| head 6` | Busiest six. |
| KQL `top 5 by Sessions` | Sort by `Sessions` (biggest first) and keep five, in one step. |

**How this leads to the next step.** One more protocol to check: SSH. It is encrypted too, and the
public web server WEB-01 accepts it from the internet.

---

### Step 12 - SSH from the outside

**The idea.** SSH is encrypted, so Zeek can't see passwords. But each side sends a **banner** first, a
text like `SSH-2.0-OpenSSH_8.9`. Brute-force tools have their own banners (Hydra and similar tools use
the `libssh` library). Whether a login **succeeded** is only in the server's own log: on Linux, the auth
log (`linux_secure` in Splunk).

**What we're going to do.** Count SSH connections by client IP and banner, then check the server's auth log
for accepted logins.

**Do it.** In the Splunk search bar (All time):

```spl
`zeek(ssh)` | stats count by id.orig_h client | sort - count | head 4
```
<!-- expect: 198.51.100.23; SSH-2.0-libssh_0.9.6; 412 -->

Then the server's auth log:

```spl
index=linux sourcetype=linux_secure "Accepted" | table _time user src auth_method
```
<!-- expect: deploy; 198.51.100.23; password; mreyes -->

**What you should see.** Zeek:

```
id.orig_h      client                count
-------------  --------------------  -----
198.51.100.23  SSH-2.0-libssh_0.9.6  412
103.236.98.21  SSH-2.0-Go            6
45.99.24.156   SSH-2.0-Go            5
61.177.53.159  SSH-2.0-Go            5
```

Auth log:

```
_time                          user    src            auth_method
-----------------------------  ------  -------------  -----------
2026-12-09T02:06:31.203+00:00  deploy  198.51.100.23  password
2026-12-09T09:05:03.000+00:00  mreyes  10.10.20.11    publickey
```

**What just happened.** **198.51.100.23** opened **412 SSH connections** to WEB-01 with the
`libssh_0.9.6` banner: a brute-force tool. A few internet scanners show `SSH-2.0-Go` with 5-6
connections each: background noise every public server gets.

The auth log answers "did one get in?": at **02:06:31**, `Accepted password for deploy from
198.51.100.23`. **The brute force succeeded.** The other success is m.reyes from his workstation
(10.10.20.11) with a key, which is normal. Lesson 08 follows this incident in Wazuh.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `` `zeek(ssh)` `` | Zeek's SSH log. |
| `stats count by id.orig_h client` | Connections per client IP and client banner. |
| `index=linux sourcetype=linux_secure` | WEB-01's Linux authentication log. |
| `"Accepted"` | Raw-text term: sshd writes "Accepted password ..." or "Accepted publickey ..." on success. |
| `table _time user src auth_method` | Who logged in, from where, with what. |

**How this leads to the next step.** You have used a SIEM all along. Responders often get only the raw
logs, or a pcap, on a laptop. The next step does the "who talks to whom" overview on the command line.

---

### Step 13 - Command line like a responder: zeek-cut

**The idea.** `zeek-cut` is a small tool that ships with Zeek. It reads Zeek's classic tab-separated
(TSV) logs and prints only the columns you name. Chained with standard Linux tools (`sort`, `uniq`,
`head`) it answers big questions in one line. You don't have Linux tools in Windows, so you run them
inside the Zeek Docker image, with the log folder mounted **read-only**.

**What we're going to do.** Count connections per client, server, port and service, and show the top five.

**Do it.** In PowerShell, in `C:\Users\omara\soc-lab` (type it as one line; Docker must be running):

```powershell
docker run --rm -v "${PWD}\data\out\network\zeek-tsv:/logs:ro" zeek/zeek:8.0 sh -c "cat /logs/conn.log | zeek-cut id.orig_h id.resp_h id.resp_p service | sort | uniq -c | sort -rn | head -5"
```

**What you should see.** After a few seconds, five lines:

```
    867 10.10.20.57	203.0.113.66	80	http
    636 10.10.10.20	203.0.113.53	53	dns
    412 198.51.100.23	10.10.30.5	22	-
    221 10.10.20.57	10.10.10.10	53	dns
    132 198.51.100.200	10.10.30.5	80	http
```

Each line: how many connections, then client, server, port, service (`-` = Zeek did not name it).

**What just happened.** The top "who talks to whom" pairs **are** most of the incident:
1. 867: the **C2 beacon** (WS-FIN-07 to 203.0.113.66:80),
2. 636: the **DNS tunnel** (SRV-FILE-01 to 203.0.113.53:53),
3. 412: the **SSH brute force** against WEB-01,
4. 221: WS-FIN-07's normal DNS lookups to DC01 (busy because of the beacon's name lookups),
5. 132: the **Nikto web scanner** (198.51.100.200) against WEB-01.

Responders work this way on a laptop with a pcap or exported logs when there is no SIEM, when the SIEM
does not have that data, or for a quick look before ingesting. `zeek-cut` works on the TSV format; the
JSON logs are for SIEMs.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `docker run --rm` | Runs a container and deletes it when it finishes. |
| `-v "${PWD}\data\out\network\zeek-tsv:/logs:ro"` | Mounts your TSV log folder inside the container at `/logs`. `${PWD}` = the current folder. `:ro` = read-only, so nothing can change your logs. |
| `zeek/zeek:8.0` | The Zeek image (already downloaded by the lab). |
| `sh -c "..."` | Runs the quoted text as a Linux shell command line inside the container. |
| `cat /logs/conn.log` | Prints the connection log. |
| `zeek-cut id.orig_h id.resp_h id.resp_p service` | Keeps only these four columns (and drops Zeek's `#` header lines). |
| `sort \| uniq -c` | Sorts the lines, then collapses identical lines into one with a count in front. |
| `sort -rn` | Sorts by that count, numerically (`-n`), biggest first (`-r`). |
| `head -5` | First five lines. |

**How this leads to the next step.** Two of these findings (the stager download and the DNS tunnel)
were also flagged by the lab's Zeek scripts. The last step opens one and reads how it works.

---

### Step 14 - Read a detection script: dns-tunnel.zeek

**The idea.** A detection is only as good as its logic. Reading the script tells you what it catches and,
just as important, what it **misses**. `dns-tunnel.zeek` uses Zeek's **SumStats** framework, which
counts things per key over a time window and fires when a threshold is crossed.

**What we're going to do.** Open the script, find what it counts, over what window, and at what threshold,
then decide how to catch a slower tunnel.

**Do it.** In PowerShell, in `C:\Users\omara\soc-lab`, open the file in VS Code:

```powershell
code detections\zeek\dns-tunnel.zeek
```

**What you should see.** The file opens in VS Code. The important parts:

```
export {
    redef enum Notice::Type += { Long_Label_Burst };
    const min_label_len = 40 &redef;
    const query_threshold = 50.0 &redef;
    const window = 10 min &redef;
}

event zeek_init()
    {
    local r = SumStats::Reducer($stream="dnstunnel.long", $apply=set(SumStats::SUM));
    SumStats::create([$name="dns-tunnel",
                      $epoch=window,
                      $reducers=set(r),
                      $threshold=query_threshold,
                      ...
                      $threshold_crossed(key: SumStats::Key, result: SumStats::Result) =
                          {
                          NOTICE([$note=Long_Label_Burst, ...
                          }]);
    }

event dns_request(c: connection, msg: dns_msg, query: string, qtype: count, qclass: count, original_query: string)
    {
    local labels = split_string(query, /\./);
    if ( |labels| < 3 || |labels[0]| < min_label_len )
        return;
    local base = cat(labels[|labels| - 2], ".", labels[|labels| - 1]);
    SumStats::observe("dnstunnel.long", [$host=c$id$orig_h, $str=base], [$num=1]);
    }
```

**What just happened.** Read it bottom-up:
- On every DNS request (`event dns_request`), the script splits the name into labels. If the **first
  label is at least 40 characters** (and the name has 3+ labels), it records one observation with the key
  *(client IP, last two labels of the name)*, for example *(10.10.10.20, exfil-dns.test)*.
- SumStats **sums** those observations per key over a **10-minute window** (`epoch`).
- When a key reaches **50**, `threshold_crossed` raises **`DNSTunnel::Long_Label_Burst`** once. That is
  the 11:22:05 notice from Step 6: two minutes after the tunnel started at 11:20.

**What it misses:** a low-and-slow tunnel (1 query a minute) makes at most 10 per window and never reaches
50. Ways to catch it:
- a longer `window` (for example `6 hr`) with a lower threshold;
- a second SumStats on **unique names per base domain per day**;
- alert on **any internal host other than the DNS server talking to an external port 53**, which needs no
  threshold at all.

To try a change: edit the `&redef` constants, save, run `.\lab network --no-rita` in PowerShell in
`C:\Users\omara\soc-lab` (it re-runs Zeek and Suricata on the pcap; it takes a few minutes), then read
`data\out\network\zeek\notice.log`.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `code detections\zeek\dns-tunnel.zeek` | Opens the file in VS Code. Run it from the lab folder so the relative path works. |
| `const ... &redef` | A setting that other scripts (or you) may override. |
| `redef enum Notice::Type += { Long_Label_Burst }` | Declares a new notice type. Its full name is `DNSTunnel::Long_Label_Burst`. |
| `event dns_request(...)` | Code that runs for every DNS query Zeek sees. |
| `split_string(query, /\./)` | Splits the name at dots. `\|labels[0]\|` = length of the first label. |
| `SumStats::observe(stream, key, value)` | Adds one observation for this key. |
| `SumStats::Reducer(... SumStats::SUM)` | Sums the observations. |
| `$epoch=window` | The counting window: 10 minutes. |
| `$threshold=query_threshold` | Fire at 50. |
| `NOTICE([...])` | Writes the notice into `notice.log`. |

**How this leads to the next step.** Zeek describes traffic; you decide what is bad. The next lesson
uses **Suricata**, an IDS that matches traffic against **signatures** and raises alerts by itself.

---

## What you learned

- Zeek turns a pcap into one log per protocol; `uid` links rows of the same connection across logs.
- `conn.log` finds exfiltration (bytes out per host and destination) and beacons (gaps between
  connections); WS-FIN-07 uploaded 3.48 MB to the C2 in 867 connections, one every 60 s.
- In Splunk, Zeek field names keep their dots (`id.orig_h`; put them in single quotes in `where`/`eval`).
  In KQL they use underscores (`id_orig_h`).
- Splunk's own `host` and `source` fields clash with Zeek's `host` and `source`: search the raw term or
  `spath` the key into a new name.
- The lab's Zeek scripts in `detections/zeek/*.zeek` raise notices: downloads without a User-Agent, and DNS
  tunnel bursts.
- The implant hash (`88a8ccc...2987`) is in Zeek's `files.log` and matches threat intel and the endpoint.
- DNS tunnelling: long unique first labels, TXT queries, and an internal host using an external resolver.
- TLS and SSH are encrypted, but SNI and banners still tell you a lot. Whether an SSH login worked is
  only in the server's auth log.
- `zeek-cut` + `sort | uniq -c` finds the incident's top pairs in one line, without a SIEM.

## Practice on your own

**Challenge 1.** Which three internal hosts sent the most queries to the corporate DNS server
10.10.10.10? Why is the top one so busy?

<details><summary>Answer</summary>

```spl
`zeek(dns)` id.resp_h="10.10.10.10" | stats count by id.orig_h | sort - count | head 3
```
<!-- expect: 10.10.20.57; 221 -->

10.10.20.57 (221), 10.10.20.33 (71), 10.10.20.11 (69). WS-FIN-07 is three times busier than the
others because the implant looks up `sync.cloudmetrics-api.test` again and again.
</details>

**Challenge 2.** What HTTP status codes did the Nikto scanner (198.51.100.200) get back, and what does
that tell you?

<details><summary>Answer</summary>

```spl
`zeek(http)` id.orig_h="198.51.100.200" | stats count by status_code | sort - count
```
<!-- expect: 404; 125; 403 -->

125 x `404` (not found) and 7 x `403` (forbidden): the scanner probed 132 paths and found nothing
useful. Noisy, but not successful.
</details>

**Challenge 3.** Without copying a `uid` by hand, show the `http.log` row of every connection that sent
more than 1 MB. (Hint: a Splunk subsearch in `[ ]` can return the `uid` values for you.)

<details><summary>Answer</summary>

```spl
`zeek(http)` [search `zeek(conn)` orig_bytes>1000000 | fields uid]
| table _time uid id.orig_h method uri request_body_len
```
<!-- expect: /api/v2/upload; 3200000 -->

One row: 10:16:31, `POST /api/v2/upload`, 3,200,000 bytes, from 10.10.20.57. The subsearch runs first
and turns into `uid="..."`, so the outer search finds the matching HTTP request. This is the `uid` pivot
without typing any ID.
</details>

**Challenge 4.** In KQL, find HTTP user agents used by exactly **one** client. Which of them are bad?

<details><summary>Answer</summary>

```kql
Zeek_Http_CL
| where isnotempty(user_agent)
| summarize Requests = count(), Clients = dcount(id_orig_h) by user_agent
| where Clients == 1
| order by Requests desc
```
<!-- expect: MSIE 8.0; Nikto; python-requests/2.31.0 -->

Three, all bad: the implant's IE 8 user agent (867 requests), the Nikto scanner (132) and
`python-requests/2.31.0` (10), which lesson 06 shows driving a webshell on WEB-01. Rare user agents are
a cheap, strong hunt.
</details>

## Clean up

When you finish, run in PowerShell in `C:\Users\omara\soc-lab`:

```powershell
.\lab lesson stop 05
```

This stops lesson 05's services, resets the lesson's state and frees memory. Your data is kept, so the
next start is quick. To also delete the stored data, so the next `.\lab lesson start 05` rebuilds
everything from scratch, add `--wipe`:

```powershell
.\lab lesson stop 05 --wipe
```

Check with `.\lab status` that the containers are gone.

## Next lesson: [06 - Suricata IDS](06-suricata-ids.md)
