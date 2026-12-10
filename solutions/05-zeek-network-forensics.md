# Solutions · 05 Zeek network forensics

Splunk time picker **All time**. Times are UTC on the scenario day.

## 1. Inventory
```spl
index=zeek | stats count by sourcetype | sort - count
```
<!-- expect: zeek:conn; 4333; zeek:files; zeek:http; zeek:notice -->

| Log | Entries | What it holds |
|---|---|---|
| conn | 4,333 | one row per TCP/UDP connection: who, to whom, port, bytes, duration, state |
| files | ~2,150 | every file seen in a protocol (HTTP bodies here), with MIME type and hashes |
| http | 1,280 | HTTP requests: method, host, URI, user agent, status, body sizes |
| ssl | 1,278 | TLS handshakes: version, cipher, server name (SNI) |
| dns | 1,190 | DNS queries and answers |
| ssh | 439 | SSH sessions: client/server banners |
| weird | 8 | protocol oddities Zeek noticed (malformed or unexpected traffic) |
| notice | 3 | alerts raised by Zeek scripts (the lab's detections) |

## 2. Who sends the most data out?
```spl
`zeek(conn)` local_orig=true local_resp=false
| stats count sum(orig_bytes) AS bytes_out sum(resp_bytes) AS bytes_in by id.orig_h
| sort - bytes_out | head 5
```
<!-- expect: 10.10.20.57; 1081 -->

```spl
`zeek(conn)` local_orig=true local_resp=false
| stats sum(orig_bytes) AS bytes_out count by id.resp_h service
| sort - bytes_out | head 5
```
<!-- expect: 203.0.113.66; 3476199; 867 -->

10.10.20.57 (WS-FIN-07) uploads ~3.7 MB, ten times any other workstation, and almost all of it
(3.48 MB in 867 connections) goes to **203.0.113.66 over plain HTTP**. Normal workstations download far
more than they upload; an upload-heavy client talking to one rare external IP is a classic exfiltration
pattern. (All connections are `conn_state` SF - normal open and close - because the lab capture is clean.)

## 3. A field-name trap
```spl
`zeek(http)` | stats count by host
```
<!-- expect: zeek-sensor -->

Every Splunk event has a built-in `host` field (the machine that sent the log - here `zeek-sensor`).
`host=...` in the base search matches that indexed metadata field, not Zeek's `host` (the HTTP Host header).
Two fixes:

```spl
`zeek(http)` "sync.cloudmetrics-api.test" | stats count by method uri
```
<!-- expect: /api/v2/telemetry; 865 -->

```spl
`zeek(http)` | spath output=http_host path=host | stats count by http_host | sort - count | head 5
```
<!-- expect: sync.cloudmetrics-api.test; 867; files.dropzone-share.test -->

(a raw-text term search, or extracting the JSON key into a new field name with `spath`). Bonus: `files.log`
has a Zeek field `source` (the protocol, `HTTP`) that collides with Splunk's `source` metadata - you get
both values in one multivalue field. Real Zeek add-ons rename these fields for exactly this reason.

## 4. C2 over HTTP
```spl
`zeek(http)` uri="/api/v2/*" | stats count by method uri user_agent status_code
```
<!-- expect: POST; /api/v2/telemetry; 865; MSIE 8.0; /api/v2/upload; /api/v2/res/pe -->

865 `POST /api/v2/telemetry` (check-ins), 1 `POST /api/v2/upload` and 1 `GET /api/v2/res/pe`, all with
`Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.1; Trident/4.0)`: Internet Explorer 8 on Windows 7. IE 8 was
retired more than a decade ago and the hosts run Windows 11 - the malware hard-codes an old user agent. Rare
user agents are one of the best cheap network hunts.

## 5. Downloads without a User-Agent
```spl
`zeek(notice)` | table _time note msg src
```
<!-- expect: HTTPDownload::No_User_Agent; DNSTunnel::Long_Label_Burst -->

```spl
`zeek(http)` NOT user_agent=* | table _time id.orig_h id.resp_h uri method status_code
```
<!-- expect: /a.ps1; /dl/msteamsupd.exe; 203.0.113.80 -->

```spl
`zeek(files)` mime_type="application/x-dosexec" | table _time id.orig_h id.resp_h mime_type seen_bytes md5 sha256
```
<!-- expect: 12152; 88a8cccf1402de2accc7ff68c028b073e5d2357421d20f83a95ce9c17a372987 -->

```kql
Zeek_Files_CL
| where mime_type == "application/x-dosexec"
| join kind=inner (ThreatIntelligenceIndicator | where FileHashType == "SHA256") on $left.sha256 == $right.FileHashValue
| project TimeGenerated, id_orig_h, id_resp_h, seen_bytes, sha256, ThreatType, ConfidenceScore
```
<!-- expect: QuillBeacon implant; 95 -->

At 09:31:43 and 09:31:46, 10.10.20.57 fetched `/a.ps1` (text/plain, 537 bytes) and `/dl/msteamsupd.exe`
(`application/x-dosexec`, 12,152 bytes) from files.dropzone-share.test (203.0.113.80) **with no User-Agent
header** - .NET `WebClient` does not send one by default; browsers always do. Zeek hashed the decompressed
response (the server sent it gzip-compressed), and the SHA256 matches the **QuillBeacon implant** indicator
and the hash Sysmon recorded. Network and endpoint agree.

## 6. Beacon math on the wire
```spl
`zeek(conn)` | where 'id.resp_h'="203.0.113.66"
| sort 0 _time
| streamstats current=f last(_time) AS prev
| eval delta=_time-prev
| stats count avg(delta) AS avg_interval stdev(delta) AS stdev_interval by id.orig_h
```
<!-- expect: 10.10.20.57; 867 -->

```kql
Zeek_Conn_CL
| where id_resp_h == "203.0.113.66"
| order by TimeGenerated asc
| extend Delta = datetime_diff('millisecond', TimeGenerated, prev(TimeGenerated)) / 1000.0
| summarize Connections = count(), AvgInterval = avg(Delta), StdevInterval = stdev(Delta) by id_orig_h
```
<!-- expect: 10.10.20.57; 867 -->

867 connections, average **60.0 s**, standard deviation **~4.0 s** - exactly what Sysmon EID 3 gave in
module 03. Two independent sensors, same answer: that is how you get confidence.

## 7. The big upload
```spl
`zeek(conn)` | where 'id.resp_h'="203.0.113.66" AND orig_bytes>1000000
| table _time id.orig_h id.resp_h orig_bytes resp_bytes duration uid
```
<!-- expect: 3200200; 10.10.20.57 -->

```spl
`zeek(http)` method=POST uri="/api/v2/upload" | table _time id.orig_h uri request_body_len user_agent
```
<!-- expect: 3200000 -->

10:16:31, ~3.2 MB in about 2 seconds (`POST /api/v2/upload`, body 3,200,000 bytes). One minute earlier
(10:15:03) rundll32 dumped LSASS to `C:\Users\Public\lsass.dmp` - this is the dump leaving the network
(T1041 Exfiltration Over C2 Channel). Use the `uid` to pivot between conn.log and http.log rows of the same
connection.

## 8. DNS tunnelling
```spl
`zeek(dns)` | stats count by id.resp_h | sort - count
```
<!-- expect: 203.0.113.53; 10.10.10.10 -->

```spl
`zeek(dns)`
| eval first_label=mvindex(split(query, "."), 0), label_len=len(first_label)
| where label_len>=40
| stats count dc(query) AS unique max(label_len) AS longest by id.orig_h id.resp_h qtype_name
```
<!-- expect: 10.10.10.20; 203.0.113.53; TXT; 636; 48 -->

```kql
Zeek_Dns_CL
| extend FirstLabel = tostring(split(query, ".")[0])
| where strlen(FirstLabel) >= 40
| summarize Queries = count(), Unique = dcount(query) by id_orig_h, id_resp_h, qtype_name
```
<!-- expect: 10.10.10.20; 203.0.113.53; 636 -->

Two resolvers appear: the domain controller **10.10.10.10** (correct - every Windows host should use it) and
**203.0.113.53**, an internet resolver. SRV-FILE-01 (10.10.10.20) sent **636 TXT queries, every one unique**,
with 48-character base32 first labels under `t.exfil-dns.test`, from 11:20 to 11:48. The data is encoded in
the names; the answers carry acknowledgements. Using an external resolver directly is itself a finding:
it bypasses the corporate DNS (and any DNS filtering or logging on DC01). A firewall rule "only DC01 may talk
to port 53 on the internet" would have stopped this channel.

## 9. TLS without decryption
```spl
`zeek(ssl)` | stats count dc(id.orig_h) AS clients values(version) AS versions by server_name | sort - count | head 6
```
<!-- expect: presence.teams.microsoft.com; outlook.office365.com; TLSv12 -->

```kql
Zeek_Ssl_CL
| summarize Sessions = count(), Clients = dcount(id_orig_h) by server_name
| top 5 by Sessions
```
<!-- expect: presence.teams.microsoft.com; 706 -->

Teams presence (706 sessions from 6 clients), Outlook (346), Windows telemetry, SharePoint, Entra sign-in.
SNI tells you **which service** a client asked for, when, and how often - enough to spot rare destinations and
beacons. It does not tell you what was sent, and SNI can be faked (domain fronting) or hidden (Encrypted
Client Hello). The C2 here used plain HTTP, which is why you could read its URIs at all.

## 10. SSH from the outside
```spl
`zeek(ssh)` | stats count by id.orig_h client | sort - count | head 4
```
<!-- expect: 198.51.100.23; SSH-2.0-libssh_0.9.6; 412 -->

```spl
index=linux sourcetype=linux_secure "Accepted" | table _time user src auth_method
```
<!-- expect: deploy; 198.51.100.23; password; mreyes -->

**198.51.100.23** opened 412 SSH connections with the `libssh_0.9.6` banner (brute-force tools such as Hydra
use libssh); a handful of internet scanners show `SSH-2.0-Go`. Zeek only sees encrypted SSH, so check the
server's auth log: at **02:06:31** `Accepted password for deploy from 198.51.100.23` - the brute force
succeeded. (The other success is m.reyes from his workstation with a key, which is normal.) Module 08 covers
this incident in Wazuh.

## 11. Command line like a responder
```powershell
docker run --rm -v "${PWD}\data\out\network\zeek-tsv:/logs:ro" zeek/zeek:8.0 sh -c `
  "cat /logs/conn.log | zeek-cut id.orig_h id.resp_h id.resp_p service | sort | uniq -c | sort -rn | head -5"
```
Expected top five:
```
    867 10.10.20.57    203.0.113.66   80  http
    636 10.10.10.20    203.0.113.53   53  dns
    412 198.51.100.23  10.10.30.5     22  -
    221 10.10.20.57    10.10.10.10    53  dns
    132 198.51.100.200 10.10.30.5     80  http
```
The C2, the DNS tunnel, the SSH brute force and the web scanner are the top four "who talks to whom" pairs -
a one-liner that finds most of the incident. Responders work this way on a laptop with a pcap or exported
logs when there is no SIEM, when the SIEM does not have that data, or for a quick look before ingesting.
(`zeek-cut` works on the TSV format; the JSON logs are for SIEMs.)

## 12. Read a detection script
`DNSTunnel` hooks `dns_request`. For each query whose **first label is at least 40 characters** it calls
`SumStats::observe` with the key *(client IP, last two labels of the name)*. The SumStats reducer **sums**
those observations per key over a **10-minute epoch**; when a key reaches **50**, `threshold_crossed` raises
`DNSTunnel::Long_Label_Burst` once. A low-and-slow tunnel (1 query a minute) never reaches 50 in 10 minutes.
Options: lengthen `window` (e.g. `6 hr`) with a lower threshold, add a second SumStats on *unique names per
base domain per day*, or alert on any internal host other than the DNS server talking to an external port 53
(which needs no threshold at all). Change the `&redef` constants, run `.\lab network --no-rita`, and check
`data/out/network/zeek/notice.log`.
