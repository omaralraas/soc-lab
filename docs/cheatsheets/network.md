# Zeek, Suricata and RITA quick reference

## Zeek logs (Splunk `index=zeek sourcetype=zeek:<log>`, Kusto `Zeek_<Log>_CL`)
| Log | Key fields | Questions it answers |
|---|---|---|
| conn | `id.orig_h/p`, `id.resp_h/p`, `proto`, `service`, `duration`, `orig_bytes`, `resp_bytes`, `conn_state`, `history` | who talked to whom, how much, how long; beacons, exfil volume |
| dns | `query`, `qtype_name`, `rcode_name`, `answers`, `id.resp_h` | C2 domains, tunnelling (long labels, many unique names), rogue resolvers |
| http | `method`, `host`, `uri`, `user_agent`, `status_code`, `resp_mime_types`, `resp_fuids` | downloads, webshell commands, odd user agents (or none) |
| ssl | `server_name` (SNI), `version`, `cipher`, `established` | destinations of encrypted traffic |
| files | `mime_type`, `md5/sha1/sha256`, `seen_bytes`, `source` | what was transferred; pivot to TI / YARA |
| ssh | `client`, `server` banners, `auth_attempts` | brute-force tools (libssh) |
| notice | `note`, `msg`, `src`, `sub` | output of Zeek scripts (the lab adds two) |
| weird | `name` | protocol oddities |

`conn_state`: `SF` normal, `S0` no reply, `REJ` rejected, `RSTO/RSTR` reset, `OTH` midstream.

Run Zeek yourself:
```powershell
docker run --rm -v ${PWD}\data\out\network:/data -w /data zeek/zeek:8.0 zeek -C -r lab.pcap
docker run --rm -v ${PWD}\data\out\network\zeek-tsv:/z -w /z zeek/zeek:8.0 sh -c "cat conn.log | zeek-cut id.orig_h id.resp_h id.resp_p service | sort | uniq -c | sort -rn | head"
```

## Suricata
* Rule anatomy: `action proto src_ip src_port -> dst_ip dst_port (msg:...; flow:...; <sticky buffer>; content:...; sid:...; rev:...;)`
* Sticky buffers: `http.uri`, `http.user_agent`, `http.method`, `http.header_names`, `dns.query`, `tls.sni`, `file.data`
* `threshold: type limit|threshold|both, track by_src|by_dst, count N, seconds S`
* An `http` rule is evaluated per transaction (at headers); byte-volume logic (`stream_size`) needs a `tcp` rule.
* Output: `eve.json` (`event_type`: alert, http, dns, tls, fileinfo, flow, anomaly), `fast.log`
```powershell
docker run --rm -v ${PWD}\data\out\network:/data jasonish/suricata:8.0.8 -r /data/lab.pcap -S /data/rules/all.rules -l /data/suricata -k none
```

## RITA (v5)
* Beacon score combines timing regularity (interval skew/dispersion), data-size regularity, connection count and duration.
* A high score is not a verdict. Check the **process/destination**: Teams/Outlook/AV heartbeats beacon too.
* Columns: `Beacon Score`, `Long Connection Score`, `Subdomains` and `C2 Over DNS Score` (DNS tunnels), `Threat Intel`, `Prevalence` (share of internal hosts talking to it; low = rare = interesting), `Modifiers` (e.g. rare user agent).
* `lab rita view` opens the TUI (arrows, `/` to search, `?` for help).
