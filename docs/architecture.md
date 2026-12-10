# Architecture

## Data: one incident, many views

`labctl/scenario/` builds the day as a list of **canonical events** (process start, DNS lookup,
connection, logon, file, registry, sign-in, email...). Each one is labelled with ground truth
(malicious? which attack step? which ATT&CK technique?). Writers then render that one list for
every consumer:

| Writer | Output | Consumed by |
|---|---|---|
| `writers.write_splunk` | HEC JSON per sourcetype (`data/out/splunk/`) | Splunk indexes `sysmon`, `wineventlog`, `linux`, `web`, `email`, `azure`, `defender` |
| `writers.write_kusto` | CSV per table (`data/out/kusto/`) | Kusto DB `SOCLab`: `SecurityEvent`, `Event`, `Syslog`, `SigninLogs`, `Device*`, `Email*`, `Alert*`, `ThreatIntelligenceIndicator`, `Watchlist` |
| `writers.write_wazuh` | `auth.log`, `nginx-access.log`, EventChannel-shaped JSON | Wazuh manager (replay) |
| `pcap.write_pcap` | `data/out/network/lab.pcap` | Zeek and Suricata, whose output goes to Splunk `zeek`/`suricata` and Kusto `Zeek_*_CL`/`Suricata_CL`; Zeek TSV goes to RITA |
| `writers.write_facts` | `data/out/scenario.json` | tests, answer keys, `lab facts` |

The labels never reach the logs (a test checks this). Generation is deterministic (seed 1337), so
answer keys and test expectations hold. Only the date moves: the day is always "yesterday".

The pcap is built byte by byte (Ethernet/IPv4/TCP/UDP with valid checksums, sequence numbers and
window pacing). HTTP bodies for the stager and implant are gzip-encoded, so Windows Defender never
sees plaintext "malware" in the file, while Zeek and Suricata decode them like the real thing
(Zeek's `files.log` SHA256 matches the implant hash).

## Engines

| Stack | Containers | Ports (127.0.0.1) | Notes |
|---|---|---|---|
| Splunk | `soclab-splunk` (10.6) | 8000 web, 8089 REST, 8088 HEC | app `soclab` mounted from `stacks/splunk/apps/soclab` |
| Kusto | `soclab-kusto` (ADX emulator) | 8080 | DB `SOCLab`, parser functions in `stacks/kusto/functions` |
| Wazuh | manager, indexer, dashboard (4.14) | 8443, 55000, 9200, 1514/1515 | rules from `detections/wazuh`; `lab wazuh rules` syncs them |
| Wazuh live | `soclab-web01` (+ attackers) | - | real agent, SSH, FIM, active response |
| RITA | `soclab-clickhouse` + rita (on demand) | - | `lab rita view` for the TUI |
| Network | Zeek 8, Suricata 8 (one-shot containers) | - | run by `lab network` |
| AI | `soclab-ollama` (GPU) | 11434 | model `qwen2.5-coder:7b` |
| SOAR | `soclab-soar` (Python, code mounted from the repo; or `lab soar` on the host) | 5000 | other containers reach it as `host.docker.internal:5000` |

## Detections and where they run

```text
detections/sigma/*.yml ── lab sigma convert ──> detections/generated/splunk/*.spl ─> Splunk alerts (savedsearches.conf)
                                             └─> detections/generated/kql/*.kql  ─> lab sentinel (as analytics rules)
detections/sentinel/*.yaml  (Azure-Sentinel format) ─────────────────────────────> lab sentinel
detections/suricata/lab.rules, detections/zeek/*.zeek ───────────────────────────> lab network
detections/wazuh/local_rules.xml ────────────────────────────────────────────────> Wazuh manager
detections/yara/*.yar ───────────────────────────────────────────────────────────> lab yara
```

Sigma log sources map to Defender tables through pySigma's `microsoft_xdr` pipeline. Security and
System event IDs map to `SecurityEvent` and the `SystemEvents` parser, and Sysmon-only categories
(process access, DNS) map to the `Sysmon` parser. See `labctl/sigma.py`.

## Response

```text
Splunk alert (webhook) ─┐
lab sentinel incident ──┼─> SOAR /webhook/<source> -> normalise -> match playbook -> case (grouped by host/IP/user)
Wazuh integration ──────┘        -> enrich (TI, assets, identities) -> pivot (SPL/KQL) -> score -> approval -> respond
```

Response actions are simulated. They write to `soar/state/` and log the real API call they stand in for.

## Testing

* Unit (no Docker): scenario determinism and safety, pcap validity, Sigma conversion, YARA precision,
  SOAR logic, AI loop with a fake model.
* Engine-backed (markers `splunk`, `kusto`, `network`, `wazuh`, `ai`): every Sigma rule's hit count on
  both SIEMs (`tests/expectations.yml`), every Suricata rule fires, Zeek notices, Wazuh rules through
  logtest, and every query in `solutions/`.
