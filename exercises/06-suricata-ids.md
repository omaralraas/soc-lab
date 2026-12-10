# 06 · Suricata IDS: read, triage and write signatures

## Goal
Work with an IDS the way a SOC does: read EVE JSON alerts, separate signal from noise, understand exactly
why a signature fired, tune a noisy one, and write and test your own rule.

## You will use
- Suricata output: `data/out/network/suricata/eve.json` and `fast.log` (written by `lab network`)
- Splunk `index=suricata` (macro `` `suricata_alerts` `` = alerts only) and KQL table `Suricata_CL`
- Rules: `detections/suricata/lab.rules` (SIDs 9000001-9000099) + ET Open (downloaded by `lab network`)
- Docs: [Suricata rules](https://docs.suricata.io/en/latest/rules/index.html),
  [EVE JSON format](https://docs.suricata.io/en/latest/output/eve/eve-json-format.html)

## Time
90-120 minutes

## Background
- Suricata inspects packets and reassembled streams, parses protocols (HTTP, DNS, TLS, SSH...) and matches
  **signatures**. Each match is an `alert` event in EVE JSON; Suricata also logs protocol events (`http`,
  `dns`, `fileinfo`, `ssh`) much like Zeek.
- A rule: `action proto src_ip src_port -> dst_ip dst_port (options;)`. Options use **sticky buffers**:
  `http.uri; content:"/api";` means "look for /api in the URI". `flow:established,to_server` limits the
  direction; `threshold:` limits how often it alerts; `sid`/`rev` identify it; `metadata` carries ATT&CK.
- `$HOME_NET` is 10.0.0.0/8 and private ranges; `$EXTERNAL_NET` is everything else.
- Severity in EVE: **1 = high**, 2 = medium, 3 = low (it comes from the `classtype`).
- ET Open (Emerging Threats) is a free community ruleset. Its prefixes tell you intent: `ET MALWARE`,
  `ET EXPLOIT` (likely bad), `ET SCAN`, `ET POLICY`, `ET INFO`, `ET HUNTING` (context or leads, not verdicts).

## Tasks

1. **What is in EVE?** Count Suricata events by `event_type`. How many are alerts? Where would you look on
   disk if the SIEM were down?

2. **Lab rules vs ET Open.** How many alerts and distinct signatures come from the lab rules and how many
   from ET Open? List the ET signatures with their category and severity. Which of them would you treat as
   verdicts and which as context?

3. **Read a signature.** Open `detections/suricata/lab.rules` and explain SID 9000001 keyword by keyword.
   Why does it need both the URI and the user agent?

4. **Alert fatigue.** SID 9000001 fired how many times, between which hosts, from when to when? Rewrite the
   rule so it alerts at most once per hour per source, and explain what you lose by doing that.

5. **One connection, two alerts.** Show the alerts for SIDs 9000002 and 9000003. Which field proves that two
   of them belong to the same TCP connection? What exactly did each rule see? (SID 9000003 matches inside a
   gzip-compressed response - what does that tell you about where `file.data` looks?)

6. **The web server under attack.** List every alert against WEB-01 (10.10.30.5) by signature and source IP.
   Then, from Suricata's own `http` events, list what 198.51.100.23 requested. Reconstruct the attacker's
   commands in order.

7. **High-value assets in KQL.** Join `Suricata_CL` alerts with the `HighValueAssets` watchlist on the
   destination IP. Which assets were targeted, by whom, and with which signatures?

8. **The rule that never fired (SID 9000009).** It flags uploads over 1 MB. Look at its history with
   `git log -p -- detections/suricata/lab.rules`. Explain why the first version (an `http` rule with
   `stream_size`) never matched, and why the `tcp` version does. Then run `.\lab network --no-rita` and
   confirm it fires now - on which connection?
   <details><summary>Hint</summary>An `http` rule is evaluated when the HTTP request (method, URI,
   headers) is parsed - before the 3.2 MB body has crossed the wire.</details>

9. **Write your own rule.** Write `sid:9000020` that alerts when any internal host makes an HTTP request to
   the internet whose user agent contains `MSIE 8.0` (not just to `/api/v2/telemetry`), at most once per
   host per hour, tagged with ATT&CK T1071.001. Add it to `lab.rules`, run `.\lab network --no-rita`, and
   count its alerts in `eve.json` from PowerShell.

10. **Think like a rule reviewer.** For SID 9000005 ("internal host using a non-corporate DNS resolver") and
    SID 9000008 ("30+ SSH SYNs in 60s"), give one realistic false positive and one way an attacker avoids
    each. Why did none of the internet SSH scanners trigger 9000008?

Done? Check your answers in [solutions/06-suricata-ids.md](../solutions/06-suricata-ids.md).

Next: [07 · RITA beacon hunting](07-rita-beacon-hunting.md)
