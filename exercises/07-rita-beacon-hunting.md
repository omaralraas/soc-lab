# 07 · RITA beacon hunting

## Goal
Hunt for command-and-control the way network threat hunters do: let RITA score every internal->external
pair for beacon-like behaviour, then decide which high scores are malware and which are normal software.
Reproduce RITA's core math yourself in SPL and KQL so the score is no longer a black box.

## You will use
- RITA v5 (Active Countermeasures): `.\lab rita` (writes `data/out/network/rita.csv`),
  `.\lab rita view` (interactive terminal UI). RITA needs its ClickHouse database: `.\lab up rita`.
- Zeek `conn` logs in Splunk (`` `zeek(conn)` ``) and KQL (`Zeek_Conn_CL`)
- The RITA threat-intel feed the lab writes: `stacks/rita/deployment/threat_intel_feeds/lab_feed.txt`
- Docs: [RITA](https://github.com/activecm/rita), [Beacon analysis explained](https://www.activecountermeasures.com/blog/)

## Time
60-90 minutes

## Background
Malware that is "phoning home" usually connects to the same place on a schedule. RITA imports Zeek logs and,
for every source/destination pair, scores:
- **timing** - how regular the gaps between connections are (with tolerance for jitter),
- **data size** - whether each connection sends a similar number of bytes,
- **coverage** - whether the connections spread across the whole observation period.

It combines these into a **Beacon Score** (0-1) and adds context: how many internal hosts talk to the
destination (**Prevalence**), threat-intel hits, rare user agents ("modifiers"), long connections and DNS
subdomain counts (for C2 over DNS).

A high score means "regular", not "malicious". Updaters, chat clients and monitoring agents are regular too.

## Tasks

1. **Run it.** Start RITA's database (`.\lab up rita`; it needs ~0.7 GB), run `.\lab rita`, then
   `.\lab rita view` (press `q` to quit). Open `data/out/network/rita.csv` in a spreadsheet or VS Code.
   What does each column mean?

2. **The top result.** Describe the highest-scored row in one sentence: source, destination, score,
   connections, threat intel, modifier. What makes it convincing?

3. **Six more "High" beacons.** Six rows marked High point at `presence.teams.microsoft.com`. Are they
   malicious? Give at least three pieces of evidence, using RITA's own columns and one check in the SIEM.

4. **Mediums.** Why do mail clients (`outlook.office365.com`) score as Medium beacons?

5. **C2 over DNS.** Find the row for `exfil-dns.test` and the row for `10.10.10.20 -> 203.0.113.53`. What
   do Subdomains and C2 Over DNS Score mean, and why is the beacon score of the second row only moderate even
   though it is malicious?

6. **Rebuild the timing score in SPL.** For every internal->external pair with 50+ connections, compute the
   connection count, the average gap, and the **coefficient of variation** (CV = standard deviation / mean
   of the gaps). Rank by CV. What surprises you about the C2 row compared with the Teams rows?
   <details><summary>Hint</summary>`sort 0 id.orig_h dest _time | streamstats current=f last(_time) AS prev by id.orig_h dest`</details>

7. **The same in KQL** on `Zeek_Conn_CL`, using `prev()`.

8. **Prevalence.** For destinations with 50+ connections, count how many distinct internal hosts talk to each.
   How does that separate the C2 from Teams when timing did not?

9. **Data size.** Compare the average and standard deviation of bytes sent per connection for the C2 and for
   Teams. One single connection ruins the C2's consistency - which one, and what does that tell you about
   relying on averages?

10. **Combine the signals.** Write one KQL query that returns regular pairs (50+ connections, stdev < 20 % of
    the mean) with their prevalence and any threat-intel match, sorted so the most suspicious row is first.

11. **Without threat intel.** Suppose the feed had nothing on 203.0.113.66. List what would still make you
    investigate this beacon, and the first three things you would check on the endpoint.

12. **Long connections.** RITA's Long Connection Score is 0 everywhere. Using Zeek, find the longest
    connection of the day involving WEB-01 port 22. Who held it open, for how long, and what was it?

Done? Check your answers in [solutions/07-rita-beacon-hunting.md](../solutions/07-rita-beacon-hunting.md).

Next: [08 · Wazuh HIDS](08-wazuh-hids.md)
