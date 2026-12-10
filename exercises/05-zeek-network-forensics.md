# 05 · Zeek network forensics

## Goal
Read the network the way Zeek sees it: connections, HTTP, DNS, TLS, SSH and transferred files. Confirm the
endpoint story from the wire, and find what only the network can show (byte counts, servers, DNS paths).

## You will use
- Zeek logs in three places:
  - Splunk `index=zeek`, sourcetypes `zeek:conn`, `zeek:http`, `zeek:dns`, `zeek:ssl`, `zeek:ssh`,
    `zeek:files`, `zeek:notice`, `zeek:weird` (macro `` `zeek(conn)` `` etc.)
  - KQL tables `Zeek_Conn_CL`, `Zeek_Http_CL`, `Zeek_Dns_CL`, `Zeek_Ssl_CL`, `Zeek_Files_CL`, `Zeek_Notice_CL`
  - files: `data/out/network/zeek/*.log` (JSON) and `data/out/network/zeek-tsv/*.log` (classic TSV)
- The lab's Zeek scripts: `stacks/network/zeek/local.zeek`, `detections/zeek/*.zeek`
- Docs: [Zeek log formats](https://docs.zeek.org/en/master/logs/index.html), [conn.log](https://docs.zeek.org/en/master/logs/conn.html)

## Time
90-120 minutes

## Background
- Zeek is a passive network monitor. `lab network` ran it on `data/out/network/lab.pcap` (a capture of the
  whole day from a SPAN port). It writes one log per protocol; the `uid` field links rows about the same
  connection across logs (`conn.log` <-> `http.log` <-> `files.log`).
- Key `conn.log` fields: `id.orig_h`/`id.orig_p` (client), `id.resp_h`/`id.resp_p` (server), `service`,
  `orig_bytes`/`resp_bytes`, `duration`, `conn_state`, `local_orig`/`local_resp` (is that side inside
  10.0.0.0/8).
- In Splunk the field names keep their dots (`id.orig_h`); in `where`/`eval` put them in single quotes:
  `where 'id.resp_h'="203.0.113.66"`. In KQL the dots became underscores (`id_orig_h`).
- Zeek cannot read encrypted content. For TLS it still logs the server name (SNI) and versions.

## Tasks

1. **Inventory.** How many entries does each Zeek log have in Splunk? In one line each, what is in
   `conn`, `http`, `dns`, `ssl`, `ssh`, `files`, `notice` and `weird`?

2. **Who sends the most data out?** For connections from inside to the internet, rank internal hosts by
   bytes sent, then rank external destinations by bytes received from us. Which pair stands out?

3. **A field-name trap.** Run `` `zeek(http)` host="sync.cloudmetrics-api.test" | stats count ``. It returns
   nothing, although that host is in http.log. Why? Fix the search two different ways. (Bonus: `files.log`
   has the same problem with another field - which one?)
   <details><summary>Hint</summary>Splunk gives every event a `host` field of its own. Look at
   `` `zeek(http)` | stats count by host ``.</details>

4. **C2 over HTTP.** For the busiest HTTP destination, list method, URI, user agent and status with counts.
   What is wrong with that user agent for a Windows 11 PC in 2026?

5. **Downloads without a User-Agent.** The lab ships a custom Zeek script that raises a notice for scripts
   or executables downloaded with no User-Agent. Show the notices, then the matching http.log rows, then
   the files Zeek saw in those responses (type, size, hashes). Is the executable's hash in threat intel?

6. **Beacon math on the wire.** Using only `zeek:conn` (or `Zeek_Conn_CL`), compute connections, average
   interval and standard deviation to the C2 IP. Compare with what you got from Sysmon in module 03.

7. **The big upload.** Find the largest single outbound connection to the C2. When was it, how big, how long?
   Which endpoint event a minute earlier explains it?

8. **DNS tunnelling.** Which resolvers do internal hosts use? Find the queries whose first label is 40+
   characters: who sent them, to which resolver, which record type, how many, how many unique names? Why is
   the resolver itself a finding?

9. **TLS without decryption.** Which server names do clients reach over TLS, how many sessions, from how
   many clients? What can and can't you conclude from SNI alone?

10. **SSH from the outside.** Which external IPs connected to WEB-01 on port 22, and with which client
    banners? Zeek cannot see passwords - which other log tells you whether one of them got in, and did it?

11. **Command line like a responder.** Using Docker and the TSV logs, run `zeek-cut` to count connections
    per `id.orig_h id.resp_h id.resp_p service` and show the top five. When would you work this way instead
    of in a SIEM?
    <details><summary>Hint</summary>`docker run --rm -v "${PWD}\data\out\network\zeek-tsv:/logs:ro" zeek/zeek:8.0 sh -c "cat /logs/conn.log | zeek-cut ..."`</details>

12. **Read a detection script.** Open `detections/zeek/dns-tunnel.zeek`. Explain what `SumStats` counts,
    over what window, and what threshold raises the notice. What would you change to also catch a slower
    exfiltration (say 1 query per minute for hours)?

Done? Check your answers in [solutions/05-zeek-network-forensics.md](../solutions/05-zeek-network-forensics.md).

Next: [06 · Suricata IDS](06-suricata-ids.md)
