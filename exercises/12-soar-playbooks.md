# 12 · SOAR: cases, playbooks, approvals - and automation that goes wrong

## Goal
Run the lab's SOAR like a tier-1/tier-2 analyst: work the case queue, understand how alerts become cases,
approve or reject automated containment, fix a playbook that automated too much, and write a new one.

## You will use
- `lab up soar` (always-on container; or `lab soar` in a terminal) → http://localhost:5000 (Cases, Logs (KQL), Playbooks, Send alerts)
- `lab alerts splunk`, `lab alerts sentinel` (or the **Send alerts** page); Wazuh posts level 10+ alerts by itself
- `soar/playbooks/*.yml`, `soar/engine.py` (playbook format in the docstring), `soar/actions.py`, `soar/state/`
- [docs/architecture.md](../docs/architecture.md) (data flow), [docs/templates/triage-checklist.md](../docs/templates/triage-checklist.md)

## Time
2-3 hours

## Background
- Every webhook becomes a normalised **alert** (title, severity, techniques, hosts, users, IPs, domains,
  hashes). The best-matching playbook (trigger + priority) decides the **group key**: alerts with the same key
  within 24 h join one **case**.
- Playbook steps run in order: enrichment, SIEM pivots (`query_splunk`, `query_kql`), `score`, then
  `require_approval` before anything disruptive. Response actions are **simulated**: they log the real API
  call (Defender isolate, Microsoft Graph, firewall) and write to `soar/state/*.json`.
- A correlated alert only enriches the case. An alert with a higher severity re-runs the playbook (escalation)
  unless a human already made a decision.

## Tasks

1. **Fill the queue.** Start the SOAR, send the Splunk and Sentinel alerts, and replay Wazuh
   (`lab wazuh replay`). How many alerts arrived from each source, and how many cases were made? Why far fewer cases?

2. **Correlation.** Open the endpoint-compromise case for WS-FIN-07. How many alerts from which sources?
   What is its group key? Why did the two DNS-tunnel detections (Zeek-based and Sysmon-based) end up in
   *different* cases?

3. **Read a score.** Open the SSH brute-force case. Recompute its risk score from the timeline line by
   line (see the `score` action in `soar/actions.py`). Which two playbook queries raised it most?

4. **Approve.** Approve the isolation of WS-FIN-07. What happens next in the timeline, which real API call
   would have been made, and where is the action recorded? Reject one other pending approval and compare.

5. **Automation gone wrong.** Find the case *"Possible beaconing - regular connections to a rare external
   host"*. What did the c2-beacon playbook block **before** asking anyone, and what does it want to isolate?
   Use SPL or KQL to prove which destination is malicious and which is benign.

6. **Fix the playbook.** Change `c2-beacon.yml` so it only blocks IPs that threat intel marks malicious,
   and only offers to isolate hosts that talked to those IPs. Validate the YAML and test it offline before
   reloading the SOAR.

7. **Another bug.** Look at `soar/state/blocklist.json`. Which entries are useless to block, and how would
   you change the `block_domains` step?

8. **Write a playbook.** Create `privileged-group-change.yml` for "member added to Domain Admins" alerts:
   find who made the change and whether the new account already logged on, score, require approval, disable
   the new account, notify. Validate and dry-run it.

9. **Close cases properly.** Write the disposition and a one-line closing note for (a) the WS-FIN-07 case,
   (b) "PsExec Service Installed" on WS-SALES-11 and (c) the Teams beaconing hits.

Done? Check your answers in [solutions/12-soar-playbooks.md](../solutions/12-soar-playbooks.md)

Next: [13 · AI-assisted SPL/KQL and playbooks](13-ai-assisted-spl-kql.md)
