# 08 · Wazuh: rules, logtest, active response and file integrity monitoring

## Goal
Learn how a host-based SIEM/XDR thinks: decoders turn a log line into fields, rules give it a level,
alerts flow to the dashboard and to automation. Read and write Wazuh rules, test them before deploying,
and watch active response and FIM stop a real (containerised) attack.

## You will use
- Wazuh dashboard https://localhost:8443 (admin / SecretPassword) → **Threat Hunting** / **Discover**, index pattern `wazuh-alerts-*`
- `lab start wazuh` (starts the stack and replays the scenario logs), `lab wazuh logtest`, `lab wazuh rules`, `lab wazuh attack`
- `detections/wazuh/local_rules.xml`, `stacks/wazuh/config/wazuh_cluster/wazuh_manager.conf`, `stacks/wazuh/integrations/`
- Cheat sheet: [docs/cheatsheets/wazuh.md](../docs/cheatsheets/wazuh.md) · Docs: [Wazuh ruleset syntax](https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/rules.html), [rule classification (levels)](https://documentation.wazuh.com/current/user-manual/ruleset/rules/rules-classification.html)

## Time
2-3 hours (plus 15 minutes for the live lab)

## Background
- The scenario's Linux auth log, nginx log and Windows events are **replayed** into the manager
  (`lab wazuh replay`) from files it watches under `/var/log/lab/`. Windows events arrive as JSON shaped like
  the Windows agent's output (`win.system.*`, `win.eventdata.*`).
- A rule fires when its conditions match. `if_sid` makes a rule a *child* of another rule, so it is only
  evaluated after the parent matched. `level` (0-16) says how important the alert is; level 0 rules never alert.
- Alerts with level ≥ 10 are sent to the lab SOAR by the integration in `stacks/wazuh/integrations/`.
- Rule edits are copied into the manager and checked by `lab wazuh rules` (it runs `wazuh-analysisd -t`
  before restarting). A plain `docker restart` does **not** pick up your edits.

## Tasks

1. **Dashboard tour.** In Threat Hunting, set the time range to cover yesterday and filter
   `rule.level >= 12`. Which custom rule IDs (1001xx/1002xx) fired, and which host or IP does each concern?
   Open one alert and find the `rule.mitre` fields.

2. **Levels.** Explain in one line each what levels 0, 3-5, 10 and 12+ mean in practice. Which level
   threshold sends an alert to the SOAR, and where is that configured?

3. **Read the custom rules.** In `local_rules.xml`, explain what rules 100100, 100101 and 100102 do
   and why they are level 0. Then explain rule 100110 field by field.

4. **Frequency rules.** Rule 100141 uses `frequency`, `timeframe`, `if_matched_sid` and `same_field`.
   Count how many times 100140 and 100141 fired, explain why the two numbers add up to the number of
   long-label DNS queries, and say what would happen without `same_field`.
   <details><summary>Hint</summary>Filter <code>rule.id: (100140 OR 100141)</code> and look at the counts. The scenario has 636 DNS-tunnel queries.</details>

5. **No custom SSH rule?** The SSH brute force against WEB-01 is covered by Wazuh's built-in ruleset.
   Which built-in rule IDs fire for 198.51.100.23, and which single alert tells you the brute force
   *succeeded*? Which user, and from which source port?

6. **logtest.** Run `lab wazuh logtest --file data/out/wazuh/nginx-access.log`, then send one
   webshell line and one sudo line through the API (`labctl.wazuh.logtest`). For each, record the decoder
   name, the decoded fields and the final rule.

7. **Write a rule (privilege abuse).** At 02:08:43 the attacker used `sudo cp` to place a file in the web
   root. Write rule **100230** (level 12) that fires when any sudo command touches `/var/www/html/`, without
   firing on the admin's `apt-get` sudo at 09:05. Check it is well-formed XML, then load and test it.

8. **Write a rule (escalation).** Write rule **100231** (level 14, child of 100210) for webshell requests
   that download something (`wget` or `curl` in `c=`). Prove that `c=id` still lands on 100210.

9. **Active response (replay).** Read the `<active-response>` block in `wazuh_manager.conf`. Find alert
   **651** in the replayed data. Where did `firewall-drop` run, and why there? When is the IP unblocked?

10. **(live lab: run `lab wazuh attack` first)** Container `soclab-web01` (agent `web01-live`) is attacked by
    `soclab-attacker1` with hydra. Prove the active response worked: show the iptables rule inside web01
    and the 651 alert for agent `web01-live`. Then `soclab-attacker2` logs in with the leaked password and
    plants a PHP file in `/var/www/html/uploads/`. Which two rules fire, and did a SOAR case open?

11. **Integration.** Read `custom-soclab-soar.py`. What exactly is posted to the SOAR, and what happens
    if the SOAR is not running?

Done? Check your answers in [solutions/08-wazuh-hids.md](../solutions/08-wazuh-hids.md)

Next: [09 · Sigma detection engineering](09-sigma-detection-engineering.md)
