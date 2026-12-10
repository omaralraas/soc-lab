# Solutions · 12 SOAR playbooks

Case numbers depend on the order alerts arrive, so cases are named by title here. The figures come from
one full run: Splunk alerts, then Sentinel analytics, then the Wazuh replay.

## 1. Fill the queue
- `lab alerts splunk` → **21** Splunk alerts (one per Sigma rule; the SSH building block doesn't alert).
- `lab alerts sentinel` → **26** incidents (8 hand-written analytics rules + 18 Sigma KQL rules).
- Wazuh replay → **59** level-10+ alerts through the integration.

**~106 alerts became 16 cases.** Alerts about the same host (endpoint playbooks) or the same external IP
(network/identity playbooks) within 24 h join one open case. That's the main job of a SOAR in a SOC: turn
alert volume into a manageable queue of incidents.

## 2. Correlation
The WS-FIN-07 endpoint-compromise case held **28 alerts: 9 Splunk, 10 Sentinel, 9 Wazuh**, all with group
key `endpoint-compromise:host:WS-FIN-07`. Three SIEMs, one incident.

The two DNS-tunnel detections were split because their playbook (`c2-beacon`) groups by **IP**:
the Zeek rule's entities gave `10.10.10.20`, while the Sysmon rule produced no IP entity (only a host and a
very long query name), so it fell back to grouping by title. Grouping keys are a design choice with
trade-offs. Analysts merge such cases by hand, and better entity mapping (host for both) would fix it.

## 3. Read a score (SSH case)
```
Risk score 100 -> critical: base 60 (high), +10 high asset, +30 login succeeded after brute force, +25 webshell use from the same IP
```
60 (high-severity alert) + 10 (WEB-01 is a *high* criticality asset) + 30 (`success` query: Splunk found
`Accepted password for deploy`) + 25 (`web_after` query: PHP webshell requests from the same IP)
= 125, capped at **100**. The two pivots added 55 points. A brute force that failed would have stayed at ~70.

## 4. Approve
After **Approve** on "Isolate WS-FIN-07 from the network? (risk score 100)":
```
APPROVED: Isolate WS-FIN-07 from the network? (risk score 100)
Approval for 'approve' granted - continuing
[SIMULATED] Isolated WS-FIN-07 - real call: POST https://api.securitycenter.microsoft.com/api/machines/<machineId of WS-FIN-07>/isolate {"IsolationType":"Full"}
Notification (set SOAR_NOTIFY_WEBHOOK for Slack/Teams): Endpoint case ...: ... on WS-FIN-07 (score 100)
Playbook finished
```
Recorded in `soar/state/containment.json` (`{"WS-FIN-07": {"case": ..., "action": "isolate", "time": ...}}`).
**Reject** logs `REJECTED: ...`, sets the case to *In progress* and runs no further steps: the decision stays
with the analyst. Approval gates are what make automation safe to run at 3 a.m.

## 5. Automation gone wrong
The Sentinel rule *Possible beaconing* returned 7 rows: the real C2 **and** the Teams heartbeat from 6
workstations, all in one incident. The c2-beacon playbook then:
```
[SIMULATED] Blocked 52.114.88.29 at the firewall; Suricata drop rule appended ...
[SIMULATED] Blocked 203.0.113.66 at the firewall; ...
Waiting for analyst approval: Isolate WS-IT-01, WS-HR-03, WS-FIN-02, WS-FIN-04, WS-FIN-07, WS-SALES-11?
```
It blocked **52.114.88.29 - Microsoft Teams presence** - before asking anyone, and wants to isolate every
workstation. The only correct answer is **Reject**. Proof:
```spl
index=zeek sourcetype="zeek:conn" (id.resp_h="203.0.113.66" OR id.resp_h="52.114.88.29")
| rename id.orig_h AS src id.resp_h AS dest
| stats count sum(orig_bytes) AS bytes_out by dest src
| lookup soclab_assets ip AS src OUTPUT host
| lookup soclab_threat_intel indicator AS dest OUTPUT threat
```
<!-- expect: QuillBeacon C2; WS-FIN-07; WS-SALES-11; 52.114.88.29 -->

```kql
DeviceNetworkEvents
| where RemoteIP in ("203.0.113.66", "52.114.88.29")
| summarize Connections = count(), Devices = dcount(DeviceName) by RemoteIP, RemoteUrl, InitiatingProcessFileName
| join kind=leftouter (ThreatIntelligenceIndicator | project RemoteIP = NetworkIP, ThreatType) on RemoteIP
| project RemoteIP, RemoteUrl, InitiatingProcessFileName, Connections, Devices, ThreatType
```
<!-- expect: presence.teams.microsoft.com; ms-teams.exe; QuillBeacon C2; msteamsupd.exe -->

203.0.113.66: 1 device, process `msteamsupd.exe`, in TI as *QuillBeacon C2*. 52.114.88.29: every device,
signed `ms-teams.exe`, `presence.teams.microsoft.com`, no TI → benign. In a real company the block
would have broken Teams for everyone.

## 6. Fix the playbook
Replace the `block_ips` step (and, the same way, scope only the malicious IPs):
```yaml
  - id: block_ips
    action: block_ip
    # only what threat intel says is malicious - never "every external IP in the alert"
    foreach: "ctx.ti_hits | selectattr('type', 'equalto', 'ip') | selectattr('verdict', 'equalto', 'malicious') | map(attribute='value') | list"
    with: {ip: "{{ item }}"}
```
Validate (checks actions exist, ids are unique, and every `when`/`foreach` expression and template compiles in
the SOAR's own sandbox):
```python
import sys, yaml
from soar.actions import ACTIONS
from soar.engine import _env

def templates(v):
    if isinstance(v, str): yield v
    elif isinstance(v, dict): yield from (t for x in v.values() for t in templates(x))
    elif isinstance(v, list): yield from (t for x in v for t in templates(x))

def check(path):
    pb, errs, ids = yaml.safe_load(open(path, encoding="utf-8")), [], set()
    errs += [f"missing {k}" for k in ("name", "title", "trigger", "steps") if k not in pb]
    for s in pb.get("steps", []):
        if s.get("action") not in ACTIONS: errs.append(f"{s.get('id')}: unknown action {s.get('action')}")
        if s.get("id") in ids: errs.append(f"duplicate id {s.get('id')}")
        ids.add(s.get("id"))
        for k in ("when", "foreach"):
            if s.get(k):
                try: _env.compile_expression(s[k])
                except Exception as e: errs.append(f"{s['id']}: bad {k}: {e}")
        for t in templates(s.get("with", {})):
            try: _env.from_string(t)
            except Exception as e: errs.append(f"{s['id']}: bad template: {e}")
    return errs

print(check(sys.argv[1]) or "OK")
```
Run it with `$env:PYTHONPATH="."; .\.venv\Scripts\python check_pb.py soar\playbooks\c2-beacon.yml` → `OK`.
(All six shipped playbooks pass this check.)

Offline test: build an `Engine` with a temporary `Store`, point `soar.actions.STATE` at a temp folder, and
feed it the beaconing incident with both IPs as entities. Result after the fix:
```
Threat intel: 1 hit(s): 203.0.113.66 = QuillBeacon C2
[SIMULATED] Blocked 203.0.113.66 at the firewall ...
```
52.114.88.29 is no longer blocked. Then restart the SOAR to load the edited playbook: `docker restart soclab-soar` (or Ctrl+C and `lab soar` if you run it in a terminal).

## 7. Domain blocklist bug
`blocklist.json` contains `exfil-dns.test` **and** three full tunnel names like
`fmeknlq6...fn.635.t.exfil-dns.test`. Each tunnel query name is unique, so blocking one does nothing for the
next query. Block the **registered (base) domain** once. Add a filter or a small action that reduces names to
the last two labels before `block_domain`, and skip domains that are not in TI or clearly malicious.

## 8. New playbook
`soar/playbooks/privileged-group-change.yml` (passes the checker above):
```yaml
name: privileged-group-change
title: New member in a privileged group - verify the change, contain if unauthorised
description: >
  An account was added to Domain Admins / Enterprise Admins / Administrators. Find who made the change,
  from where, and whether the new member has already logged on. Unapproved changes are attacker persistence.
trigger:
  title_any: ["Member Added to a Privileged", "added to Domain Admins", "Domain User Created"]
  techniques_any: [T1098, T1136.002]
priority: 58
group_by: host
steps:
  - {id: iocs, action: extract_iocs}
  - {id: identity, action: enrich_identity}
  - id: change
    action: query_kql
    with:
      name: who changed which privileged group, and when
      kql: |
        SecurityEvent
        | where EventID in (4720, 4728, 4732, 4756)
        | project TimeGenerated, Computer, EventID, Actor = SubjectUserName, Target = TargetUserName, MemberName
        | order by TimeGenerated asc
  - id: new_member_logons
    action: query_kql
    with:
      name: logons by accounts created in the last day
      kql: |
        let created = SecurityEvent | where EventID == 4720 | project Created = TimeGenerated, TargetUserName;
        SecurityEvent
        | where EventID == 4624
        | join kind=inner created on TargetUserName
        | where TimeGenerated between (Created .. Created + 1d)
        | project TimeGenerated, TargetUserName, Computer, IpAddress, WorkstationName
  - id: score
    action: score
    with:
      add:
        "new account already used": "{{ 20 if steps.new_member_logons.count else 0 }}"
  - id: approve
    action: require_approval
    with: {message: "Is there a change ticket for {{ steps.change.rows | map(attribute='Target') | join(', ') }}? If not, disable the new account(s): {{ steps.new_member_logons.rows | map(attribute='TargetUserName') | unique | join(', ') }}"}
  - id: disable
    action: disable_user
    foreach: "steps.new_member_logons.rows | map(attribute='TargetUserName') | unique | list"
    with: {user: "{{ item }}"}
  - id: notify
    action: notify
    with: {message: "Privileged group change case {{ case.id }}: {{ steps.change.count }} change event(s); disabled {{ steps.new_member_logons.rows | map(attribute='TargetUserName') | unique | join(', ') }} after approval. Reset the password of the actor account."}
```
Priority 58 beats endpoint-compromise (50), so these alerts get this playbook. Dry run on the lab data
(temporary store, real Kusto):
```
Identities: m.reyes (IT, PRIVILEGED)
KQL who changed which privileged group, and when: 2 row(s)
KQL logons by accounts created in the last day: 1 row(s)
Risk score 95 -> critical: base 60 (high), +15 privileged account, +20 new account already used
Waiting for analyst approval #1: Is there a change ticket for svc_bkp, Domain Admins? If not, disable the new account(s): svc_bkp
-- approved --
[SIMULATED] Disabled svc_bkp - real calls: AD Disable-ADAccount -Identity svc_bkp; Graph PATCH /v1.0/users/svc_bkp {"accountEnabled": false}
```
The two queries it runs:
```kql
SecurityEvent
| where EventID in (4720, 4728, 4732, 4756)
| project TimeGenerated, Computer, EventID, Actor = SubjectUserName, Target = TargetUserName, MemberName
| order by TimeGenerated asc
```
<!-- expect: svc_bkp; Domain Admins; m.reyes; DC01.meridian.local -->

## 9. Dispositions
| Case | Disposition | Closing note |
|---|---|---|
| Endpoint compromise, WS-FIN-07 | **True Positive - malicious** → Escalated to IR | QuillBeacon implant via phishing macro; LSASS dumped, m.reyes creds stolen, lateral movement to SRV-FILE-01, svc_bkp DA backdoor, DNS exfil. Host isolated; see INC-A report. |
| PsExec Service Installed, WS-SALES-11 | **True Positive - benign** | m.reyes ran signed `C:\Tools\SysinternalsSuite\PsExec.exe` from WS-IT-01 at 15:20 for `gpupdate /force`; IT work, confirmed with the change log. Consider a dedicated deployment tool. |
| Teams presence "beaconing" | **False Positive - tune the rule** | `ms-teams.exe` → presence.teams.microsoft.com every ~300 s on all 6 workstations, not in TI. Exclude signed Microsoft 365 processes/domains from the beaconing rule; fix the playbook (task 6). |

"Benign true positive" ≠ "false positive": the rule did its job (PsExec really ran). Only the context made
it harmless, so it is not tuned away, just documented.
