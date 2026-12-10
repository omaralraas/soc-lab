# Lesson 12 - SOAR: cases, playbooks, approvals (and automation that goes wrong)

Until now you hunted by hand: one query, one answer. A real SOC receives hundreds of alerts a day from
several tools. A **SOAR** turns that flood into a short queue of cases, does the boring first checks for
you, and asks a human before it does anything disruptive. In this lesson you run the lab's SOAR like a
tier-1/tier-2 analyst: you work the queue, approve and reject containment, catch a playbook that blocks
Microsoft Teams for the whole company, fix it, and write a new playbook of your own.

## What you'll learn

- How alerts from Splunk and Sentinel become **cases**, and why 47 alerts become only 15 cases
- How to read a **playbook** (a YAML file) key by key, and how a **risk score** is built
- How **approval gates** work: what happens when you click Approve, and when you click Reject
- How to spot automation that hurts the business, prove it with SPL and KQL, and fix the playbook
- How to check and dry-run a playbook safely before the SOAR loads it
- How to close a case with the right disposition (true positive, benign true positive, false positive)

## Tools

- PowerShell, in the folder `C:\Users\omara\soc-lab`, and the lab launcher `.\lab`
- The SOAR web console http://localhost:5000 (pages: **Cases**, **Logs (KQL)**, **Playbooks**, **Send alerts**)
- Splunk http://localhost:8000 (`admin` / `SocLab!2026`, time picker **All time**) and the KQL console http://localhost:5000/kql
- VS Code, opened from PowerShell with `code <file>` (you will edit YAML files and create one small Python file)

## Time

2-3 hours

## Before you start

1. Open **PowerShell** and start the lesson. Every `.\lab` command in this lesson is typed here:

   ```powershell
   cd C:\Users\omara\soc-lab
   .\lab lesson start 12
   ```

   `.\lab lesson start 12` starts only the services this lesson needs (Splunk, the KQL engine and the SOAR)
   and stops the others to save memory. It also **empties the SOAR case queue**, so you start from zero.
   When it prints **Ready** followed by the URLs, you can continue.

2. Check what is running, in the same PowerShell window:

   ```powershell
   .\lab status
   ```

   You want `soclab-splunk`, `soclab-kusto` and `soclab-soar` with `Up` next to them.

3. Open http://localhost:5000 in your browser. The page **Case queue** should say
   "No cases yet. Send some alerts". If it shows cases, someone already used the SOAR: run
   `.\lab lesson start 12` again.

> **Where things live.** The SOAR runs in the always-on container `soclab-soar`. It reads its code and
> its playbooks (`soar\playbooks\*.yml`) **once, when it starts**. After you edit a playbook you must
> restart it with `docker restart soclab-soar`. Response actions (isolate, block, disable) are
> **simulated**: nothing real happens, the SOAR writes what it would have done into `soar\state\*.json`.

## New words

| Word | Meaning |
|---|---|
| **SOAR** | Security Orchestration, Automation and Response. Receives alerts, groups them into cases, runs playbooks. |
| **Alert** | One detection that fired (a Splunk alert, a Sentinel incident, a Wazuh rule of level 10+). |
| **Case** | One unit of work for an analyst. Many related alerts join one case. |
| **Playbook** | A recipe of steps the SOAR runs for a type of alert: enrich, query, score, ask, contain, notify. Here it is a YAML file. |
| **Trigger** | The part of a playbook that says which alerts it handles. |
| **Group key** | The label that decides which alerts belong in the same case, e.g. `endpoint-compromise:host:WS-FIN-07`. |
| **Enrichment** | Adding context to an alert: threat intel, who owns the host, is the user an admin. |
| **Risk score** | A number from 0 to 100 the playbook calculates to decide how urgent the case is. |
| **Approval gate** | A step where the playbook stops and waits for a human to click Approve or Reject. |
| **Containment** | Stopping the damage: isolate a host, block an IP, disable an account. |
| **Disposition** | The verdict you give when you close a case (true positive, false positive...). |
| **YAML** | A text format for settings files: `key: value`, and indentation (spaces) shows what belongs to what. |
| **Jinja expression** | The small formulas inside a playbook, like `ctx.score >= 70` or `{{ alert.hosts[0] }}`. |

---

### Step 1 - Fill the queue

**The idea.** A SIEM finds suspicious events. Its alerts then go somewhere an analyst works them. In this
lab, Splunk alerts call the SOAR through a **webhook** (an HTTP message), and the Sentinel analytics rules
post their incidents the same way. Wazuh does it too: its integration sends every alert of **level 10 or
higher** to the SOAR. (Wazuh is not running in this lesson; you saw its alerts in lesson 08, and lesson 15
uses all three.) The first thing to notice is how many alerts arrive and how many cases they become.

**What we're going to do.** Fire every Splunk alert and every Sentinel analytics rule once, then look at
the case queue.

**Do it.** In PowerShell, in `C:\Users\omara\soc-lab`, run the two commands one after the other. The first
takes about 2 minutes, the second about 3.

```powershell
.\lab alerts splunk
.\lab alerts sentinel
```

Then open http://localhost:5000 in the browser (or press F5 on the **Cases** page).

(The **Send alerts** page, http://localhost:5000/simulate, has buttons that do exactly the same.)

**What you should see.** The Splunk command prints one line:

```text
Ran 21 Splunk alerts; 21 found events and fired their webhook to the SOAR.
```

The Sentinel command prints one line per analytics rule (26 lines, trimmed here):

```text
  incident 1 (7 rows)              Possible beaconing - regular connections to a rare external host
  incident 2 (1 rows)              DNS tunnelling - many long DNS names to one domain (Zeek)
  incident 3 (1 rows)              Password spray against Entra ID from a single IP
  ...
  incident 9 (636 rows)            Sigma: DNS Query With a Very Long Base32 Label (DNS Tunnelling)
  ...
  incident 26 (2 rows)             Sigma: PsExec Service Installed
```

Your incident numbers can start higher (for example at 27) if the Sentinel rules already ran in an earlier
lesson. That is fine. The case queue then shows **15 cases** (trimmed, newest first):

```text
#   Severity  Score  Title                                                              Status             Alerts  Playbook
15  high      60     Sigma: DNS Query With a Very Long Base32 Label (DNS Tunnelling)    In progress        1       c2-beacon
14  critical  100    Connection to a threat-intelligence domain (QuillBeacon C2)        Awaiting approval  1       c2-beacon
13  critical  85     Suricata high-severity network alerts (lab rules)                  Awaiting approval  1       c2-beacon
12  critical  100    Password spray against Entra ID from a single IP                   Awaiting approval  2       password-spray
11  high      60     DNS tunnelling - many long DNS names to one domain (Zeek)          In progress        1       c2-beacon
10  critical  85     Possible beaconing - regular connections to a rare external host   Awaiting approval  1       c2-beacon
9   critical  100    Webshell Command Passed in URL Parameter                           Awaiting approval  1       web-attack
8   critical  100    SSH Brute Force (20+ failures from one source in 5 minutes)        Awaiting approval  2       ssh-bruteforce
7   medium    40     PsExec Service Installed                                           In progress        1       endpoint-compromise
6   critical  100    Office Application Spawning a Shell or Script Host                 Awaiting approval  3       phishing-macro
5   low       30     Nikto Web Vulnerability Scanner                                    In progress        1       web-attack
4   critical  95     Member Added to a Privileged Domain or Local Group                 Awaiting approval  2       endpoint-compromise
3   critical  100    Domain Controller or Trust Discovery with nltest                   Awaiting approval  19      endpoint-compromise
2   high      70     Domain Admins Group Enumeration with net.exe                       Awaiting approval  10      endpoint-compromise
1   high      60     DNS Query With a Very Long Base32 Label (DNS Tunnelling)           In progress        1       c2-beacon
```

Case numbers depend on the order alerts arrive, so from now on this lesson names cases by **title**.

**What just happened.** **21 + 26 = 47 alerts became 15 cases.** Every alert was matched to a playbook,
and the playbook decided its **group key**. Alerts with the same key that arrive within 24 hours join the
same open case instead of opening a new one. Case 3 alone holds 19 alerts: everything that happened on
WS-FIN-07. That is the main job of a SOAR: turn alert volume into a queue a human can work.

The "Alerts" column counts the alerts in each case. "Awaiting approval" means a playbook stopped at an
approval gate and is waiting for you. The orange **approval needed** label marks those cases.

(If Wazuh's integration also posts its alerts, as in lesson 15, the queue grows to about 16 cases from
about 100 alerts: most Wazuh alerts join cases that already exist.)

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `.\lab alerts splunk` | Runs every saved search called "SOC Lab - ..." once. Each one that finds events fires its webhook alert action to `http://...:5000/webhook/splunk`. |
| `.\lab alerts sentinel` | Runs the analytics rules in `detections\sentinel\*.yaml` and the Sigma KQL rules on the KQL engine, writes `SecurityAlert` / `SecurityIncident` rows, and posts each incident to `/webhook/sentinel`. |
| `incident 1 (7 rows)` | The rule's query returned 7 rows, and they became one incident. |
| Case queue columns | `#` case number, `Severity`, `Score` (risk score), `Status`, `Alerts` (how many joined), `Playbook` (which recipe handled it). |

**How this leads to the next step.** Every case was handled by a playbook, and the playbook decided almost
everything you see: the grouping, the score, the approval question. Before you judge any case you need
to be able to read a playbook.

---

### Step 2 - Read a playbook

**The idea.** A playbook is a recipe written in **YAML**. YAML is a settings format: each line is
`key: value`, and the **indentation** (spaces at the start of a line) shows what belongs inside what. A
list item starts with `- `. You never type YAML into PowerShell: YAML lives in a file, and you open the file
in an editor (VS Code) or read it in the browser.

**What we're going to do.** Read the `endpoint-compromise` playbook, the one that handled the WS-FIN-07 case,
and learn every key.

**Do it.** In the browser, open http://localhost:5000/playbooks and find **endpoint-compromise**. Or open
the file in VS Code, from PowerShell in `C:\Users\omara\soc-lab`:

```powershell
code soar\playbooks\endpoint-compromise.yml
```

**What you should see.** (Trimmed: the long lists are shortened with `...`.)

```yaml
name: endpoint-compromise
title: Endpoint compromise - triage, scope and isolate
trigger:
  title_any: [LSASS, comsvcs, "UAC Bypass", "PowerShell Encoded", "Renamed PsExec", ...]
  techniques_any: [T1003.001, T1548.002, T1059.001, T1547.001, T1053.005, ...]
priority: 50
group_by: host
steps:
  - {id: iocs, action: extract_iocs}
  - {id: ti, action: enrich_ti}
  - {id: asset, action: enrich_asset}
  - {id: identity, action: enrich_identity}
  - id: process_tree
    action: query_kql
    when: "alert.hosts"
    on_error: continue
    with:
      name: suspicious process lineage on the host (Defender XDR)
      kql: |
        DeviceProcessEvents
        | where DeviceName startswith tolower("{{ alert.hosts[0] }}")
        ...
  - id: c2_from_host
    action: query_splunk
    ...
  - id: score
    action: score
    with:
      add:
        "host talks to known C2": "{{ 25 if steps.c2_from_host and steps.c2_from_host.count else 0 }}"
  - id: approve
    action: require_approval
    when: "ctx.score >= 70"
    with: {message: "Isolate {{ alert.hosts | join(', ') }} from the network? (risk score {{ ctx.score }})"}
  - id: isolate
    action: contain_host
    when: "ctx.score >= 70"
    foreach: "alert.hosts"
    with: {host: "{{ item }}"}
  - id: notify
    action: notify
    with: {message: "Endpoint case {{ case.id }}: {{ alert.title }} on {{ alert.hosts | join(', ') }} (score {{ ctx.score }})"}
```

**What just happened.** Read it top to bottom like a recipe:

1. **Which alerts?** Any alert whose title contains one of the `title_any` words (not case-sensitive) **or**
   whose ATT&CK technique is in `techniques_any`. When several playbooks match, the highest `priority` wins.
2. **Which case?** `group_by: host`, so every alert about WS-FIN-07 joins the case with key
   `endpoint-compromise:host:WS-FIN-07`.
3. **Which steps?** In order: pull the IOCs out of the alert, check threat intel, look up the asset and the
   user, run one KQL and one SPL query, calculate a score, and **only if the score is 70 or more** ask a
   human before isolating the host. Then send a notification.

The `{{ ... }}` parts are filled in for each alert. `{{ alert.hosts[0] }}` becomes `WS-FIN-07`.

**The command, piece by piece.** Every key in a playbook:

| Key | What it does |
|---|---|
| `name` | The playbook's ID. Used in group keys and logs. |
| `title` | Human-readable name, shown in the case timeline ("Running playbook '...'"). |
| `description` | Free text for humans (in the full file). |
| `trigger` | Which alerts this playbook handles. |
| `trigger.title_any` | List of text pieces. Matches if the alert title contains any of them. |
| `trigger.techniques_any` | List of ATT&CK IDs. Matches if the alert has any of them. With `title_any` also set, **either** may match. |
| `trigger.sources` / `trigger.min_severity` | Optional extra filters: only `splunk`/`sentinel`/`wazuh` alerts, only from this severity up. |
| `priority` | When several playbooks match, the highest number wins. |
| `group_by` | `host`, `ip`, `user` or `title`. The first value of that kind in the alert becomes part of the group key. |
| `steps` | The list of steps, run top to bottom. |
| `id` | The step's name. Later steps read its result as `steps.<id>`, e.g. `steps.c2_from_host.count`. |
| `action` | What the step does: `extract_iocs`, `enrich_ti`, `enrich_asset`, `enrich_identity`, `query_splunk`, `query_kql`, `score`, `require_approval`, `contain_host`, `block_ip`, `block_domain`, `disable_user`, `revoke_sessions`, `reset_password`, `purge_email`, `notify`, `set_status`, `assign`, `close_case`, `ai_summary`. |
| `when` | A condition. If it is false the step is skipped and the timeline says `skip ... (condition false: ...)`. |
| `foreach` | A list. The step runs once per item, and `{{ item }}` is the current item. |
| `with` | The settings passed to the action (`name`, `kql`, `spl`, `message`, `host`...). |
| `on_error: continue` | If the step fails (a query error), carry on. Without it the case stops at status "Needs analyst". |
| `alert` / `ctx` / `steps` / `case` | What expressions can read: the alert (`alert.hosts`, `alert.ips`, `alert.users`, `alert.domains`), the running context (`ctx.score`, `ctx.ti_hits`), earlier step results, and the case (`case.id`). |

**How this leads to the next step.** You now know that `group_by: host` is what put 19 alerts into one
case. Let's open that case and check which tools those alerts came from.

---

### Step 3 - Correlation: one incident, two SIEMs

**The idea.** **Correlation** means recognising that several alerts are about the same incident. Good
correlation saves hours: you read one case instead of nineteen. Bad correlation either hides a second
incident inside a big case, or splits one incident over several cases.

**What we're going to do.** Open the WS-FIN-07 case, count its alerts per source, and find out why the
DNS tunnel was split into three cases.

**Do it.** In the browser, on http://localhost:5000, click the case titled
**Domain Controller or Trust Discovery with nltest** (the case gets the title of its *first* alert).
Look at the **Grouped by** line in the box at the top, then scroll down to **Alerts (19)** and read the list.

Then go back to the queue and open the three DNS tunnel cases one by one:
**DNS Query With a Very Long Base32 Label (DNS Tunnelling)**,
**Sigma: DNS Query With a Very Long Base32 Label (DNS Tunnelling)** and
**DNS tunnelling - many long DNS names to one domain (Zeek)**. Compare their **Grouped by** lines and their
**Artifacts** tables.

**What you should see.** For the WS-FIN-07 case:

```text
Grouped by   endpoint-compromise:host:WS-FIN-07
Alerts (19)
  ... splunk   LSASS Memory Dump via comsvcs.dll MiniDump (critical)
  ... splunk   Renamed PsExec Execution (high)
  ... (9 alerts from splunk)
  ... sentinel Sigma: Suspicious LSASS Process Access (high)
  ... sentinel Sigma: UAC Bypass via ms-settings Shell Open Command Hijack (high)
  ... (10 alerts from sentinel)
```

For the three DNS tunnel cases:

```text
DNS Query With a Very Long Base32 Label (DNS Tunnelling)          (from Splunk / Sysmon)
  Grouped by  c2-beacon:title:DNS Query With a Very Long Base32 Label (DNS Tunnelling)
  Artifacts   domain fmeknlq6s4er6chffrqbsiwl6fyaidpxkmvejl7rekzv55fn.635.t.exfil-dns.test, host SRV-FILE-01
Sigma: DNS Query With a Very Long Base32 Label (DNS Tunnelling)   (from Sentinel / Sysmon)
  Grouped by  c2-beacon:title:Sigma: DNS Query With a Very Long Base32 Label (DNS Tunnelling)
DNS tunnelling - many long DNS names to one domain (Zeek)          (from Sentinel / Zeek)
  Grouped by  c2-beacon:ip:10.10.10.20
  Artifacts   domain exfil-dns.test, ip 10.10.10.20 (benign)
```

**What just happened.** The WS-FIN-07 case holds **19 alerts: 9 from Splunk and 10 from Sentinel**, all with
the group key `endpoint-compromise:host:WS-FIN-07`. Two SIEMs, one incident, one case.

The DNS tunnel went wrong. All three alerts describe the same exfiltration from SRV-FILE-01 (10.10.10.20),
but their playbook, `c2-beacon`, groups by **IP**:

- The Zeek-based rule gave an IP entity, `10.10.10.20` (SRV-FILE-01's own address), so its key is
  `c2-beacon:ip:10.10.10.20`.
- The two Sysmon-based rules gave **no IP at all**, only a host and a very long query name. With nothing to
  group by, the SOAR falls back to the **title**, and the two titles differ ("Sigma: " in front).

Grouping keys are a design choice with trade-offs. Here grouping by host for all DNS tunnel alerts
would have merged them. In a real SOC an analyst merges such cases by hand and raises a ticket to fix
the entity mapping.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| Case title | The title of the first alert that opened the case. Later alerts don't rename it. |
| **Grouped by** | The group key: `<playbook name>:<group_by>:<value>`. |
| **Alerts (N)** | Every alert that joined, with time, source (`splunk`, `sentinel`, `wazuh`), title and severity. Click one to see its raw JSON. |
| **Artifacts** | The IOCs the playbook pulled out (host, user, ip, domain, sha256) and their verdict after enrichment. |
| `:title:` in a key | The fallback when the alert has no value of the `group_by` kind. A warning sign for correlation. |

**How this leads to the next step.** Each case also has a **risk score** that decides whether the
playbook asks to contain anything. You should be able to rebuild that number by hand.

---

### Step 4 - Read a risk score

**The idea.** A risk score turns "how worried should I be" into a number, so the queue can be sorted and
the playbook can decide when to ask for containment. It is only useful if you can explain every point
in it. The `score` action starts from a base value for the alert's severity and adds points for evidence.

**What we're going to do.** Open the SSH brute force case and rebuild its score line by line.

**Do it.** On http://localhost:5000, open the case **SSH Brute Force (20+ failures from one source in 5 minutes)**.
In the **Timeline**, find the line that starts with `Risk score`. Click **show query & results** under the two
`Splunk ...` lines above it to see what the queries found.

The rules of the score (from `soar\actions.py`):

```text
base:  informational 10, low 20, medium 40, high 60, critical 75
+25    an IP / domain / hash that threat intel marks malicious (confidence 70 or more)
+10    the asset is high criticality   (+20 if critical)
+15    a privileged (admin) account is involved
+N     whatever the playbook adds in its score step
cap    the total never goes above 100
```

**What you should see.**

```text
Threat intel: 1 hit(s): 198.51.100.23 = SSH brute-forcer
Assets: none known
Splunk successful logins from the attacking IP: 1 row(s)
Splunk web requests from the same IP to PHP pages (post-exploitation?): 1 row(s)
Risk score 100 -> critical: base 60 (high), +30 login succeeded after brute force, +25 webshell use from the same IP
[SIMULATED] Blocked 198.51.100.23 at the firewall; Suricata drop rule appended to soar/state/soar-blocklist.rules
Waiting for analyst approval #5: Disable compromised account(s) deploy and isolate WEB-01 for forensics?
```

(The approval number after `#` will be different for you.)

**What just happened.** Add it up: **60** (the alert is high severity) **+ 30** (the `success` query found
`deploy` logging in from the attacker's IP) **+ 25** (the `web_after` query found PHP webshell requests from
the same IP) **= 115, capped at 100**. The two playbook queries added 55 points. A brute force that failed
would have stayed at 60.

Two things did **not** add points. The threat intel hit is a confidence-60 "SSH brute-forcer" entry, so it
counts as *suspicious*, not *malicious* (malicious needs 70+). And "Assets: none known" because the Splunk
alert carried no host name, so the +10 for WEB-01 (a high-criticality asset) was not given.

Notice also that the playbook **blocked the IP before asking**, and asked only before disabling the account
and isolating the server. Blocking a brute-forcing IP is low-risk. Isolating a web server is not.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `Risk score 100 -> critical` | The final score and the case severity it maps to (80+ critical, 60+ high, 40+ medium). |
| `base 60 (high)` | Starting value from the alert's severity. |
| `+30 login succeeded after brute force` | From the playbook's `score` step: `{{ 30 if steps.success.count else 0 }}`. |
| `+25 webshell use from the same IP` | From `{{ 25 if steps.web_after.count else 0 }}`. |
| `show query & results` | Expands the exact SPL the step ran and the rows it got back. |
| `[SIMULATED]` | A response action that only wrote to `soar\state\`; it shows the real call it would make. |

**How this leads to the next step.** Several cases now wait for a human. Approving is the most important
click in a SOAR, so look closely at what it does.

---

### Step 5 - Approve one action, reject another

**The idea.** An **approval gate** (`require_approval`) is what makes automation safe to run at 3 a.m.:
the playbook collects evidence by itself, but a person decides before a laptop is cut off the network.
**Approve** resumes the playbook right after the gate. **Reject** stops it there for good; the case stays
open for the analyst.

**What we're going to do.** Approve isolating WS-FIN-07, reject the beaconing case's request, and find
where the SOAR recorded the isolation.

**Do it.** In the browser:

1. Open the case **Domain Controller or Trust Discovery with nltest** (the WS-FIN-07 case). At the top it
   says **Playbook is waiting for you: Isolate WS-FIN-07 from the network? (risk score 100)**. Click **Approve**.
2. Open the case **Possible beaconing - regular connections to a rare external host**. It asks to isolate
   six workstations. Click **Reject**. (Step 6 explains why.)

Then in PowerShell, in `C:\Users\omara\soc-lab`, look at the file the isolation was written to:

```powershell
Get-Content soar\state\containment.json
```

**What you should see.** The end of the WS-FIN-07 timeline:

```text
APPROVED: Isolate WS-FIN-07 from the network? (risk score 100)
Approval for 'approve' granted - continuing
[SIMULATED] Isolated WS-FIN-07 - real call: POST https://api.securitycenter.microsoft.com/api/machines/<machineId of WS-FIN-07>/isolate {"IsolationType":"Full"}
Notification (set SOAR_NOTIFY_WEBHOOK for Slack/Teams): Endpoint case 3: LSASS Memory Dump via comsvcs.dll MiniDump on WS-FIN-07 (score 100)
Playbook finished
```

The end of the beaconing timeline:

```text
Waiting for analyst approval #7: Isolate WS-IT-01, WS-HR-03, WS-FIN-02, WS-FIN-04, WS-FIN-07, WS-SALES-11?
REJECTED: Isolate WS-IT-01, WS-HR-03, WS-FIN-02, WS-FIN-04, WS-FIN-07, WS-SALES-11?
```

And the file:

```text
{
  "WS-FIN-07": {
    "case": 3,
    "action": "isolate",
    "time": "2026-12-10T11:28:22+00:00"
  }
}
```

**What just happened.** After **Approve**, the playbook continued with the step after `approve`, which is
`isolate`. It logged the exact API call a real SOAR would send to Microsoft Defender for Endpoint (the
`<machineId of WS-FIN-07>` part is the device ID Defender would look up; it is part of the log text, not
something you type). It recorded the action in `soar\state\containment.json` and the case status became
**In progress**.

After **Reject**, the timeline only says `REJECTED: ...`. No later step runs, nothing is isolated, and the
case goes to **In progress** so the analyst keeps working it. The decision stays with the human.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| **Approve** / **Reject** | Buttons on the case page. They send the decision for that approval to the SOAR. |
| `Approval for 'approve' granted - continuing` | `approve` is the step `id` of the gate; the playbook resumes after it. |
| `real call: POST .../machines/.../isolate` | The Defender for Endpoint API a production SOAR would call. |
| `Get-Content` | PowerShell: print a text file. |
| `soar\state\containment.json` | The lab's record of simulated isolations: host, case number, action, time (UTC). |

**How this leads to the next step.** You rejected the beaconing request without proof. Next you prove it
was right, and you find something worse: that playbook had already blocked an IP before it asked you.

---

### Step 6 - Automation gone wrong

**The idea.** Automation is only as good as its input. If a detection is noisy, a playbook that acts on
it automatically spreads the mistake at machine speed. "Possible beaconing" looks for **regular**
connections to an external host. Malware beacons regularly, but so do chat and mail clients.

**What we're going to do.** Read what the `c2-beacon` playbook did on the beaconing case, then use SPL and
KQL to prove which destination is malicious and which is benign.

**Do it.** In the browser, open the case **Possible beaconing - regular connections to a rare external host**
and read the timeline. Then run this search in Splunk (http://localhost:8000, search bar, time picker
**All time**):

```spl
index=zeek sourcetype="zeek:conn" (id.resp_h="203.0.113.66" OR id.resp_h="52.114.88.29")
| rename id.orig_h AS src id.resp_h AS dest
| stats count sum(orig_bytes) AS bytes_out by dest src
| lookup soclab_assets ip AS src OUTPUT host
| lookup soclab_threat_intel indicator AS dest OUTPUT threat
```
<!-- expect: QuillBeacon C2; WS-FIN-07; WS-SALES-11; 52.114.88.29 -->

And this query in the KQL console (http://localhost:5000/kql, paste it, press **Run**):

```kql
DeviceNetworkEvents
| where RemoteIP in ("203.0.113.66", "52.114.88.29")
| summarize Connections = count(), Devices = dcount(DeviceName) by RemoteIP, RemoteUrl, InitiatingProcessFileName
| join kind=leftouter (ThreatIntelligenceIndicator | project RemoteIP = NetworkIP, ThreatType) on RemoteIP
| project RemoteIP, RemoteUrl, InitiatingProcessFileName, Connections, Devices, ThreatType
```
<!-- expect: presence.teams.microsoft.com; ms-teams.exe; QuillBeacon C2; msteamsupd.exe -->

**What you should see.** The case timeline:

```text
Threat intel: 1 hit(s): 203.0.113.66 = QuillBeacon C2
Splunk internal hosts talking to the suspicious destination(s) (Zeek conn.log): 6 row(s)
Risk score 85 -> critical: base 40 (medium), +25 threat-intel match, +20 repeated connections (beaconing)
[SIMULATED] Blocked 52.114.88.29 at the firewall; Suricata drop rule appended to soar/state/soar-blocklist.rules
[SIMULATED] Blocked 203.0.113.66 at the firewall; Suricata drop rule appended to soar/state/soar-blocklist.rules
Waiting for analyst approval #7: Isolate WS-IT-01, WS-HR-03, WS-FIN-02, WS-FIN-04, WS-FIN-07, WS-SALES-11?
```

The Splunk search:

```text
dest          src          count  bytes_out  host         threat
203.0.113.66  10.10.20.57  867    3476199    WS-FIN-07    QuillBeacon C2
52.114.88.29  10.10.20.11  128    79501      WS-IT-01
52.114.88.29  10.10.20.33  117    71518      WS-HR-03
52.114.88.29  10.10.20.52  117    74261      WS-FIN-02
52.114.88.29  10.10.20.54  112    69053      WS-FIN-04
52.114.88.29  10.10.20.57  115    70481      WS-FIN-07
52.114.88.29  10.10.20.71  117    74679      WS-SALES-11
```

The KQL query:

```text
RemoteIP      RemoteUrl                     InitiatingProcessFileName  Connections  Devices  ThreatType
52.114.88.29  presence.teams.microsoft.com  ms-teams.exe               692          6
52.114.88.29  presence.teams.microsoft.com  msedge.exe                 10           4
52.114.88.29  presence.teams.microsoft.com  chrome.exe                 4            2
203.0.113.66  sync.cloudmetrics-api.test    msteamsupd.exe             867          1        QuillBeacon C2
```

**What just happened.** The Sentinel rule put two destinations into one incident: the real C2 and the
**Microsoft Teams presence service**. The playbook then blocked **every external IP in the alert**,
including `52.114.88.29`, **before asking anyone**, and offered to isolate every workstation that talked
to either IP.

The data settles it:

- **203.0.113.66**: one device (WS-FIN-07), the process `msteamsupd.exe` (a fake "Teams updater"), 867
  connections, listed in threat intel as **QuillBeacon C2**. Malicious.
- **52.114.88.29**: all six workstations, the signed `ms-teams.exe` and two browsers, the domain
  `presence.teams.microsoft.com`, not in threat intel. Benign.

In a real company that automatic block would have broken Teams for everyone, and approving the isolation
would have taken six desks offline. Rejecting it was the only correct answer.

**The command, piece by piece.** The SPL search:

| Piece | What it does |
|---|---|
| `index=zeek sourcetype="zeek:conn"` | Zeek's connection log: one event per network connection. |
| `(id.resp_h="203.0.113.66" OR id.resp_h="52.114.88.29")` | Only connections **to** one of the two IPs (`resp_h` = responder host). |
| `rename id.orig_h AS src id.resp_h AS dest` | Shorter names: `src` = the internal machine, `dest` = the external IP. |
| `stats count sum(orig_bytes) AS bytes_out by dest src` | One row per pair: number of connections and bytes sent out. |
| `lookup soclab_assets ip AS src OUTPUT host` | Adds the host name for each internal IP. |
| `lookup soclab_threat_intel indicator AS dest OUTPUT threat` | Adds the threat name if the destination is in threat intel (empty if not). |

The KQL query:

| Piece | What it does |
|---|---|
| `DeviceNetworkEvents` | Defender XDR's network connection table. |
| `where RemoteIP in (...)` | Only the two destinations. |
| `summarize Connections = count(), Devices = dcount(DeviceName) by RemoteIP, RemoteUrl, InitiatingProcessFileName` | Per destination and process: how many connections, from how many devices. |
| `join kind=leftouter (ThreatIntelligenceIndicator ...) on RemoteIP` | Adds the threat type when the IP is in TI. `leftouter` keeps rows with no TI match. |
| `project ...` | Chooses the columns to show, in this order. |

**How this leads to the next step.** The problem is not the analyst; it is the playbook. It trusts every
IP in an alert. Next you change it so it only blocks what threat intel says is malicious.

---

### Step 7 - Fix the playbook, check it, dry-run it

**The idea.** A playbook is code. You change code carefully: make the edit, **check** it (does the YAML
parse, do the actions exist, do the expressions compile), **test** it on a sample alert where nothing real
can be harmed (a **dry run**), and only then load it into the running SOAR.

**What we're going to do.** Change three places in `c2-beacon.yml`: block only IPs that threat intel marks
malicious, scope only hosts that talked to those IPs, and make the notification tell the truth. Then check
the file, dry-run it on the beaconing alert, and restart the SOAR.

**Do it.** First open the file in VS Code, from PowerShell in `C:\Users\omara\soc-lab`:

```powershell
code soar\playbooks\c2-beacon.yml
```

In VS Code, make these three edits. Keep the spaces at the start of each line exactly as shown.

**Edit 1.** Find the step `- id: scope`. Change its `name:` line and the line that starts with `({% for ip`
so that the step looks like this:

```yaml
  - id: scope
    action: query_splunk
    on_error: continue
    with:
      name: internal hosts talking to the malicious destination(s) (Zeek conn.log)
      spl: >
        index=zeek sourcetype="zeek:conn"
        ({% for h in ctx.ti_hits if h.type == 'ip' and h.verdict == 'malicious' %}id.resp_h="{{ h.value }}" {% if not loop.last %}OR {% endif %}{% else %}id.resp_h="0.0.0.0"{% endfor %})
        | rename id.orig_h AS src
        | stats count sum(orig_bytes) AS bytes_out earliest(_time) AS first latest(_time) AS last by src
        | lookup soclab_assets ip AS src OUTPUT host
```

**Edit 2.** Replace the whole `- id: block_ips` step (3 lines) with these 4 lines:

```yaml
  - id: block_ips
    action: block_ip
    # only IPs that threat intel marks malicious - never "every external IP in the alert"
    foreach: "ctx.ti_hits | selectattr('type', 'equalto', 'ip') | selectattr('verdict', 'equalto', 'malicious') | map(attribute='value') | list"
    with: {ip: "{{ item }}"}
```

**Edit 3.** Replace the one-line `- {id: notify, ...}` step near the end with:

```yaml
  - id: notify
    action: notify
    with: {message: "C2 case {{ case.id }}: blocked {{ ctx.ti_hits | selectattr('type', 'equalto', 'ip') | selectattr('verdict', 'equalto', 'malicious') | map(attribute='value') | join(', ') or 'no IPs' }}"}
```

Save with **Ctrl+S**. Now **check** the file. In PowerShell, in `C:\Users\omara\soc-lab` (one line):

```powershell
.\.venv\Scripts\python -c "from ai.assistant import _validate_playbook; from pathlib import Path; pb, errors = _validate_playbook(Path('soar/playbooks/c2-beacon.yml').read_text(encoding='utf-8')); print(errors or 'OK')"
```

Next, create the dry-run helper once. In PowerShell, in `C:\Users\omara\soc-lab`:

```powershell
code dryrun.py
```

VS Code opens an empty file. Paste this, then save with **Ctrl+S**:

```python
# dryrun.py - run ONE playbook on ONE sample alert, in a throw-away SOAR.
# Usage (PowerShell, in C:\Users\omara\soc-lab):
#   .\.venv\Scripts\python dryrun.py soar\playbooks\c2-beacon.yml beaconing
# The case database and the simulated block/isolate lists go to a temporary folder,
# so the real SOAR on http://localhost:5000 is not touched. Query steps DO run on Splunk/Kusto.
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, r"C:\Users\omara\soc-lab")
import yaml  # noqa: E402

from soar import actions  # noqa: E402
from soar.engine import Engine  # noqa: E402
from soar.store import Store  # noqa: E402

ALERTS = {
    "beaconing": ("sentinel", {
        "Title": "Possible beaconing - regular connections to a rare external host",
        "Severity": "Medium", "Techniques": ["T1071.001"],
        "Entities": [{"Type": "ip", "Address": "52.114.88.29"}, {"Type": "ip", "Address": "203.0.113.66"}]
                    + [{"Type": "host", "HostName": h} for h in ("ws-fin-07.meridian.local", "ws-it-01.meridian.local")]}),
    "dns-tunnel": ("splunk", {
        "search_name": "SOC Lab - DNS Query With a Very Long Base32 Label (DNS Tunnelling)",
        "result": {"Computer": "SRV-FILE-01.meridian.local", "soc_severity": "high", "soc_mitre": "T1048.003",
                   "QueryName": "fmeknlq6s4er6chffrqbsiwl6fyaidpxkmvejl7rekzv55fn.635.t.exfil-dns.test"}}),
    "domain-admin": ("splunk", {
        "search_name": "SOC Lab - Member Added to a Privileged Domain or Local Group",
        "result": {"Computer": "DC01.meridian.local", "soc_severity": "high", "soc_mitre": "T1098",
                   "SubjectUserName": "m.reyes", "TargetUserName": "Domain Admins",
                   "MemberName": "CN=svc_bkp,CN=Users,DC=meridian,DC=local"}}),
}

playbook_file, alert_name = sys.argv[1], sys.argv[2]
tmp = Path(tempfile.mkdtemp(prefix="soar-dryrun-"))
actions.STATE = tmp                                   # simulated actions write here, not to soar\state
pb = yaml.safe_load(Path(playbook_file).read_text(encoding="utf-8"))
engine = Engine(Store(tmp / "soar.db"), playbooks=[pb])
source, payload = ALERTS[alert_name]
case_id = engine.handle(source, payload)

shown = 0
def show_new_lines():
    global shown
    timeline = engine.store.case(case_id)["timeline"]
    for t in timeline[shown:]:
        print(" ", t["message"][:220])
    shown = len(timeline)

show_new_lines()
for a in engine.store.case(case_id)["approvals"]:
    if a["state"] == "pending":
        print("-- dry run: approving --")
        engine.decide(a["id"], approve=True)
        show_new_lines()
for f in sorted(tmp.glob("*.json")):
    print(f"{f.name}: {json.dumps(json.loads(f.read_text()), indent=None)[:300]}")
```

Run the dry run, in PowerShell, in `C:\Users\omara\soc-lab`:

```powershell
.\.venv\Scripts\python dryrun.py soar\playbooks\c2-beacon.yml beaconing
```

When the dry run looks right, load the new playbook into the real SOAR:

```powershell
docker restart soclab-soar
```

**What you should see.** The check prints:

```text
OK
```

The dry run prints:

```text
  New case from sentinel alert 'Possible beaconing - regular connections to a rare external host' (medium)
  Running playbook 'Command-and-control traffic - scope, block, contain'
  Extracted IOCs: {'host': 2, 'user': 0, 'ip': 2, 'domain': 0, 'sha256': 0}
  Threat intel: 1 hit(s): 203.0.113.66 = QuillBeacon C2
  Splunk internal hosts talking to the malicious destination(s) (Zeek conn.log): 1 row(s)
  Risk score 85 -> critical: base 40 (medium), +25 threat-intel match, +20 repeated connections (beaconing)
  [SIMULATED] Blocked 203.0.113.66 at the firewall; Suricata drop rule appended to soar/state/soar-blocklist.rules
  skip block_domains (nothing in alert.domains)
  Waiting for analyst approval #1: Isolate WS-FIN-07?
-- dry run: approving --
  APPROVED: Isolate WS-FIN-07?
  Approval for 'approve' granted - continuing
  [SIMULATED] Isolated WS-FIN-07 - real call: POST https://api.securitycenter.microsoft.com/api/machines/<machineId of WS-FIN-07>/isolate {"IsolationType":"Full"}
  Notification (set SOAR_NOTIFY_WEBHOOK for Slack/Teams): C2 case 1: blocked 203.0.113.66
  Playbook finished
blocklist.json: {"203.0.113.66": {"case": 1, "type": "ip", "time": "..."}}
containment.json: {"WS-FIN-07": {"case": 1, "action": "isolate", "time": "..."}}
```

`docker restart soclab-soar` prints `soclab-soar`. On http://localhost:5000/playbooks the **c2-beacon**
playbook now shows your edits.

**What just happened.** `OK` means the file parses as YAML, every action exists, step IDs are unique, and
every `when`, `foreach` and `{{ }}` template compiles in the SOAR's own sandbox. If you broke the
indentation you would see an error such as `YAML does not parse: ...` with a line number instead.

The dry run fed the beaconing alert to **only your playbook**, in a temporary folder. Compare it with the
real case in step 6: only `203.0.113.66` is blocked, the scope query now finds **1** host instead of 6,
the approval asks to isolate **WS-FIN-07** only, and the notification says what was really blocked.
The dry run approves automatically so you can see the steps after the gate. Note that the log line still
says `soar/state/soar-blocklist.rules`; in a dry run that file goes to the temporary folder.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `ctx.ti_hits` | The list the `enrich_ti` step builds: one entry per threat-intel match, with `type`, `value`, `threat`, `confidence`, `verdict`. |
| `selectattr('type', 'equalto', 'ip')` | Keep only entries whose `type` is `ip`. |
| `selectattr('verdict', 'equalto', 'malicious')` | Keep only malicious ones (TI confidence 70 or more). |
| `map(attribute='value')` / `list` | Take just the IP strings and turn them into a list for `foreach`. |
| `{% for h in ctx.ti_hits if ... %} ... {% else %}id.resp_h="0.0.0.0"{% endfor %}` | Builds `id.resp_h="..." OR ...` for every malicious IP; with none, searches a dummy IP so the query returns 0 rows. |
| `join(', ') or 'no IPs'` | Joins the IPs with commas; prints `no IPs` if the list is empty. |
| `.\.venv\Scripts\python -c "..."` | Runs a one-line Python program with the lab's Python. |
| `_validate_playbook(...)` | The lab's playbook checker (the same one the AI uses in lesson 13). Prints `OK` or a list of errors. |
| `dryrun.py <playbook file> <alert name>` | Runs one playbook on one built-in sample alert: `beaconing`, `dns-tunnel` or `domain-admin`. |
| `docker restart soclab-soar` | Restarts the SOAR container so it reads the playbooks again. |

**How this leads to the next step.** IPs are fixed. But the SOAR also blocked **domains** during the
first run, and the block list has its own problem.

---

### Step 8 - The domain block list bug

**The idea.** DNS tunnelling hides data inside DNS names: every query asks for a different, unique name
like `fmeknlq6...fn.635.t.exfil-dns.test`. Blocking one such name does nothing, because the next query uses
another name. You block the **registered domain** (`exfil-dns.test`) once.

**What we're going to do.** Read the SOAR's block list, find the useless entries, change the `block_domains`
step to block the base domain, and dry-run it on the DNS tunnel alert.

**Do it.** In PowerShell, in `C:\Users\omara\soc-lab`:

```powershell
Get-Content soar\state\blocklist.json
```

Then in VS Code (`code soar\playbooks\c2-beacon.yml`), replace the `- id: block_domains` step with:

```yaml
  - id: block_domains
    action: block_domain
    # block the registered domain once (exfil-dns.test), not every one-off tunnel name
    foreach: "alert.domains"
    with: {domain: "{{ item.split('.')[-2:] | join('.') }}"}
```

Save (**Ctrl+S**), check the file again with the same `_validate_playbook` command as in step 7, and run the
dry run on the DNS tunnel sample. In PowerShell, in `C:\Users\omara\soc-lab`:

```powershell
.\.venv\Scripts\python dryrun.py soar\playbooks\c2-beacon.yml dns-tunnel
```

Then `docker restart soclab-soar` again.

**What you should see.** The block list from the first run (trimmed to the domain entries):

```text
  "fmeknlq6s4er6chffrqbsiwl6fyaidpxkmvejl7rekzv55fn.635.t.exfil-dns.test": {
    "case": 1,
    "type": "domain",
  ...
  "exfil-dns.test": {
    "case": 11,
    "type": "domain",
  ...
  "files.dropzone-share.test": { ... "type": "domain" ...
  "sync.cloudmetrics-api.test": { ... "type": "domain" ...
```

The dry run, after the fix:

```text
  Threat intel: 0 hit(s)
  Splunk internal hosts talking to the malicious destination(s) (Zeek conn.log): 0 row(s)
  Risk score 60 -> high: base 60 (high), +0 repeated connections (beaconing)
  skip block_ips (nothing in ctx.ti_hits | selectattr('type', 'equalto', 'ip') | ... | list)
  [SIMULATED] Sinkholed exfil-dns.test on the corporate DNS resolver (DC01)
  skip approve (condition false: steps.scope and steps.scope.count)
  skip isolate (condition false: steps.scope and steps.scope.count)
  Notification (set SOAR_NOTIFY_WEBHOOK for Slack/Teams): C2 case 1: blocked no IPs
  Playbook finished
blocklist.json: {"exfil-dns.test": {"case": 1, "type": "domain", "time": "..."}}
```

Before the fix, the same dry run printed
`Sinkholed fmeknlq6s4er6chffrqbsiwl6fyaidpxkmvejl7rekzv55fn.635.t.exfil-dns.test`.

**What just happened.** The block list held the full tunnel name **and** `exfil-dns.test` (the Zeek-based
rule happened to report the base domain). The full name is useless: it was used once and never again.
With the fix, `item.split('.')` cuts the name into labels, `[-2:]` keeps the last two (`exfil-dns`,
`test`), and `join('.')` glues them back together: `exfil-dns.test`.

Two cautions a reviewer would raise. "Last two labels" is wrong for domains like `example.co.uk` (it would
block all of `co.uk`); production code uses the Public Suffix List. And the IP block is still automatic for
TI-confirmed IPs; whether domain blocks should wait for approval is a team decision.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `Get-Content soar\state\blocklist.json` | Shows every simulated IP and domain block: value, case number, type, time. |
| `foreach: "alert.domains"` | Runs the block once per domain in the alert. |
| `item.split('.')` | `"a.b.t.exfil-dns.test"` becomes `["a", "b", "t", "exfil-dns", "test"]`. |
| `[-2:]` | The last two items of that list. |
| `join('.')` | Puts them back together with dots. |
| `dryrun.py ... dns-tunnel` | Feeds the sample Splunk DNS tunnel alert (SRV-FILE-01) to the playbook. |

**How this leads to the next step.** You can now read, fix and test playbooks. Time to write one from
scratch for an alert type that has no good playbook yet.

---

### Step 9 - Write a new playbook

**The idea.** In step 1, "Member Added to a Privileged Domain or Local Group" landed in the generic
endpoint playbook, which asked to **isolate DC01**: cut the domain controller off the network, which
would stop every login in the company. A privileged-group change needs different questions: who made the
change, is there a change ticket, has the new account already been used? The right containment is to
disable the new account, not to isolate the DC.

**What we're going to do.** Create `privileged-group-change.yml`, check it, dry-run it on the Domain Admins
alert, and run its two queries yourself.

**Do it.** In PowerShell, in `C:\Users\omara\soc-lab`, create the file:

```powershell
code soar\playbooks\privileged-group-change.yml
```

Paste this into the empty file and save (**Ctrl+S**):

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

Check it, in PowerShell, in `C:\Users\omara\soc-lab` (one line):

```powershell
.\.venv\Scripts\python -c "from ai.assistant import _validate_playbook; from pathlib import Path; pb, errors = _validate_playbook(Path('soar/playbooks/privileged-group-change.yml').read_text(encoding='utf-8')); print(errors or 'OK')"
```

Dry-run it:

```powershell
.\.venv\Scripts\python dryrun.py soar\playbooks\privileged-group-change.yml domain-admin
```

Run its first query yourself in the KQL console (http://localhost:5000/kql):

```kql
SecurityEvent
| where EventID in (4720, 4728, 4732, 4756)
| project TimeGenerated, Computer, EventID, Actor = SubjectUserName, Target = TargetUserName, MemberName
| order by TimeGenerated asc
```
<!-- expect: svc_bkp; Domain Admins; m.reyes; DC01.meridian.local -->

And the second one:

```kql
let created = SecurityEvent | where EventID == 4720 | project Created = TimeGenerated, TargetUserName;
SecurityEvent
| where EventID == 4624
| join kind=inner created on TargetUserName
| where TimeGenerated between (Created .. Created + 1d)
| project TimeGenerated, TargetUserName, Computer, IpAddress, WorkstationName
```
<!-- expect: svc_bkp; DC01.meridian.local; 10.10.20.57; WS-FIN-07 -->

Finally `docker restart soclab-soar`, so the SOAR loads the new playbook.

**What you should see.** The check prints `OK`. The dry run:

```text
  New case from splunk alert 'Member Added to a Privileged Domain or Local Group' (high)
  Running playbook 'New member in a privileged group - verify the change, contain if unauthorised'
  Extracted IOCs: {'host': 1, 'user': 2, 'ip': 0, 'domain': 0, 'sha256': 0}
  Identities: m.reyes (IT, PRIVILEGED)
  KQL who changed which privileged group, and when: 2 row(s)
  KQL logons by accounts created in the last day: 1 row(s)
  Risk score 95 -> critical: base 60 (high), +15 privileged account, +20 new account already used
  Waiting for analyst approval #1: Is there a change ticket for svc_bkp, Domain Admins? If not, disable the new account(s): svc_bkp
-- dry run: approving --
  APPROVED: Is there a change ticket for svc_bkp, Domain Admins? If not, disable the new account(s): svc_bkp
  Approval for 'approve' granted - continuing
  [SIMULATED] Disabled svc_bkp - real calls: AD Disable-ADAccount -Identity svc_bkp; Graph PATCH /v1.0/users/svc_bkp {"accountEnabled": false}
  Notification (set SOAR_NOTIFY_WEBHOOK for Slack/Teams): Privileged group change case 1: 2 change event(s); disabled svc_bkp after approval. Reset the password of the actor account.
  Playbook finished
disabled_users.json: {"svc_bkp": {"case": 1, "time": "..."}}
```

The two queries:

```text
TimeGenerated         Computer             EventID  Actor    Target         MemberName
2026-12-09T10:52:31Z  DC01.meridian.local  4720     m.reyes  svc_bkp
2026-12-09T10:52:45Z  DC01.meridian.local  4728     m.reyes  Domain Admins  CN=svc_bkp,CN=Users,DC=meridian,DC=local

TimeGenerated         TargetUserName  Computer             IpAddress    WorkstationName
2026-12-09T13:15:02Z  svc_bkp         DC01.meridian.local  10.10.20.57  WS-FIN-07
```

**What just happened.** On DC01, `m.reyes` created the account `svc_bkp` (event **4720**) and 14 seconds later
added it to **Domain Admins** (event **4728**). At 13:15 `svc_bkp` logged on to DC01 from **WS-FIN-07**
(10.10.20.57), the infected workstation. The playbook turned that into a precise question for the
analyst ("is there a change ticket?") and, after approval, disabled the right account: the **new member**
`svc_bkp`, not the actor `m.reyes` (whose password was stolen; he needs a reset, which the notification
says). Priority **58** beats endpoint-compromise (**50**), so after the restart these alerts go to the new playbook.

**The command, piece by piece.** The keys you have not met yet:

| Key / piece | What it does |
|---|---|
| `priority: 58` | Higher than endpoint-compromise (50), lower than c2-beacon (60). |
| `kql: \|` | The `\|` after the key means "a block of text follows, keep the line breaks". Each KQL line is indented under it. |
| `EventID in (4720, 4728, 4732, 4756)` | 4720 user created; 4728 / 4732 / 4756 member added to a global / local / universal security group. |
| `Actor = SubjectUserName, Target = TargetUserName` | Renames columns: who did it, and to what. |
| `let created = ...;` | Stores the account-creation events under a name you can reuse. |
| `join kind=inner created on TargetUserName` | Keeps logons (4624) only for accounts that were created that day. |
| `between (Created .. Created + 1d)` | Only logons within one day after the account was created. |
| `unique` | Removes duplicates from the list (an account that logged on 3 times is disabled once). |
| `steps.change.rows` / `steps.new_member_logons.count` | The rows and the row count a query step returned. |

**How this leads to the next step.** The SOAR has done its part on every case. What is left is the
analyst's last job: closing each case with the right verdict and a note someone else can trust.

---

### Step 10 - Close cases properly

**The idea.** Every closed case needs a **disposition** and a **closing note**. The three you use most:

- **True positive - malicious**: the rule fired on a real attack.
- **True positive - benign**: the rule fired correctly on real activity, but the activity was expected
  (an admin doing admin work). The rule is right, so you do **not** tune it away; you document who confirmed it.
- **False positive**: the rule matched something it should not have. You close it and ask for a tuning change.

**What we're going to do.** Prove that the PsExec on WS-SALES-11 was IT work, close that case, and write
the dispositions for the WS-FIN-07 case and the Teams "beaconing".

**Do it.** Run this in the KQL console (http://localhost:5000/kql):

```kql
DeviceProcessEvents
| where FileName =~ "PsExec.exe" or ProcessVersionInfoOriginalFileName =~ "psexec.c"
| project Timestamp, DeviceName, AccountName, FolderPath, ProcessCommandLine
```
<!-- expect: ws-it-01.meridian.local; m.reyes; SysinternalsSuite; gpupdate /force; pe.exe -->

Then in the browser open the case **PsExec Service Installed**. In the box **Close the case**, choose
**True Positive - benign (expected activity)**, type this note and click **Close**:

```text
m.reyes ran signed Sysinternals PsExec from WS-IT-01 at 15:20 for gpupdate /force - IT work
```

**What you should see.** The query (command lines shortened):

```text
Timestamp             DeviceName                AccountName  FolderPath                             ProcessCommandLine
2026-12-09T10:38:12Z  ws-fin-07.meridian.local  j.harlow     C:\Users\Public\pe.exe                 C:\Users\Public\pe.exe \\SRV-FILE-01 -accepteula -u MERIDIAN\m.reyes -p ...
2026-12-09T15:20:11Z  ws-it-01.meridian.local   m.reyes      C:\Tools\SysinternalsSuite\PsExec.exe  C:\Tools\SysinternalsSuite\PsExec.exe \\WS-SALES-11 -s cmd /c gpupdate /force
```

The case page now shows **Status: Closed (True Positive - benign (expected activity))** and the last
timeline line:

```text
Closed as True Positive - benign (expected activity): m.reyes ran signed Sysinternals PsExec from WS-IT-01 at 15:20 for gpupdate /force - IT work
```

**What just happened.** Two PsExec runs, two different stories. At 15:20 the IT admin ran the real
PsExec from the Sysinternals folder on his admin workstation to run `gpupdate /force` on WS-SALES-11.
At 10:38 a **renamed** PsExec (`pe.exe`, original file name `psexec.c`) ran from `C:\Users\Public` on the
infected WS-FIN-07, with m.reyes' stolen password on the command line. Same tool, opposite verdicts:
context decides. The dispositions for the three cases:

| Case | Disposition | Closing note |
|---|---|---|
| WS-FIN-07 endpoint compromise | **True Positive - malicious**, escalated to incident response | QuillBeacon implant via phishing macro; LSASS dumped, m.reyes credentials stolen, lateral movement to SRV-FILE-01, svc_bkp Domain Admin backdoor, DNS exfiltration. Host isolated. See the incident report (lesson 15). |
| PsExec Service Installed, WS-SALES-11 | **True Positive - benign** | m.reyes ran signed Sysinternals PsExec from WS-IT-01 at 15:20 for `gpupdate /force`; IT work, confirmed with the change log. |
| "Possible beaconing" (Teams) | **False Positive - tune the rule** | `ms-teams.exe` and browsers to presence.teams.microsoft.com on all 6 workstations, not in TI. Exclude signed Microsoft 365 processes and domains from the beaconing rule; c2-beacon playbook fixed (step 7). |

The beaconing case is special: the rule matched the real C2 **and** Teams in one incident. Write that in
the note, so nobody closes the C2 part as a false positive by accident.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `FileName =~ "PsExec.exe"` | Processes whose file name is PsExec.exe (`=~` ignores upper/lower case). |
| `or ProcessVersionInfoOriginalFileName =~ "psexec.c"` | Also processes whose embedded original name is PsExec's, even if renamed (`pe.exe`). |
| `project ...` | Time, device, account, full path and command line. |
| **Close the case** box | `disposition` drop-down plus a free-text note. Both go into the timeline. |
| `Closed as ...: <note>` | The audit trail: who closed it, with what verdict and why. |

**How this leads to the next step.** You wrote and debugged playbooks by hand. In lesson 13 an AI
assistant drafts queries and playbooks for you, and you will use exactly the checks from steps 7 and 9 to
catch its mistakes.

---

## What you learned

- 47 alerts from two SIEMs became 15 cases because playbooks give each alert a **group key**
  (`<playbook>:<host|ip|user|title>:<value>`). Alerts without the right entity fall back to the title and
  split one incident over several cases.
- A playbook is a YAML recipe: `trigger` + `priority` pick it, `group_by` groups, `steps` run in order with
  `when`, `foreach` and `with`.
- A risk score is a base for the severity plus evidence points (TI, asset, privileged user, playbook
  queries), capped at 100. You can rebuild every point from the timeline.
- **Approve** resumes the playbook after the gate; **Reject** stops it. Response actions here are simulated
  and recorded in `soar\state\*.json`.
- Automation that trusts every IP in an alert blocked Microsoft Teams. Prove such cases with data (SPL and
  KQL), then fix the playbook: block only TI-confirmed IPs, block base domains, make notifications truthful.
- Safe change process: edit in VS Code, check with `_validate_playbook`, dry-run with `dryrun.py`, then
  `docker restart soclab-soar`.
- Dispositions: malicious true positive, benign true positive (don't tune it away), false positive (tune).

## Practice on your own

**1. Look at the Zeek DNS tunnel case again. Its notification said `C2 case 11: blocked 10.10.10.20`. Was
that IP blocked? Why does the original playbook say so?**

<details><summary>Answer</summary>

No. The timeline says `skip block_ips (nothing in alert.ips | reject('internal') | list)`, and `block_ip`
refuses internal addresses anyway. The original notify step printed `alert.ips` (every IP in the alert),
not what was actually blocked, so it reported SRV-FILE-01's own address as "blocked". A notification that
lies is worse than none: a manager reading it believes the threat is contained. Edit 3 in step 7 fixed
it by listing only the malicious IPs from threat intel.
</details>

**2. In step 1 the case "Member Added to a Privileged Domain or Local Group" (endpoint-compromise playbook)
had score 95 and asked to isolate DC01. Rebuild the 95, and say why approving it would be a mistake.**

<details><summary>Answer</summary>

`base 60 (high), +20 critical asset, +15 privileged account, +0 host talks to known C2` = 95. DC01 is a
*critical* asset (+20) and m.reyes is a privileged account (+15). Isolating the domain controller would
stop logons, DNS and Group Policy for the whole company: a self-inflicted outage. The right containment is
to disable `svc_bkp` and reset m.reyes, which is what the playbook from step 9 proposes. Reject it.
</details>

**3. Run the beaconing dry run with the original, unedited playbook to compare. How do you get the original
file back without losing your edited one?**

<details><summary>Answer</summary>

In PowerShell, in `C:\Users\omara\soc-lab`:

```powershell
git show HEAD:soar/playbooks/c2-beacon.yml | Set-Content -Encoding utf8 c2-beacon-original.yml
.\.venv\Scripts\python dryrun.py c2-beacon-original.yml beaconing
```

`git show HEAD:soar/playbooks/c2-beacon.yml` prints the file as it was in the last commit, and
`Set-Content -Encoding utf8` saves it as a new UTF-8 file. (Avoid `>` here: in Windows PowerShell 5.1 it
writes UTF-16, which Python then cannot read as UTF-8.) The dry run blocks **both** IPs and asks to isolate
all six workstations, because the original scope query searches Zeek for both IPs. Delete the copy
afterwards: `Remove-Item c2-beacon-original.yml`.
</details>

**4. A playbook draft puts `when: "ctx.approval == 'approved'"` on its `disable_user` step, right after a
`require_approval` step. What happens after you click Approve, and what condition does that step really need?**

<details><summary>Answer</summary>

After Approve the step is **skipped**: for a step with `id: disable` the timeline says
`skip disable (condition false: ctx.approval == 'approved')` and the account stays enabled. `ctx.approval` does not exist, so the comparison is always false. The step needs
**no** condition at all. `require_approval` stops the playbook (status "Awaiting approval"), and the steps
after it only ever run when someone clicks Approve, because Approve resumes the playbook after the gate
and Reject never does.
</details>

## Clean up

When you are done with this lesson, in PowerShell in `C:\Users\omara\soc-lab`:

```powershell
.\lab lesson stop 12
```

This stops the services this lesson started, resets the lesson state (all SOAR cases and the simulated
block, isolate and disable lists in `soar\state\`) and frees the memory. Your data is kept, so the next
start is quick. `.\lab lesson stop 12 --wipe` also deletes the stored data, so the next start rebuilds
everything from scratch.

Your playbook edits are **not** undone by `lesson stop`. To see them: `git status` and
`git diff soar\playbooks`. Keep them (they are improvements), or undo with
`git restore soar\playbooks\c2-beacon.yml` and `Remove-Item soar\playbooks\privileged-group-change.yml`,
then `docker restart soclab-soar`. The helper `dryrun.py` is yours to keep; `git status` lists it as an
untracked file. Delete it with `Remove-Item dryrun.py` if you prefer.

## Next lesson

[13 - AI-assisted SPL and KQL: use it, check it, don't trust it blindly](13-ai-assisted-spl-kql.md)
