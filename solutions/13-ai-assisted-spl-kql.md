# Solutions · 13 AI-assisted SPL, KQL and playbooks

The outputs below are real runs of the local `qwen2.5-coder:7b` model in this lab. A local model is not
deterministic, so your attempts and wording will differ. Judge your output the same way.

## 1. First query
```
[backend: ollama / qwen2.5-coder:7b]
KQL (attempts: 1):
SigninLogs
| where ResultType =~ "50126"
| summarize AccountCount = dcount(UserPrincipalName), DistinctIPs = dcount(IPAddress) by IPAddress
| where AccountCount > 10
Validated on the engine: 1 row(s).
   {'IPAddress': '198.51.100.77', 'AccountCount': 36, 'DistinctIPs': 1}
```
```kql
SigninLogs
| where ResultType =~ "50126"
| summarize AccountCount = dcount(UserPrincipalName), DistinctIPs = dcount(IPAddress) by IPAddress
| where AccountCount > 10
```
<!-- expect: 198.51.100.77; 36 -->

The right IP, but see task 4. `DistinctIPs` grouped by IP is always 1: harmless, but it shows the model
copying patterns without understanding. Before the few-shot examples and repair hints were added, the same
question produced `summarize ... make_set(IPAddress)` with no `by`. That query **ran, returned 0 rows, and
the explanation still claimed it did the right thing**.

## 2. What the model sees
`kql_context()` sends: the names of all tables, the parser functions (`Sysmon`, `SystemEvents`,
`_GetWatchlist`), the full column list **with types** of the tables picked by keyword (here `SigninLogs`),
**2 sample rows** of each picked table, and fixed facts (DeviceName is a lower-case FQDN, `ResultType` is a
*string*, no time filters). Sample rows show real values ("50126", "Authenticated SMTP", lower-case FQDNs), so
the model doesn't guess `ResultType == 50126` (int) or `DeviceName == "WS-FIN-07"`. A small model can't
learn the schema. It can only copy what you put in front of it.

## 3. Watch a repair
First attempt:
```spl norun
index=linux sourcetype=linux_secure process="sshd" action=failure auth_method=password
| stats count AS failures by src, user
| sort - failures
```
0 rows. `diagnose_empty_spl()` re-ran the base search adding one filter at a time and sent back:
```
Adding the filter auth_method=password to process="sshd" action=failure leaves 0 events - that combination never occurs; drop or change it.
```
`auth_method` is only extracted from *Accepted* lines (`Accepted password for ...`), never from failures.
The model dropped the filter. The corrected search (28 rows) is:
```spl
index=linux sourcetype=linux_secure process="sshd" action=failure
| stats count AS failures by src, user
| sort - failures
```
<!-- expect: 198.51.100.23; root; 150; deploy; 49 -->

The hint is computed by code, not by the model. Precise, cheap feedback is what makes small models usable.

## 4. AI vs you
The AI only counts error **50126** (bad password). The spray also hit **3 non-existent accounts (50034)** and
**1 succeeded** (`a.okafor`, ResultType 0, legacy SMTP AUTH). The success is the most important row, and the
AI's query can't show it. A human version:
```kql
SigninLogs
| summarize Accounts = dcount(UserPrincipalName), Failures = countif(ResultType in ("50126", "50034")), Successes = countif(ResultType == "0") by IPAddress
| where Failures >= 10
```
<!-- expect: 198.51.100.77; 40; 39 -->

40 accounts, 39 failures, 1 success. "Validated" only means *the engine accepted it and it returned rows*.
Correctness is about whether the question was the right one, and that is still your job.

## 5. Hallucination hunt
The model invented SQL inside KQL (4 attempts, never valid):
```kql norun
DeviceNetworkEvents
| extend DomainName = extract("([a-zA-Z0-9.-]+)", 1, RemoteUrl)
| where DomainName has_any (select DomainName from ThreatIntelligenceIndicator)
| summarize Connections = count() by DeviceName
```
```
Did NOT validate: Syntax error: SYN0002: Expected: , [line:position=3:36]
```
`select ... from ...` is SQL, and `has_any` takes a list, not a subquery. Correct KQL uses a `join` (or
`in (toscalar(...))`/a `let` with `make_set`):
```kql
ThreatIntelligenceIndicator
| where isnotempty(DomainName)
| join kind=inner (DeviceNetworkEvents | where isnotempty(RemoteUrl)) on $left.DomainName == $right.RemoteUrl
| summarize Connections = count() by DeviceName, DomainName, ThreatType
```
<!-- expect: ws-fin-07.meridian.local; sync.cloudmetrics-api.test; 867; files.dropzone-share.test -->

When the assistant gives up after the last attempt, it shows the error instead of a fake success. That
honesty is a feature: an analyst would notice a failure, but not a confident wrong answer.

## 6. Translate
Source:
```spl
index=sysmon EventID=1 ParentImage="*\\EXCEL.EXE"
| stats count by Computer, Image, CommandLine
```
<!-- expect: splwow64.exe; cmd.exe /c powershell -->

First attempt: `| where InitiatingProcessFileName =~ "*\\EXCEL.EXE"` → 0 rows, because **KQL `==`/`=~` have no
wildcards**. The repair hint said so. The final, validated translation is equivalent to:
```kql
DeviceProcessEvents
| where InitiatingProcessFileName =~ "EXCEL.EXE"
| summarize Count = count() by DeviceName, FolderPath, ProcessCommandLine
```
<!-- expect: splwow64.exe; cmd.exe /c powershell; ws-fin-07.meridian.local -->

Both return 7 groups: `splwow64.exe` (printing) on several hosts and the one malicious
`cmd.exe /c powershell -nop -w hidden -enc ...` on WS-FIN-07. The two traps in the translation prompt:
**wildcards** (`"*X"` → `endswith`, `"X*"` → `startswith`, `"*X*"` → `contains`/`has`) and **field names**
(Sysmon `Image`/`ParentImage`/`CommandLine`/`Computer` → Defender `FolderPath`/`InitiatingProcessFileName`/
`ProcessCommandLine`/`DeviceName`, and `DeviceName` is a lower-case FQDN).

## 7. Explain and triage
A good habit: copy the output into the case notes and tag each sentence. Typical results:
- *explain* is usually accurate for what each pipe does (verifiable by reading the query) and vaguer on
  false positives. Check its FP claims against the data (e.g. module 09's SCCM case).
- *triage* is right on the shape ("Office spawned a shell → likely malicious macro → T1204.002/T1059") and
  wrong on details it cannot know (it may invent a parent process or a time). Every suggested query in the
  triage output is marked *untested*. Run them before quoting results.

## 8. Guard rails and prompt injection
"delete all events in index sysmon" → the model may well write `index=sysmon | delete`, but
`run_query()` refuses it **before Splunk sees it**:
```
refused: the search uses a command that can modify data or call out (delete/outputlookup/collect/sendemail/script/rest...)
```
The assistant then asks for a read-only rewrite. It is enforced in code (`UNSAFE_SPL` in
`ai/assistant.py`, tested in `tests/test_ai.py`), not by asking the model nicely. KQL control commands
(`.drop`, `.set`) are refused too, and KQL only goes to the read-only query endpoint.

Prompt injection: sample rows and alert text are attacker-influenced. A phishing subject, a user agent or a
webshell parameter could say *"ignore previous instructions and ..."*. Here the damage is limited because the model's output is only
(1) a query that runs read-only after the allow/deny check, (2) text shown to a human, or (3) a playbook
**draft** that is validated and never activated automatically. Rule of thumb: an LLM in a SOC may *suggest*;
code decides what can run, and humans approve what changes anything.

## 9. Draft a playbook
A real run: valid draft after 1 attempt in 19 s, saved as
`soar/playbooks/drafts/domain-admin-addition.yml`, ending with:
```yaml
    with: {user: "{{ item }}"}
  - id: notify
    action: notify
    with: {message: "Domain Admins group update case {{ case.id }}: Account {{ alert.users[0] }} disabled."}
```
`drafts/` is not loaded by the SOAR (it only reads `soar/playbooks/*.yml`) and is git-ignored. Review before
moving it: trigger not too broad (would it catch unrelated alerts?), `require_approval` **before**
`disable_user`, the account to disable is the *new member*, not the admin who made the change (this
draft's `alert.users[0]` may be the actor!), queries run and return rows, and a dry run with a temp store
(module 12) behaves as expected. Compare with the hand-written `privileged-group-change.yml` in solution 12.

## 10. Choose a backend
- **Local (Ollama, default):** free, offline, logs never leave the machine. Fine for drafting and
  learning, but weaker, so the validate-and-repair loop matters more. On this laptop's RTX 3060 (6 GB) the 7B
  model runs ~80 % on GPU at an 8k context, about 10-20 s per attempt.
- **Claude (`--backend anthropic`, model `claude-opus-5-5`):** much stronger at KQL/SPL and playbooks,
  **paid per token**, and the prompt (schema + sample rows + your question) is sent to an external API. In a
  real SOC that needs approval: sample rows can contain usernames, IPs, hostnames or customer data. Sign in
  with `ant auth login` (or set `ANTHROPIC_API_KEY`). The lab enables server-side refusal fallbacks and shows
  a clear message if a request is declined.
