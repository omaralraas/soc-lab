# Solutions · 14 Detection-as-code: pytest, Git and GitHub Actions

## 1. Run everything
```powershell
.\.venv\Scripts\python -m pytest -q
```
With Splunk, Kusto and Wazuh up, everything passes except the tests whose engine is down (typically `ai`
without `lab up ai`, and `network` only if Docker is stopped). The total grows as the curriculum grows,
because every query in `solutions/*.md` is a test. `-ra` (set in `pyproject.toml`) prints the skip reasons:
```
SKIPPED [..] kusto not available (start it with `lab start ...`)
```
How: `pytest_collection_modifyitems` in `tests/conftest.py` looks at each test's markers. For each marker it
calls `_reachable(kind)` **once** (`Kusto().ping()`, `Splunk().ping()`, `docker info`, the Wazuh manager
container, an AI backend), caches the answer, and adds a `skip` mark when the engine is down. So `pytest`
never fails just because a stack is stopped, and CI decides which engines to start.

## 2. Select tests
```powershell
.\.venv\Scripts\python -m pytest -q -m "not splunk and not kusto and not network and not wazuh and not ai and not rita"   # unit only, like CI
.\.venv\Scripts\python -m pytest -q tests\test_detections.py -m kusto                                                       # Sigma -> KQL hit counts
```
`-m` selects by marker expression, `-k` by test name (`-k "renamed_psexec"`), and a path selects files.

## 3. Expectations as a contract
With `proc_creation_win_wevtutil_clear_log: {splunk: 2, kusto: 1}`:
```
FAILED tests/test_detections.py::test_sigma_rule_hits_in_splunk[proc_creation_win_wevtutil_clear_log]
>       assert len(Splunk().search(rule.spl)) == want
E       assert 1 == 2
```
The query being tested:
```spl
index=sysmon EventID=1 Image="*\\wevtutil.exe" CommandLine IN ("* cl *", "* clear-log *")
| table _time Computer User CommandLine
```
<!-- expect: SRV-FILE-01.meridian.local; wevtutil  cl Security; NT AUTHORITY\\SYSTEM -->

Policy: a count may only change **in the same commit** as the rule or scenario change that explains it, with
a comment in `expectations.yml` saying why (see the existing comments such as "# 144 SCCM runs are filtered out").
A count that changes on its own is a regression: a field rename, a broken pipeline, an ingest problem.

## 4. A unit test for rule hygiene
Add to `tests/test_detections.py`:
```python
def test_sigma_rules_have_triage_metadata():
    """Analysts need these fields when the alert fires at 3 a.m."""
    import yaml
    for p in (DETECTIONS / "sigma").rglob("*.yml"):
        rule = yaml.safe_load(p.read_text(encoding="utf-8"))
        if "correlation" in rule:
            continue
        for key in ("description", "falsepositives", "level", "date"):
            assert rule.get(key), f"{p.name} is missing '{key}'"
```
It passes on the current 22 rules (checked). It's worth automating because reviewers forget. A rule without
`falsepositives` gets closed as noise, and a rule without `level` lands in the wrong queue. Cheap checks
like this keep a growing rule set consistent.

## 5. Engine tests for free
`test_sigma_rule_hits_in_splunk` / `_kusto` are **parametrised from `tests/expectations.yml`**. Adding
`proc_creation_win_discovery_via_cmd_c: {splunk: 5, kusto: 5}` creates two new test cases. And
`test_every_sigma_rule_has_attack_tags_and_expectation` fails if you add a rule *without* an expectation line,
so you can't forget it. Data-driven tests scale: rule 100 costs one YAML line, not one test function.

## 6. Answer keys are tests
`tests/test_solutions.py` finds every fenced code block whose language is `spl` or `kql` in `solutions/*.md`, runs it on the
real engine (marked `splunk` / `kusto`, so it skips when the engine is down), requires at least one row, and,
when the next line is an HTML comment `expect: A; B`, requires each value to appear in the results. `norun` blocks are
shown but never executed (wrong-on-purpose examples, templates, things that must not run). If the scenario or a
field mapping changes, the answer key fails in CI instead of quietly teaching wrong answers.

## 7. Read the pipeline
`.github/workflows/ci.yml` (on every push, PR and manual run):

| Job | Proves | When |
|---|---|---|
| Lint, Sigma, YARA, unit tests | `ruff`, `sigma check`, generated SPL/KQL match the rules, YARA precision, all unit tests | always |
| Zeek + Suricata on the lab pcap | custom Zeek notices and every lab Suricata SID fire | always |
| KQL detections on the Kusto engine | every Sigma rule's KQL hit count; all Sentinel analytics rules run | always |
| SPL detections on Splunk | every Sigma rule's SPL hit count | `main` and manual only (7 GB image, minutes to start) |

`wazuh.yml` runs the Wazuh logtest suite weekly, on demand, and when `detections/wazuh/**` changes (it sets
`vm.max_map_count` first). The **freshness step** runs `lab sigma convert` and then `git diff --exit-code` on
`detections/generated` and `savedsearches.conf`. It catches the classic mistake of editing a Sigma rule but
forgetting to regenerate and commit the SPL/KQL that Splunk and Sentinel actually run.

## 8. actionlint
```powershell
docker run --rm -v "${PWD}:/repo" -w /repo rhysd/actionlint:latest
```
(The lab's workflows pass with no findings.) It finds what YAML parsing can't: unknown keys, invalid
`runs-on` labels, wrong `${{ }}` expressions and context names (`github.event.pull_request.title` typos), shell
errors in `run:` blocks (via shellcheck), outdated action versions and type errors in `if:` conditions.

## 9. The GitHub flow
Create the repo **only when you are ready**, private first. You can make it public for your CV later, after
checking that nothing personal is in it.
```powershell
gh repo create soc-lab --private --source . --remote origin --push      # first push of main
git switch -c detection/discovery-cmd-c
# add the rule (module 09), then:
.\lab sigma convert ; .\lab sigma test
git add detections tests/expectations.yml stacks/splunk/apps/soclab/default/savedsearches.conf
git commit -m "Detect discovery commands run through cmd /c (T1033, T1016, T1135)"
git push -u origin detection/discovery-cmd-c
gh pr create --fill
gh pr checks --watch            # wait for CI
gh pr merge --squash --delete-branch
```
Protect `main` (Settings → Branches → add rule): require a pull request, require the status checks
*Lint, Sigma, YARA, unit tests* and *KQL detections on the Kusto engine*, and block force-pushes. Now nothing
reaches `main` untested, which is the whole point of detection-as-code. On private repos, Actions minutes are
limited (2,000/month on the free plan), so the heavy Splunk job runs only on `main`.

## 10. The CI gap
The KQL and Splunk jobs run `lab generate` and `lab load`, but **not** `lab network`. So the `Zeek_*_CL` /
`Suricata_CL` tables and the `zeek` / `suricata` indexes are empty in CI. Every answer-key query on Zeek data
returns 0 rows there, for example module 10's `zeek:files` hash pivot and module 12's `zeek:conn` scoping
query, while passing on your laptop. Fix: add one step before loading in both jobs:
```yaml
      - run: python -m labctl network --no-et --no-rita   # Zeek + Suricata output for the *_CL tables / indexes
```
`--no-et` keeps CI offline-safe and deterministic (no ET Open download). Lesson: "works on my machine" often
means the CI environment is missing data your tests silently depend on.
