# Lesson 14 - Detection-as-code: pytest, Git and GitHub Actions

A detection rule is code. If someone renames a field, edits a rule in a hurry or changes the log
pipeline, a rule can silently stop firing, and nobody notices until the attack it should have caught. 
**Detection-as-code** treats rules like software: every rule lives in Git, every change is tested
against real engines, and an automatic pipeline refuses a broken rule before it reaches production. In
this lesson you run, read, break and write the lab's tests, read its GitHub Actions pipeline, and learn
the GitHub flow you would use to publish it as a portfolio project.

## What you'll learn

- How to run the lab's tests with pytest, select them by marker, name or file, and why engine tests skip themselves
- How to read a failing test: `assert 1 == 2` means "found 1, expected 2"
- Why `tests\expectations.yml` is a contract, and the rule for changing a number in it
- How to write a small unit test, and why data-driven tests give every new rule tests for free
- How every SPL/KQL block in these lessons is itself a test
- How the CI pipeline is built, how to lint it, how to spot a CI gap, and the branch / pull-request flow on GitHub

## Tools

- PowerShell, in the folder `$HOME\soc-lab`, and the lab's Python: `.\.venv\Scripts\python`
- pytest (the Python test runner), the files in `tests\`
- VS Code, opened from PowerShell with `code <file>`
- `.github\workflows\ci.yml` and `.github\workflows\wazuh.yml` (GitHub Actions), actionlint (in Docker)
- git and the GitHub CLI `gh` (the last step explains them; nothing is pushed in this lesson)

## Time

2 hours

## Before you start

1. Open **PowerShell** and start the lesson. Every command in this lesson is typed here:

   ```powershell
   cd $HOME\soc-lab
   .\lab lesson start 14
   ```

   `.\lab lesson start 14` starts only the services this lesson needs, Splunk and the KQL engine (the
   engine tests run on them), and stops the others to save memory. When it prints **Ready** followed by
   the URLs, you can continue.

2. Check what is running, in the same PowerShell window:

   ```powershell
   .\lab status
   ```

   You want `soclab-splunk` and `soclab-kusto` with `Up` next to them. Wazuh and the AI model are stopped
   in this lesson, so their tests will be **skipped**. That is expected.

3. Check that your working copy is clean before you start changing files:

   ```powershell
   git status
   ```

   If it lists modified files from earlier lessons, commit them or note them, so you can tell your
   changes in this lesson apart.

## New words

| Word | Meaning |
|---|---|
| **Detection-as-code** | Managing detection rules like software: version control, review, automated tests, automated deployment. |
| **pytest** | The Python test runner. It finds functions called `test_...` and reports pass, fail or skip. |
| **Unit test** | A test that needs nothing but Python (fast, runs anywhere). |
| **Integration test** | A test that needs a real engine (Splunk, the KQL engine, Wazuh, Docker, the AI model). |
| **Marker** | A label on a test (`splunk`, `kusto`, `network`, `wazuh`, `ai`, `rita`) used to select or skip it. |
| **Assertion** | The line that checks a result: `assert found == expected`. If it is false, the test fails. |
| **Parametrised test** | One test function that pytest runs once per item in a list (for example once per Sigma rule). |
| **CI** | Continuous integration: a server runs the tests on every push. Here: **GitHub Actions**. |
| **Workflow / job / step** | A CI file (`ci.yml`), the independent parts it runs (jobs), and the commands inside a job (steps). |
| **Pull request (PR)** | A request to merge a branch into `main`, where CI runs and someone reviews before the merge. |

---

### Step 1 - Run the fast tests, the way CI does

**The idea.** The lab has two kinds of tests. **Unit tests** need only Python: is the generated scenario
the same every time, is the pcap valid, does YARA match only the malicious samples, does the SOAR wait for
approval. **Integration tests** carry a **marker** and need a running engine. CI runs the unit tests first,
because they take seconds and catch most mistakes.

**What we're going to do.** Run only the unit tests, by excluding every marker.

**Do it.** In PowerShell, in `$HOME\soc-lab` (one line):

```powershell
.\.venv\Scripts\python -m pytest -q -m "not splunk and not kusto and not network and not wazuh and not ai and not rita"
```

**What you should see.**

```text
.........................................                                [100%]
41 passed, 141 deselected in 16.03s
```

(Your numbers can differ: the total grows as lessons and rules are added.)

**What just happened.** Each `.` is one test that passed. **41 passed** are the unit tests.
**141 deselected** are the integration tests your `-m` expression left out: they were not run at all.
This is the exact expression CI uses in its first job (step 7), so if this passes on your laptop, that
CI step passes too.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `.\.venv\Scripts\python` | The lab's own Python, with pytest installed. |
| `-m pytest` | Run the pytest module. |
| `-q` | Quiet: one character per test instead of one line. |
| `-m "not splunk and not ..."` | **Marker expression**: run only tests that have none of these markers. |
| `.` / `F` / `s` / `E` | In the progress line: passed / failed / skipped / error. |
| `deselected` | Not chosen by your selection (different from *skipped*, which step 2 shows). |

**How this leads to the next step.** The interesting tests are the ones that talk to real engines. What
happens when an engine is not running?

---

### Step 2 - Engine tests, and why they skip themselves

**The idea.** A test suite you are afraid to run is useless. The lab's engine tests **skip themselves**
when their engine is down, so `pytest` is always safe to run. The logic is in `tests\conftest.py`: before
the tests run, `pytest_collection_modifyitems` looks at each test's markers, asks once per marker whether
that engine answers (`Kusto().ping()`, `Splunk().ping()`, `docker info`, the Wazuh manager, an AI
backend), remembers the answer, and adds a **skip** to every test whose engine is unreachable.

**What we're going to do.** Run the detection tests with both engines up, then pretend the KQL engine is
down and run them again.

**Do it.** In PowerShell, in `$HOME\soc-lab`:

```powershell
.\.venv\Scripts\python -m pytest -q tests\test_detections.py
```

Now point the tests at a port where nothing listens, so the KQL engine "disappears" (nothing is stopped),
and run only the KQL tests:

```powershell
$env:KUSTO_URL = "http://localhost:8099"
.\.venv\Scripts\python -m pytest -q tests\test_detections.py -m kusto
Remove-Item Env:KUSTO_URL
```

Open the file that decides, to read it:

```powershell
code tests\conftest.py
```

**What you should see.** With both engines up (it takes about 1.5 minutes):

```text
.................................................                        [100%]
49 passed in 92.13s (0:01:32)
```

With the KQL engine "down":

```text
ssssssssssssssssss                                                       [100%]
=========================== short test summary info ===========================
SKIPPED [18] tests\test_detections.py:59: kusto not available (start it with `lab start ...`)
18 skipped, 31 deselected in 6.36s
```

**What just happened.** The first run executed all 49 tests in the file, including each Sigma rule's
query on Splunk and on the KQL engine. In the second run `-m kusto` selected the 18 KQL tests; conftest
asked the "engine" at port 8099, got no answer, and marked all 18 **skipped** (`s`) with the reason
printed by `-ra` (set in `pyproject.toml`). No test failed just because a stack was stopped.
`Remove-Item Env:KUSTO_URL` puts the address back. (In a full `pytest -q` run in this lesson you will
also see `wazuh not available` and `ai not available` skips, because those stacks are stopped, unless
you signed in to the Claude backend, in which case the `ai` tests use it.)
The same thing happens for real if you run `.\lab down kusto`; `.\lab up kusto` brings it back with its data.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `tests\test_detections.py` | A **path** selects tests by file. |
| `-m kusto` | Only tests with the `kusto` marker. |
| `-k "wevtutil"` (used in step 3) | Selects tests by **name**: only test IDs containing that text. |
| `$env:KUSTO_URL = "..."` | Sets an environment variable for this PowerShell window. The lab reads it to find the KQL engine. |
| `Remove-Item Env:KUSTO_URL` | Deletes that variable again. |
| `SKIPPED [18] ...: kusto not available` | 18 tests skipped, and why. |
| `_reachable(kind)` in conftest | The once-per-marker check; its answer is cached for the whole run. |

**How this leads to the next step.** Skips are harmless. Failures are what the tests are for. Make one
fail on purpose and learn to read it.

---

### Step 3 - Read a failing test: expectations are a contract

**The idea.** `tests\expectations.yml` says how many events each Sigma rule must find on the scenario day,
per engine. The test runs the rule and compares: `assert found == expected`. When pytest shows a failed
assertion, the **left** side is what the code **found** (the actual value) and the **right** side is what
the test **expected** (here, the number from `expectations.yml`).

**What we're going to do.** Change one expected number, run the matching test, read the failure, and put
the number back.

**Do it.** Open the file, from PowerShell in `$HOME\soc-lab`:

```powershell
code tests\expectations.yml
```

Find this line (about line 20) and change the Splunk number from `1` to `2`, then save (**Ctrl+S**):

```yaml
  proc_creation_win_wevtutil_clear_log:           {splunk: 2, kusto: 1}
```

Run only the Splunk test for that rule, in PowerShell:

```powershell
.\.venv\Scripts\python -m pytest -q tests\test_detections.py -k "wevtutil and splunk"
```

The query that test runs (you can paste it into Splunk, **All time**):

```spl
index=sysmon EventID=1 Image="*\\wevtutil.exe" CommandLine IN ("* cl *", "* clear-log *")
| table _time Computer User CommandLine
```
<!-- expect: SRV-FILE-01.meridian.local; wevtutil  cl Security -->

Finally put the file back exactly as it was:

```powershell
git restore tests\expectations.yml
```

**What you should see.** (Trimmed.)

```text
F                                                                        [100%]
================================== FAILURES ===================================
____ test_sigma_rule_hits_in_splunk[proc_creation_win_wevtutil_clear_log] _____
...
>       assert len(Splunk().search(rule.spl)) == want
E       assert 1 == 2
E        +  where 1 = len([{'CommandLine': 'wevtutil  cl Security', 'EventID': '1', 'Image': 'C:\\Windows\\System32\\wevtutil.exe', ...}])
E        +    where [...] = search('index=sysmon EventID=1 Image="*\\\\wevtutil.exe" CommandLine IN ("* cl *", "* clear-log *")')

tests\test_detections.py:56: AssertionError
=========================== short test summary info ===========================
FAILED tests/test_detections.py::test_sigma_rule_hits_in_splunk[proc_creation_win_wevtutil_clear_log]
1 failed, 48 deselected in 7.43s
```

The Splunk search returns one event: `SRV-FILE-01.meridian.local`, `NT AUTHORITY\SYSTEM`,
`wevtutil  cl Security`.

**What just happened.** Read the failure from the bottom up. The summary says which test failed: the
Splunk test for the wevtutil rule. `assert 1 == 2` says: Splunk **found 1** event, the contract
**expected 2** (your edit). The `+ where 1 = len([...])` lines show where the 1 came from: the search
results, with the exact SPL. The `>` marks the line in the test that failed. In this case the test is
right and the contract is wrong, so `git restore` fixed it.

The policy in a detection team: an expected count may only change **in the same commit** as the rule or
scenario change that explains it, with a comment in `expectations.yml` saying why (like the existing
`# 144 SCCM runs are filtered out`). A count that changes on its own is a **regression**: a field was
renamed, a parser broke, data stopped arriving.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `{splunk: 2, kusto: 1}` | Expected hits for this rule: 2 in Splunk (your wrong value), 1 in KQL. |
| `-k "wevtutil and splunk"` | Only tests whose ID contains both words. |
| `assert 1 == 2` | Left = actual (found), right = expected (from `expectations.yml`). |
| `want = EXPECT[slug].get("splunk")` (in the test) | Where the right-hand number comes from. |
| `git restore tests\expectations.yml` | Throws away your edit: the file goes back to the last commit. |

**How this leads to the next step.** Engine tests check behaviour. Some rules for good detections are
simpler: every rule must carry the information an analyst needs. That can be a unit test.

---

### Step 4 - Write a unit test for rule hygiene

**The idea.** When an alert fires at 3 a.m., the analyst opens the rule and needs its `description`,
its known `falsepositives`, its `level` and its `date`. Reviewers forget to check these. A test never
forgets. Cheap checks like this keep a growing rule set consistent.

**What we're going to do.** Add a test that fails if any (non-correlation) Sigma rule misses one of those
four fields, and run it.

**Do it.** Open the test file, from PowerShell in `$HOME\soc-lab`:

```powershell
code tests\test_detections.py
```

Go to the **end** of the file, add two empty lines, paste this function, and save (**Ctrl+S**). The file
already imports `yaml` and `DETECTIONS` at the top, so nothing else is needed:

```python
def test_sigma_rules_have_triage_metadata():
    """Analysts need these fields when the alert fires at 3 a.m."""
    for p in (DETECTIONS / "sigma").rglob("*.yml"):
        rule = yaml.safe_load(p.read_text(encoding="utf-8"))
        if "correlation" in rule:
            continue
        for key in ("description", "falsepositives", "level", "date"):
            assert rule.get(key), f"{p.name} is missing '{key}'"
```

Run just this test, in PowerShell:

```powershell
.\.venv\Scripts\python -m pytest -q tests\test_detections.py -k triage_metadata
```

**What you should see.**

```text
.                                                                        [100%]
1 passed, 49 deselected in 4.74s
```

**What just happened.** pytest found your new function because its name starts with `test_`. It read all
22 Sigma rules, skipped the one correlation rule (`lnx_sshd_bruteforce_correlation.yml`, which only
counts another rule's hits and has no `falsepositives`), and found all four fields in the other 21. If a
future rule lacks one, the test fails with a message like
`AssertionError: my_new_rule.yml is missing 'falsepositives'`, which tells the author exactly what to fix.
Keep the test (it is an improvement) or remove it with `git restore tests\test_detections.py`.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `def test_...():` | Any function whose name starts with `test_` is a test. |
| `(DETECTIONS / "sigma").rglob("*.yml")` | Every `.yml` file under `detections\sigma`, in all subfolders. |
| `yaml.safe_load(...)` | Reads the rule file into a Python dictionary. |
| `if "correlation" in rule: continue` | Skip correlation rules: they are built from other rules. |
| `assert rule.get(key), f"..."` | Fails if the field is missing or empty, with that message. |
| `-k triage_metadata` | Run only tests whose name contains `triage_metadata`. |

**How this leads to the next step.** You wrote a test function by hand. For engine checks you never need
to: adding one line of YAML creates new tests.

---

### Step 5 - Data-driven tests: a new rule gets its tests for free

**The idea.** `test_sigma_rule_hits_in_splunk` and `test_sigma_rule_hits_in_kusto` are **parametrised**
from `tests\expectations.yml`: pytest creates one test case per line in that file. Rule number 100 costs
one YAML line, not one new test function. And `test_every_sigma_rule_has_attack_tags_and_expectation`
fails if a rule has **no** line in `expectations.yml`, so you cannot forget it.

**What we're going to do.** List the test cases pytest generates for one rule, without running them.

**Do it.** In PowerShell, in `$HOME\soc-lab`:

```powershell
.\.venv\Scripts\python -m pytest -q --collect-only tests\test_detections.py -k wevtutil
```

**What you should see.**

```text
tests/test_detections.py::test_sigma_rule_hits_in_splunk[proc_creation_win_wevtutil_clear_log]
tests/test_detections.py::test_sigma_rule_hits_in_kusto[proc_creation_win_wevtutil_clear_log]

2/49 tests collected (47 deselected) in 4.30s
```

(If you kept your test from step 4, the file has 50 tests.)

**What just happened.** One line in `expectations.yml`, two test cases: the part in `[...]` is the
parameter, the rule's slug. So when you added the module 09 rule `proc_creation_win_discovery_via_cmd_c`
(lesson 09), the only test work needed was one line:

```yaml
  proc_creation_win_discovery_via_cmd_c:          {splunk: 5, kusto: 5}
```

plus regenerating its SPL and KQL with `.\lab sigma convert`. Without that line,
`test_every_sigma_rule_has_attack_tags_and_expectation` fails with
`add proc_creation_win_discovery_via_cmd_c to tests/expectations.yml`.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `--collect-only` | List the tests pytest would run, without running them. |
| `-k wevtutil` | Only those whose ID contains `wevtutil`. |
| `[proc_creation_win_wevtutil_clear_log]` | The parameter of this test case (one per rule). |
| `@pytest.mark.parametrize("slug", sorted(EXPECT))` (in the test file) | The line that creates one case per rule in `expectations.yml`. |

**How this leads to the next step.** Rules are tested. So are these lessons: every query you ran from
them is a test case too.

---

### Step 6 - Lessons are tests too

**The idea.** A course that teaches a query which no longer works is worse than no course.
`tests\test_lessons.py` reads every lesson in `lessons\*.md`, finds every code block marked `spl` or
`kql`, runs it on the real engine, requires **at least one row**, and, when the line right after the
block is an `<!-- expect: A; B -->` comment, requires each value to appear in the results. Blocks marked
`spl norun` or `kql norun` are shown but never run (wrong-on-purpose examples, templates, queries that
depend on something the test environment doesn't have).

**What we're going to do.** Run the tests for lesson 12's queries, then see what a failing expect line
looks like.

**Do it.** In PowerShell, in `$HOME\soc-lab`:

```powershell
.\.venv\Scripts\python -m pytest -q tests\test_lessons.py -k "12-soar"
```

Then open the test to read it:

```powershell
code tests\test_lessons.py
```

**What you should see.**

```text
.....                                                                    [100%]
5 passed, 152 deselected in 14.76s
```

(152 is the number of query blocks in all the other lessons; yours may differ.) Here is what a failure
looks like, from a lesson block whose expect line asked for a user that isn't in the results:

```text
E           AssertionError: expected values not in results: ['j.harlow@meridianfreight.com']
E           assert not ['j.harlow@meridianfreight.com']
...
FAILED tests/test_lessons.py::test_lesson_query[99-demo:L3:kql]
```

**What just happened.** Lesson 12 has five runnable blocks (two in step 6, two in step 9, one in step
10), and all five still return what the lesson says. Each test ID is `<lesson file>:L<line>:<language>`,
so a failure points to the exact block. The failure message lists the **expected values that were
missing** from the results, so you know whether the data changed or the lesson is wrong. The check is a
plain text search in the result rows, which is why expect values are short, distinctive strings.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `-k "12-soar"` | Only blocks from `lessons\12-soar-playbooks.md`. |
| `BLOCK = re.compile(...)` (in the test) | Finds each spl/kql block and the expect comment after it. |
| `assert rows, "query returned no rows"` | Every runnable block must return at least one row. |
| `<!-- expect: A; B -->` | Each value, split at `;`, must appear somewhere in the results. |
| `norun` | Shown in the lesson, never executed. |
| `marks=[pytest.mark.splunk]` / `[pytest.mark.kusto]` | So lesson blocks skip when their engine is down, like every engine test. |

**How this leads to the next step.** Locally you choose which tests to run. In CI the choice is written
down in a workflow file. Read it.

---

### Step 7 - Read the CI pipeline

**The idea.** GitHub Actions reads `.github\workflows\*.yml` and, on every push, starts fresh Linux
machines that check out your code and run the jobs. Each **job** proves one thing. Expensive jobs run
less often.

**What we're going to do.** Read `ci.yml` and `wazuh.yml`, list the jobs, what each proves and when each
runs.

**Do it.** In PowerShell, in `$HOME\soc-lab`:

```powershell
code .github\workflows\ci.yml
code .github\workflows\wazuh.yml
```

For a quick overview of the steps without opening the files:

```powershell
Select-String -Path .github\workflows\ci.yml -Pattern "labctl|pytest|name:"
```

**What you should see.** (The `Select-String` output, with the file name trimmed from each line.)

```text
4:name: CI
20:    name: Lint, Sigma, YARA, unit tests
30:      - name: Ruff (Python lint)
32:      - name: Sigma lint
34:      - name: Generated SPL/KQL and Splunk alerts are up to date with the Sigma rules
36:          python -m labctl sigma convert
39:      - name: YARA rules match every malicious sample and no benign one
40:        run: python -m labctl yara
41:      - name: Unit tests
42:        run: pytest -m "not splunk and not kusto and not network and not wazuh and not ai and not rita"
45:    name: Zeek + Suricata on the lab pcap
56:      - run: pytest -m network
59:    name: KQL detections on the Kusto engine (Sentinel / Defender tables)
69:      - run: python -m labctl generate
70:      - name: Zeek + Suricata (the answer keys query Zeek_*_CL / Suricata_CL)
71:        run: python -m labctl network --no-rita
73:      - run: python -m labctl load kusto
74:      - name: Sentinel analytics rules all run (they fill SecurityAlert / SecurityIncident for the tests)
75:        run: python -m labctl sentinel --no-soar
76:      - run: pytest -m kusto
79:    name: SPL detections on Splunk
91:      - run: python -m labctl generate
92:      - name: Zeek + Suricata (index=zeek / index=suricata are part of the answer keys)
93:        run: python -m labctl network --no-rita
95:      - run: python -m labctl load splunk
96:      - run: pytest -m splunk
```

**What just happened.** `ci.yml` runs on every push, every pull request and on demand, with four jobs:

| Job | What it proves | When |
|---|---|---|
| Lint, Sigma, YARA, unit tests | Python code style (`ruff`), Sigma rules are valid (`sigma check`), generated SPL/KQL match the rules, YARA hits every malicious sample and no benign one, all unit tests pass | always |
| Zeek + Suricata on the lab pcap | The custom Zeek notices and every lab Suricata rule fire on the real capture | always |
| KQL detections on the Kusto engine | Every Sigma rule's KQL hit count, every lesson KQL block, and all Sentinel analytics rules run | always |
| SPL detections on Splunk | Every Sigma rule's SPL hit count and every lesson SPL block | only on `main` and on demand (`if:` line): Splunk is a 7 GB image and takes minutes to start |

`wazuh.yml` runs the Wazuh rule tests every Monday at 03:17 UTC, on demand, and when a file under
`detections/wazuh/` or `stacks/wazuh/` changes (it raises `vm.max_map_count` first, like `lab doctor` checks).

The step **"Generated SPL/KQL ... are up to date"** runs `lab sigma convert` and then
`git diff --exit-code` on `detections/generated` and `savedsearches.conf`. It catches the classic mistake:
editing a Sigma rule but forgetting to regenerate and commit the SPL/KQL that Splunk and Sentinel
actually run.

**The command, piece by piece.** The keys of a workflow file:

| Key | What it does |
|---|---|
| `on: push / pull_request / workflow_dispatch / schedule` | When the workflow runs (`workflow_dispatch` = a "Run workflow" button; `schedule` = cron). |
| `jobs:` | The independent jobs; each starts on a fresh machine. |
| `runs-on: ubuntu-latest` | Which kind of machine. |
| `if: github.event_name == 'workflow_dispatch' \|\| github.ref == 'refs/heads/main'` | Run the Splunk job only on demand or on `main`. |
| `steps:` / `uses:` / `run:` | The commands: `uses` runs a published action (checkout, setup-python), `run` runs a shell command. |
| `git diff --exit-code` | Fails (exit code 1) if the regenerated files differ from the committed ones. |
| `Select-String -Path ... -Pattern "..."` | PowerShell's grep: prints matching lines with their line numbers. |

**How this leads to the next step.** A typo in a workflow is only discovered after you push and the run
fails. A linter finds most of them on your laptop.

---

### Step 8 - Lint the workflows with actionlint

**The idea.** A YAML parser only checks that the file is valid YAML. **actionlint** understands GitHub
Actions: it knows the valid keys, the runner labels, the `${{ }}` expression syntax and its contexts, and
it runs shellcheck on `run:` scripts.

**What we're going to do.** Run actionlint on the lab's workflows, then see what it says about a broken one.

**Do it.** In PowerShell, in `$HOME\soc-lab` (Docker must be running; the image downloads the
first time):

```powershell
docker run --rm -v "${PWD}:/repo:ro" -w /repo rhysd/actionlint:latest -color=false
```

**What you should see.** Nothing. No output and no error means no findings.

For comparison, this is actionlint's output for a broken workflow with `runs-on: ubuntu-lates` (a typo)
and a step with `timeout: 10` (the real key is `timeout-minutes`):

```text
.github/workflows/bad.yml:5:14: label "ubuntu-lates" is unknown. available labels are "windows-latest", ..., "ubuntu-latest", ... [runner-label]
  |
5 |     runs-on: ubuntu-lates
  |              ^~~~~~~~~~~~
.github/workflows/bad.yml:10:9: unexpected key "timeout" for step to run shell command. expected one of "continue-on-error", "env", "id", "if", "name", "run", "shell", "timeout-minutes", "working-directory" [syntax-check]
   |
10 |         timeout: 10
   |         ^~~~~~~~
```

**What just happened.** The lab's two workflows pass. Both mistakes in the broken file are valid YAML,
so a YAML parser would accept them, and GitHub would only complain after the push. actionlint finds
unknown keys, invalid `runs-on` labels, wrong `${{ }}` expressions, type errors in `if:` conditions,
outdated action versions and shell errors in `run:` blocks. It does not know the full shape of every
event payload: a misspelled field such as `github.event.pull_request.titel` can slip through.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `docker run --rm` | Run a container once and delete it afterwards. |
| `-v "${PWD}:/repo:ro"` | Share the current folder (`${PWD}` in PowerShell) into the container as `/repo`, read-only (`:ro`). |
| `-w /repo` | Start in that folder. |
| `rhysd/actionlint:latest` | The actionlint image. |
| `-color=false` | Plain text output. |
| `file:line:column: message [rule]` | Where the problem is and which check found it. |

**How this leads to the next step.** A workflow can be perfectly valid and still not test what you
think. The most dangerous CI bug is a gap: a test that passes on your laptop because of something CI
doesn't have.

---

### Step 9 - Find the CI gap

**The idea.** "Works on my machine" often means the CI machine is missing data your tests silently depend
on. On your laptop Zeek and Suricata ran long ago (`lab network`), so their tables and indexes are full.
A fresh CI machine only has what the workflow creates.

**What we're going to do.** Find the commits that closed two such gaps and see what would have failed
without them.

**Do it.** In PowerShell, in `$HOME\soc-lab`:

```powershell
git log --oneline -- .github/workflows/ci.yml
git show 6b452d6 -- .github/workflows/ci.yml
```

**What you should see.**

```text
7bb17ee CI: run the Sentinel analytics rules before the KQL tests
6b452d6 Run Zeek and Suricata before loading the engines in CI
580597e Add GitHub Actions CI and fix lint findings
```

and the change (trimmed):

```text
       - run: python -m labctl generate
+      - name: Zeek + Suricata (the answer keys query Zeek_*_CL / Suricata_CL)
+        run: python -m labctl network --no-rita
       - run: docker compose -f stacks/kusto/compose.yml up -d
       - run: python -m labctl load kusto
       - run: pytest -m kusto
```

(The same two lines were added to the Splunk job.)

**What just happened.** The first version of the KQL and Splunk jobs ran `lab generate` and `lab load`,
but **not** `lab network`. So `Zeek_*_CL`, `Suricata_CL`, `index=zeek` and `index=suricata` were **empty**
in CI, and every query on Zeek or Suricata data returned 0 rows there while passing on the laptop: for
example lesson 12's Zeek scoping search (step 6) and the Zeek DNS rules. The fix is one step before the
load: `python -m labctl network --no-rita` (`--no-rita` skips the slow RITA import that no test needs).

The second gap was found the day the repo went public, when CI failed on a lesson 11 query. In the KQL
job, `pytest -m kusto` used to run **before** `python -m labctl sentinel --no-soar`. The Sentinel analytics
rules are what fill `SecurityAlert` and `SecurityIncident`. On a laptop those tables have rows (the lesson
starts create incidents), so lesson 11's `SecurityAlert | summarize count() by ProviderName` passed there;
in CI the rules hadn't run yet, the 26 `ASI Scheduled Alerts` rows were missing, and the test failed.
`git show 7bb17ee -- .github/workflows/ci.yml` shows the fix: the Sentinel step moved above
`pytest -m kusto`. (Lesson 15 still marks its `SecurityIncident` query `kql norun`, from before the fix.)

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `git log --oneline -- <file>` | Every commit that changed that file, one line each (short hash and message). |
| `git show 6b452d6 -- .github/workflows/ci.yml` | The change made by commit `6b452d6` to that file. |
| `+` lines | Lines the commit added. |
| `python -m labctl network --no-rita` | `lab network` without RITA: runs Zeek and Suricata on the pcap. |
| `pytest -m kusto` before `labctl sentinel` | The old ordering that left `SecurityAlert` / `SecurityIncident` empty at test time (fixed in `7bb17ee`). |

**How this leads to the next step.** CI only runs once the repo is on GitHub. The last step is the flow
you would use to publish it and to ship every future rule.

---

### Step 10 - The GitHub flow (when you decide to publish)

**The idea.** You cloned the lab from GitHub, so your folder has one **remote** called `origin`: the
lab's public repository. To practise the team flow, you publish your copy to **your own** GitHub repo.
That is your decision (it can become part of your portfolio), so this step only explains the flow. In a team, nobody
pushes to `main` directly: you work on a **branch**, push it, open a **pull request**, CI runs, someone
reviews, and only then is it merged. **Branch protection** makes GitHub enforce that.

**What we're going to do.** Check the current state, then read the full flow so you can run it when you
are ready.

**Do it.** In PowerShell, in `$HOME\soc-lab`:

```powershell
git remote -v
git branch --show-current
```

When you decide to publish (not now), the flow is, in PowerShell in `$HOME\soc-lab`:

```powershell
gh auth login
git switch main
git remote rename origin upstream
gh repo create soc-lab-practice --private --source . --remote origin --push
git switch -c detection/discovery-cmd-c
.\lab sigma convert
.\lab sigma test
git add detections tests/expectations.yml stacks/splunk/apps/soclab/default/savedsearches.conf
git commit -m "Detect discovery commands run through cmd /c (T1033, T1016, T1135)"
git push -u origin detection/discovery-cmd-c
gh pr create --fill
gh pr checks --watch
gh pr merge --squash --delete-branch
```

**What you should see.** `git remote -v` prints the lab's repository, and `git branch --show-current`
prints the branch you are on, for example:

```text
origin  https://github.com/omaralraas/soc-lab.git (fetch)
origin  https://github.com/omaralraas/soc-lab.git (push)
practice/encoded-powershell
```

**What just happened.** `origin` is where you downloaded the lab from. The flow first renames it to
`upstream`, so you keep a link to the original (`git pull upstream main` fetches lab updates), and then
creates your own repo as the new `origin`. Read the flow line by line before you ever run it (table
below). Two things to check first. **Private first**: make it public later, for your CV, after checking
that nothing personal is in your own commits, including their e-mail address
(`git log --format="%an %ae" | Sort-Object -Unique` lists them; GitHub can give you a private
"noreply" address). **Minutes**: private repos get a limited number of free Actions minutes per month,
which is one more reason the heavy Splunk job runs only on `main`.

After the first push, protect `main` on GitHub: **Settings, Branches, Add rule** for `main`: require a pull
request, require the status checks **Lint, Sigma, YARA, unit tests** and **KQL detections on the Kusto
engine**, and block force pushes. Now nothing reaches `main` untested, which is the whole point of
detection-as-code.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `git remote -v` | Lists remote repositories: where this folder came from and where it pushes. |
| `gh auth login` | Signs the GitHub CLI in to your account (once). |
| `git remote rename origin upstream` | Keeps the original lab as `upstream`, freeing the name `origin` for your repo. |
| `gh repo create soc-lab-practice --private --source . --remote origin --push` | Creates a **private** GitHub repo from this folder, names the remote `origin`, pushes the current branch (`main`). |
| `git switch -c detection/discovery-cmd-c` | Creates a new branch for one change and switches to it. |
| `.\lab sigma convert` / `.\lab sigma test` | Regenerates SPL/KQL from the Sigma rules / checks their hit counts on both engines. |
| `git add ...` / `git commit -m "..."` | Stages the rule, generated files and expectation, and commits them with a message saying what and why. |
| `git push -u origin detection/discovery-cmd-c` | Uploads the branch and links it to the remote branch. |
| `gh pr create --fill` | Opens a pull request, using the commit message as title and description. |
| `gh pr checks --watch` | Shows the CI checks of the PR live until they finish. |
| `gh pr merge --squash --delete-branch` | Merges the PR as one commit and deletes the branch. |

**How this leads to the next step.** You can now prove that your detections work and keep proving it on
every change. Lesson 15 puts everything together: the whole day, three incidents, one report.

---

## What you learned

- `pytest -q` runs everything; `-m` selects by marker, `-k` by name, a path by file; `--collect-only` lists
  without running. Engine tests skip themselves when their engine is down (`tests\conftest.py`).
- In `assert 1 == 2` the left side is what was found, the right side what was expected (from
  `tests\expectations.yml`). An expected count changes only in the same commit as the change that explains it.
- Unit tests guard simple rules (every Sigma rule has description, falsepositives, level, date).
  Parametrised tests give every new rule two engine tests for one line of YAML.
- `tests\test_lessons.py` runs every `spl` / `kql` block in the lessons: at least one row, plus the
  `expect:` values; `norun` blocks are shown only.
- `ci.yml` has four jobs (lint + unit, network sensors, KQL engine, Splunk on `main`); `wazuh.yml` runs
  weekly, on demand and on Wazuh changes. actionlint catches workflow mistakes before you push.
- CI gaps come from data the laptop has and CI doesn't (Zeek/Suricata output; Sentinel incidents created
  after the tests run).
- The GitHub flow: branch, commit, push, pull request, CI, review, merge; protect `main`; private first.

## Practice on your own

**1. Run only the SOAR unit tests from lesson 12's playbooks. How many are there, and which one proves
that nothing disruptive happens before a human approves?**

<details><summary>Answer</summary>

In PowerShell, in `$HOME\soc-lab`: `.\.venv\Scripts\python -m pytest -q tests\test_soar.py`
runs them; add `--collect-only` to read their names: **9 tests collected**. They are unit tests (fake
query results, a temporary case database), so they need no engine. The proof is `test_spray_playbook_waits_for_approval_then_disables_user`:
it sends the spray incident, checks the case is "Awaiting approval" and that `disabled_users.json` does
**not** exist yet, then approves and checks that a.okafor is disabled. `test_rejected_approval_takes_no_action`
checks the opposite.
</details>

**2. A colleague changes the Sigma rule `win_system_psexec_service_install` so it ignores the IT admin's
PsExec run. Which tests fail, with which `assert`, and what must they change in the same commit?**

<details><summary>Answer</summary>

`expectations.yml` says `win_system_psexec_service_install: {splunk: 2, kusto: 2}  # 1 attacker + 1 legit IT
admin`. If the rule now drops the IT admin's run, both engine tests fail with `assert 1 == 2` (found 1,
expected 2). In the same commit they change the line to `{splunk: 1, kusto: 1}` and update the comment,
e.g. `# IT's PsExec from C:\Tools\SysinternalsSuite is excluded`. A reviewer then sees the rule change and
the count change together, with the reason.
</details>

**3. Write a lesson-style query block, with an expect line, that would fail in CI but pass on your laptop,
and say how to mark it so the lesson tests stay green.**

<details><summary>Answer</summary>

Any query that needs data CI creates later, for example:

```kql norun
SecurityIncident
| summarize Incidents = count() by Severity
```

On your laptop it returns rows after `.\lab alerts sentinel`; in CI's KQL job it runs before
`labctl sentinel`, returns 0 rows and fails `assert rows, "query returned no rows"`. Mark it
`kql norun` (as above), or fix the CI order (step 9).
</details>

**4. Which single command runs every lesson's SPL blocks, and only those?**

<details><summary>Answer</summary>

`.\.venv\Scripts\python -m pytest -q tests\test_lessons.py -m splunk`. The lesson test gives each block
the `splunk` or `kusto` marker by its language, so `-m splunk` selects only SPL blocks (and skips them
all if Splunk is down).
</details>

## Clean up

When you are done with this lesson, in PowerShell in `$HOME\soc-lab`:

```powershell
.\lab lesson stop 14
```

This stops the services this lesson started, resets the lesson state (SOAR cases and simulated
block/disable lists) and frees the memory. Your data is kept, so the next start is quick.
`.\lab lesson stop 14 --wipe` also deletes the stored data, so the next start rebuilds everything from
scratch.

Check your files with `git status`: `tests\expectations.yml` should be unchanged (you restored it in
step 3). Keep or restore `tests\test_detections.py` (step 4) as you prefer. If you set
`$env:KUSTO_URL` in step 2 and closed the window before removing it, nothing is left behind: environment
variables set this way only live as long as the PowerShell window.

## Next lesson

[15 - Capstone: respond to the whole day and write the incident report](15-capstone-incident-response.md)
