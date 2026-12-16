# Lesson 01 - Git and GitHub for detection engineers

Detection teams treat their rules like code: every change goes on a branch, is tested, is committed
with a clear message, is reviewed, and is checked automatically. In this lesson you do all of that on
the lab's own repository, including breaking a rule on purpose and watching the tests catch it.

## What you'll learn

- Read a repository's history: who changed what, when, and why
- Make a change safely on a branch, see exactly what changed, and undo it
- Read a pytest failure like `assert 145 == 1` and find where each number comes from
- Commit with a good message, fix a commit message, and merge into `main`
- Read the CI workflow and plan how to put the repo on GitHub (without pushing yet)

## Tools

- PowerShell in `$HOME\soc-lab` (every `git` and `.\lab` command in this lesson is typed there)
- VS Code, opened with `code <file>` from that same PowerShell window
- `git`, `.\lab sigma convert`, `pytest` (`.\.venv\Scripts\python -m pytest`), the GitHub CLI `gh`
- Splunk Search & Reporting (http://localhost:8000, time picker **All time**) for one search

## Time

60-90 minutes

## Before you start

1. In PowerShell, go to the lab folder and start the lesson:

   ```powershell
   cd $HOME\soc-lab
   .\lab lesson start 01
   ```

   `.\lab lesson start 01` starts only the services this lesson needs (Splunk and Kusto, which the
   detection tests query) and stops the others, prepares the lesson's data, and prints **Ready** with
   the URLs. Wait for **Ready**.

2. Check what is running: `.\lab status` should list `soclab-splunk` and `soclab-kusto` as `Up`.

3. If you have never committed with git on this PC, tell git who you are (once per PC):

   ```powershell
   git config --global user.name "Your Name"
   git config --global user.email "you@example.com"
   ```

   This name and e-mail go into every commit you make. To keep your real e-mail private, use the
   "noreply" address GitHub shows under **Settings, Emails**.

4. Two rules for this whole lesson:
   - **Commands go into PowerShell. File contents go into VS Code.** A line such as
     `condition: all of selection_*` is a line *of a file*. If you type it into PowerShell you get
     `condition:: The term 'condition:' is not recognized as a name of a cmdlet...` - that error means
     "you typed file content into the terminal". Open the file with `code` and edit it there.
   - **Never type angle brackets.** Docs sometimes write `<hash>` meaning "put a real value here". In
     PowerShell a literal `<` is an error: `The '<' operator is reserved for future use.` This lesson
     always gives you the real value, or a command that finds it.

## New words

| Word | Meaning |
|---|---|
| **Repository (repo)** | A folder whose full history git tracks. `$HOME\soc-lab` is one. |
| **Commit** | A saved snapshot of the files, with an author, a date and a message. Identified by a **hash** such as `38004a4`. |
| **Branch** | A movable name for a line of commits. `main` is the branch everyone trusts. |
| **Working tree** | The files as they are on disk right now, including changes not yet committed. |
| **Staging (git add)** | Choosing which changes go into the next commit. |
| **Merge** | Bringing the commits of one branch into another. |
| **Sigma rule** | A detection written in a vendor-neutral YAML format; the lab converts it to SPL and KQL. |
| **Detection-as-code** | Detections live in git and automated tests prove they still fire on bad data and stay quiet on good data. |
| **pytest** | The Python test runner the lab uses. |
| **CI** | Continuous Integration: GitHub runs the tests on every push (GitHub Actions, files in `.github/workflows/`). |
| **Pull request (PR)** | On GitHub, a request to merge a branch into `main`, where others review it. |

---

### Step 1 - Read the history

**The idea.** In an incident review or an audit, someone always asks "who changed this detection,
when, and why?". If detections live in git, `git log` answers that in one command. That is the main
reason SOCs keep detections in git.

**What we're going to do.** List the commits, count them, and see who wrote them.

**Do it.** In PowerShell, in `$HOME\soc-lab`:

```powershell
git log --oneline -5
git log --oneline | Measure-Object -Line
git log --format="%h %an %s" -4
```

**What you should see.**

```text
23ec978 Give the real commit hash in the git answer key instead of a placeholder
404efbf Note that the SOAR container needs a restart to load updated code
8f21f39 Document the AI query helper in the README and module 13
ffcb0e5 Turn the AI into a lab-aware query helper
5b9fdba Reject AI queries that invent their own data

Lines Words Characters Property
----- ----- ---------- --------
   42

23ec978 omaralraas Give the real commit hash in the git answer key instead of a placeholder
404efbf omaralraas Note that the SOAR container needs a restart to load updated code
8f21f39 omaralraas Document the AI query helper in the README and module 13
ffcb0e5 omaralraas Turn the AI into a lab-aware query helper
```

**What just happened.** Each line is one commit, newest first. The 7 characters at the start
(`23ec978`) are the short **hash**, the commit's unique ID. The repo had **42 commits** when this lesson
was written (yours may have more). These commits are by **omaralraas**, the lab's author. The commits you make in this lesson show your
own name.

Notice the messages: short, start with a verb ("Give", "Note", "Document"), and say what changed. That is
the style to copy.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `git log` | Show the commit history of the current branch. |
| `--oneline` | One line per commit: short hash + first line of the message. |
| `-5` | Only the 5 newest commits. |
| `\| Measure-Object -Line` | PowerShell: count the lines it receives (one line = one commit). |
| `--format="%h %an %s"` | Choose the columns: `%h` short hash, `%an` author name, `%s` subject (first line). |

**How this leads to the next step.** The history is long. To answer "which commit added the Sigma
rules?" you search the history instead of scrolling it.

---

### Step 2 - Find the commit that added the Sigma rules

**The idea.** `git log --grep` searches commit messages. Once you have a commit's hash, `git show
--stat` lists every file that commit touched - the quickest way to see the size of a change.

**What we're going to do.** Find the Sigma commit and count the files it changed.

**Do it.** In PowerShell, in `$HOME\soc-lab`:

```powershell
git log --oneline --grep "Sigma rules"
git show --stat 38004a4
```

**What you should see.** (The file list is trimmed.)

```text
5ce318a Add curriculum modules 08-11: Wazuh, Sigma, YARA, MITRE ATT&CK
38004a4 Add 22 Sigma rules with SPL and KQL conversion tested on both engines

commit 38004a42c4aa5b012105daece12104e193533a6c
Author: omaralraas <your e-mail address>
Date:   Thu Dec 10 04:32:45 2026 +0400

    Add 22 Sigma rules with SPL and KQL conversion tested on both engines

    Rules cover each scenario step and are tagged with ATT&CK v20.1 (Defense
    Evasion is now Stealth / Defense Impairment; ...
    ...
 .../kql/proc_creation_win_powershell_encoded_command.kql |   4 +
 ...
 .../proc_creation_win_powershell_encoded_command.yml     |  21 ++
 ...
 labctl/sigma.py                                          | 217 +++++++++++++
 .../splunk/apps/soclab/default/savedsearches.conf        | 354 +++++++++++++++++++++
 tests/expectations.yml                                   |  27 ++
 tools/build_sigma_rules.py                               | 320 +++++++++++++++++++
 67 files changed, 1438 insertions(+)
```

**What just happened.** `--grep` found two commits: `5ce318a` mentions Sigma rules in its longer
description, but `38004a4` is the one titled "Add 22 Sigma rules". Its `--stat` shows it touched **67
files**: the 22 rules (`.yml`), their generated SPL (`.spl`) and KQL (`.kql`), the Splunk alerts file
`savedsearches.conf`, the converter `labctl/sigma.py`, and `tests/expectations.yml` (the expected hit
counts you meet in step 6). `+` bars show lines added.

`38004a4` is the real hash; copy it from *your* `git log` output (the first word of the line). Never
type a placeholder such as `<hash>`: PowerShell answers `The '<' operator is reserved for future use.`
If you prefer not to copy at all, let PowerShell look the hash up for you:

```powershell
git show --stat (git log --format=%h --grep "Add 22 Sigma rules" -1)
```

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `--grep "Sigma rules"` | Keep only commits whose message (title or body) contains this text. |
| `git show 38004a4` | Show one commit: header, message and changes. |
| `--stat` | Instead of the full changes, list files with a count of changed lines. |
| `( ... )` | PowerShell runs the inner command first and uses its output as the argument. |
| `--format=%h ... -1` | Print only the short hash of the first (newest) match. |

**How this leads to the next step.** You can read history. Before *making* history, check that you
start from a clean, known state.

---

### Step 3 - Clean start

**The idea.** Before changing anything, make sure there are no half-finished changes lying around and
you know which branch you are on. Otherwise your next commit could include something you forgot about.

**What we're going to do.** Ask git for the state of the working tree and the list of branches.

**Do it.** In PowerShell, in `$HOME\soc-lab`:

```powershell
git status
git branch
```

**What you should see.**

```text
On branch main
nothing to commit, working tree clean

* main
```

**What just happened.** `On branch main`: you are on `main`. `nothing to commit, working tree clean`:
every file on disk matches the last commit. `git branch` lists local branches; the `*` marks the
current one.

If `git status` lists **modified** files you did not mean to change, stop and look at them
(`git diff`) before going on. If you are not on `main`, `git switch main` gets you there. If you already
did this lesson once, you may see `practice/encoded-powershell` in the list too - step 4 covers that.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `git status` | Which branch you are on, and which files are changed, staged or untracked. |
| `git branch` | List local branches; `*` = current branch. |

**How this leads to the next step.** You are on a clean `main`. Changes never go straight onto `main`:
the next step creates a branch for them.

---

### Step 4 - Create a branch

**The idea.** A branch is a safe sandbox. You can break things on it, and `main` stays untouched until
you deliberately merge. On GitHub, every pull request is a branch.

**What we're going to do.** Create a branch named `practice/encoded-powershell` and switch to it.

**Do it.** In PowerShell, in `$HOME\soc-lab`:

```powershell
git switch -c practice/encoded-powershell
git branch
```

**What you should see.**

```text
Switched to a new branch 'practice/encoded-powershell'

  main
* practice/encoded-powershell
```

**What just happened.** Git created the branch at the current commit and switched to it. The `*` moved
to the new branch. Nothing changed on disk: both branches point at the same commit for now.

If you see `fatal: a branch named 'practice/encoded-powershell' already exists`, it is left over from an
earlier attempt. **Don't switch to it**: it was made from an older `main`, so switching would bring back
older versions of the lab files (even this lesson). Delete it and create it again from today's `main`:

```powershell
git branch -D practice/encoded-powershell
git switch -c practice/encoded-powershell
```

```text
Deleted branch practice/encoded-powershell (was 23ec978).
Switched to a new branch 'practice/encoded-powershell'
```

(`-D` deletes a branch name even if git thinks its commits are not merged. The hash in brackets will be
different for you.)

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `git switch` | Change the current branch. |
| `-c` | Create the branch first ("create"). Without `-c` the branch must exist. |
| `practice/encoded-powershell` | The branch name. The `/` is just part of the name; teams use prefixes like `feature/` or `fix/`. |

**How this leads to the next step.** You are in the sandbox. Now break a detection on purpose to see
what the safety net does.

---

### Step 5 - Break a rule on purpose

**The idea.** The rule *PowerShell Encoded Command* fires when PowerShell runs with `-enc`. It has a
**filter** that ignores the SCCM agent, which does this every hour (the briefing in lesson 00 told you
so). Remove the filter and the rule becomes noisy. A Sigma rule is the *source*; the SPL and KQL are
*generated* from it.

**What we're going to do.** Edit the rule's `condition` line in VS Code, regenerate the queries, and
see which files changed.

**Do it.** In PowerShell, in `$HOME\soc-lab`, open the rule in VS Code:

```powershell
code detections\sigma\windows\process_creation\proc_creation_win_powershell_encoded_command.yml
```

In **VS Code**, find line 15:

```yaml
  condition: all of selection_* and not 1 of filter_optional_*
```

and change it to (keep the two leading spaces, leave the `filter_optional_sccm` block above it alone):

```yaml
  condition: all of selection_*
```

Save with **Ctrl+S**. Back in **PowerShell**, in `$HOME\soc-lab`:

```powershell
.\lab sigma convert
git status
git diff --stat
```

**What you should see.**

```text
ok   lnx_sshd_failed_password                                SPL:yes KQL: -
...
ok   proc_creation_win_powershell_encoded_command            SPL:yes KQL:yes
...
Wrote 22 SPL and 18 KQL queries to $HOME\soc-lab\detections\generated

On branch practice/encoded-powershell
Changes not staged for commit:
  (use "git add <file>..." to update what will be committed)
  (use "git restore <file>..." to discard changes in working directory)
        modified:   detections/generated/kql/proc_creation_win_powershell_encoded_command.kql
        modified:   detections/generated/splunk/proc_creation_win_powershell_encoded_command.spl
        modified:   detections/sigma/windows/process_creation/proc_creation_win_powershell_encoded_command.yml
        modified:   stacks/splunk/apps/soclab/default/savedsearches.conf

 .../generated/kql/proc_creation_win_powershell_encoded_command.kql      | 2 +-
 .../generated/splunk/proc_creation_win_powershell_encoded_command.spl   | 2 +-
 .../process_creation/proc_creation_win_powershell_encoded_command.yml   | 2 +-
 stacks/splunk/apps/soclab/default/savedsearches.conf                    | 2 +-
 4 files changed, 4 insertions(+), 4 deletions(-)
```

**What just happened.** You edited **one** file, but **four** changed. `lab sigma convert` rebuilt
three files from the rule: the Splunk query (`.spl`), the KQL query (`.kql`) and the Splunk alert in
`savedsearches.conf`. They are *derived* from the rule, which is the single source of truth. That is why
CI regenerates them and fails if the committed copies differ (step 13).

`git diff detections/generated/splunk` shows the one change that matters - the filter is gone from the
end of the SPL:

```text
-index=sysmon EventID=1 Image="*\\powershell.exe" OR ... CommandLine IN (...) NOT ParentImage="*\\CCM\\CcmExec.exe"
+index=sysmon EventID=1 Image="*\\powershell.exe" OR ... CommandLine IN (...)
```

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `code <path>` | Open the file in VS Code. Here the path is the rule file shown above. |
| `condition:` (in the YAML file) | How the named blocks combine. `all of selection_*` = every block whose name starts with `selection_` must match. |
| `and not 1 of filter_optional_*` | ...unless any `filter_optional_` block matches. This is the part you removed. |
| `.\lab sigma convert` | Convert every Sigma rule to SPL and KQL and rewrite `savedsearches.conf`. |
| `git diff --stat` | Per changed file, how many lines changed (`2 +-` = 1 added, 1 removed). |

**How this leads to the next step.** The rule still "works" - it converts without errors. Would anyone
notice it is now worse? That is the tests' job.

---

### Step 6 - Let the tests catch it

**The idea.** `tests/expectations.yml` records how many hits each Sigma rule must return on the
scenario data. A test runs the converted query on the real engines and compares. If a change makes a
rule noisier (or blind), the number changes and the test fails *before* the change reaches `main`.

**What we're going to do.** Run only the tests for this rule and read the failure line by line.

**Do it.** In PowerShell, in `$HOME\soc-lab` (Splunk and Kusto must be up):

```powershell
.\.venv\Scripts\python -m pytest tests/test_detections.py -k encoded -q
```

**What you should see.** (Trimmed; the real output repeats long data.)

```text
FF                                                                       [100%]
================================== FAILURES ===================================
_ test_sigma_rule_hits_in_splunk[proc_creation_win_powershell_encoded_command] _
...
        want = EXPECT[slug].get("splunk")
...
>       assert len(Splunk().search(rule.spl)) == want
E       assert 145 == 1
E        +  where 145 = len([{'CommandLine': 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe -NoLogo ...
...
tests\test_detections.py:56: AssertionError
_ test_sigma_rule_hits_in_kusto[proc_creation_win_powershell_encoded_command] _
...
>       assert len(Kusto().query(rule.kql)) == EXPECT[slug]["kusto"]
E       assert 145 == 1
...
=========================== short test summary info ===========================
FAILED tests/test_detections.py::test_sigma_rule_hits_in_splunk[proc_creation_win_powershell_encoded_command]
FAILED tests/test_detections.py::test_sigma_rule_hits_in_kusto[proc_creation_win_powershell_encoded_command]
2 failed, 47 deselected in 9.31s
```

**What just happened.** Read a pytest failure in this order:

1. **The bottom summary:** `2 failed`. Both the Splunk test and the Kusto test for this rule failed.
   `47 deselected` = the other tests were skipped by `-k encoded`.
2. **The `>` line** is the code that failed: `assert len(Splunk().search(rule.spl)) == want`.
3. **The `E assert 145 == 1` line** fills in the values. The **left** side is what the code computed:
   `len(...)` = the number of events the rule found = **145**. The **right** side is what it expected:
   `want` = **1**.
4. **Where does the 1 come from?** `want = EXPECT[slug].get("splunk")`, and `EXPECT` is read from
   `tests/expectations.yml`. Look it up:

   ```powershell
   Select-String -Path tests\expectations.yml -Pattern "encoded_command"
   ```

   ```text
   tests\expectations.yml:16:  proc_creation_win_powershell_encoded_command:   {splunk: 1, kusto: 1}   # 144 SCCM runs are filtered out
   ```

   Line 16 says: this rule must find exactly 1 event in Splunk and 1 in Kusto.

So the rule now finds 145 events where it should find 1. The comment on line 16 already hints at the 144
extra ones.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `.\.venv\Scripts\python` | The lab's own Python (with pytest installed), inside `.venv`. |
| `-m pytest` | Run the pytest module. |
| `tests/test_detections.py` | Only this test file. |
| `-k encoded` | Only tests whose name contains `encoded`. |
| `-q` | Quiet: one character per test (`.` pass, `F` fail), details only for failures. |
| `Select-String -Path ... -Pattern ...` | Find the line in the file, with its line number (16). |

**How this leads to the next step.** The test says "145, not 1", but not *which* 144 events are extra.
An analyst checks the data before deciding anything.

---

### Step 7 - Find where the 144 extra hits come from

**The idea.** A count is only useful once you can explain it. Group the matching events by *who
started* PowerShell (the parent process) and *as which user*, and the noise usually separates from the
signal.

**What we're going to do.** Run the rule's logic in Splunk without the filter and group the results.

**Do it.** In Splunk (http://localhost:8000 → Search & Reporting), time picker **All time**:

```spl
index=sysmon EventID=1 Image="*\\powershell.exe" CommandLine IN ("* -enc *", "* -EncodedCommand *")
| stats count by ParentImage User
```
<!-- expect: CcmExec.exe; 144; cmd.exe; j.harlow -->

**What you should see.**

```text
ParentImage                  User                 count
---------------------------  -------------------  -----
C:\Windows\CCM\CcmExec.exe   NT AUTHORITY\SYSTEM  144
C:\Windows\System32\cmd.exe  MERIDIAN\j.harlow    1
```

**What just happened.** Two very different groups:

- **144** runs started by `C:\Windows\CCM\CcmExec.exe` (the ConfigMgr/SCCM client) as SYSTEM. That is
  the hourly health check on all **six workstations**: 6 hosts x 24 hours = 144. Benign.
- **1** run started by `cmd.exe` as the user j.harlow. That is the attacker (lessons 02 and 03).

145 = 1 attacker + 144 SCCM health checks. Without the filter, the SOC would get 145 alerts a day from
this rule and soon stop reading them - including the one that matters. The test stops that regression
from reaching `main`.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `index=sysmon EventID=1` | Sysmon process-creation events. |
| `Image="*\\powershell.exe"` | The new process is PowerShell. `*` = anything before; `\\` is one backslash (SPL needs it escaped). |
| `CommandLine IN ("* -enc *", "* -EncodedCommand *")` | Its command line contains ` -enc ` or ` -EncodedCommand ` (with spaces around). |
| `\| stats count by ParentImage User` | One row per parent process and user, with how many events. |

**How this leads to the next step.** You proved the rule change is bad. Now undo it - all four files -
without touching anything else.

---

### Step 8 - Undo safely

**The idea.** `git restore` throws away uncommitted changes in the files you name and puts back the
last committed version. It only touches tracked files you list, so other work (and untracked files) is
safe.

**What we're going to do.** Restore the rule and the three generated files, then prove the tree is clean.

**Do it.** In PowerShell, in `$HOME\soc-lab`:

```powershell
git restore detections/sigma stacks/splunk/apps/soclab/default/savedsearches.conf detections/generated
git status
git diff
```

**What you should see.**

```text
On branch practice/encoded-powershell
nothing to commit, working tree clean
```

(`git restore` prints nothing on success, and `git diff` prints nothing because there is no difference.)

**What just happened.** The four files are back to their committed versions: the filter is in the rule
again and the generated SPL/KQL match it. `nothing to commit, working tree clean` is the proof.

`git restore .` would restore *every* changed file under the current folder - fine when you are sure,
dangerous when you have other edits. `git stash` is the alternative when you want to keep a change for
later instead of throwing it away.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `git restore` | Discard uncommitted changes in the listed paths. |
| `detections/sigma` | A folder: every changed file under it (here, the rule). |
| `stacks/splunk/apps/soclab/default/savedsearches.conf` | The generated Splunk alerts file. |
| `detections/generated` | The generated `.spl` and `.kql` files. |
| `git diff` | Show uncommitted changes line by line. Empty = none. |

**How this leads to the next step.** You know how to break and unbreak safely. Now make a change that
is actually an improvement, and keep it.

---

### Step 9 - Make a real improvement

**The idea.** Good detections carry context for the analyst who reads the alert: links to the attack
technique and a list of known false positives. Adding them is a metadata-only change: the query itself
must not change, and the tests prove it.

**What we're going to do.** Add an ATT&CK reference and a false positive to the rule, regenerate, lint
and test.

**Do it.** In PowerShell, in `$HOME\soc-lab`:

```powershell
code detections\sigma\windows\process_creation\proc_creation_win_powershell_encoded_command.yml
```

In **VS Code**, change the `falsepositives:` line (line 16) to:

```yaml
falsepositives: [Management agents (SCCM, Intune scripts) - add filters per parent, Intune management scripts]
```

and add a second entry under `references:` at the end of the file, so the end looks like this:

```yaml
references:
  - https://attack.mitre.org/
  - https://attack.mitre.org/techniques/T1027/
```

Save (**Ctrl+S**). Back in **PowerShell**, in `$HOME\soc-lab`:

```powershell
.\lab sigma convert
.\.venv\Scripts\sigma check detections/sigma
.\.venv\Scripts\python -m pytest tests/test_detections.py -k encoded -q
git status --short
```

**What you should see.**

```text
...
Wrote 22 SPL and 18 KQL queries to $HOME\soc-lab\detections\generated

Parsing Sigma rules
Checking Sigma rules

=== Summary ===
Found 0 errors, 0 condition errors and 0 issues.
No rule errors found.
No condition errors found.
No validation issues found.

..                                                                       [100%]
2 passed, 47 deselected in 8.92s

 M detections/sigma/windows/process_creation/proc_creation_win_powershell_encoded_command.yml
```

**What just happened.** `sigma check` (the linter) found no errors. Both tests pass: still exactly 1
hit. And `git status --short` shows only the rule changed (`M` = modified): metadata does not change
the generated query, so the `.spl`, `.kql` and `savedsearches.conf` stayed the same. (If `git status`
ever lists generated files after a metadata edit, add them to the same commit.)

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `falsepositives: [...]` | A YAML list on one line; items are separated by commas. |
| `references:` + `  - url` | A YAML list written one item per line; the two spaces and `-` matter. |
| `.\.venv\Scripts\sigma check detections/sigma` | The Sigma linter, run on every rule in the folder. |
| `pytest ... -k encoded -q` | Same tests as step 6; now they should pass (`..`). |
| `git status --short` | Compact status: one line per file, `M` = modified. |

**How this leads to the next step.** The change is tested. A change only becomes history when you
commit it.

---

### Step 10 - Commit with a good message

**The idea.** A commit message is a note to the analyst who reads `git log` in six months (possibly
you). The convention: a short summary in the imperative ("Tune...", "Document...", "Fix..."), a blank
line, then *why*. Commits are authored by you; do not add co-author lines you did not intend.

**What we're going to do.** Stage the rule, commit it with a summary and a body, and inspect the commit.

**Do it.** In PowerShell, in `$HOME\soc-lab`:

```powershell
git add detections/sigma/windows/process_creation/proc_creation_win_powershell_encoded_command.yml
git commit -m "Document Intune as a false positive for encoded PowerShell rule" -m "Adds the ATT&CK T1027 reference so analysts can read about obfuscated PowerShell."
git show --stat HEAD
```

**What you should see.** (Your hash and date will differ.)

```text
[practice/encoded-powershell fd1fce9] Document Intune as a false positive for encoded PowerShell rule
 1 file changed, 2 insertions(+), 1 deletion(-)

commit fd1fce98eb824e2bed30a858cee9cf20e38625a3
Author: omaralraas <your e-mail address>
Date:   Thu Dec 10 15:28:31 2026 +0400

    Document Intune as a false positive for encoded PowerShell rule

    Adds the ATT&CK T1027 reference so analysts can read about obfuscated PowerShell.

 .../process_creation/proc_creation_win_powershell_encoded_command.yml  | 3 ++-
 1 file changed, 2 insertions(+), 1 deletion(-)
```

**What just happened.** `git add` put the file in the staging area; `git commit` saved a snapshot on
your branch with hash `fd1fce9` (yours is different: hashes depend on the time and author). `git show
--stat HEAD` confirms the author (you), the two-part message, and the one file: 2 lines added (the new
reference, the new false-positive text), 1 removed (the old `falsepositives:` line).

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `git add <path>` | Stage this file's changes for the next commit. Here the path is the rule file. |
| `git commit` | Create the commit from what is staged. |
| first `-m "..."` | The summary line (shows in `git log --oneline`). |
| second `-m "..."` | The body: a blank line is inserted between them automatically. |
| `HEAD` | "The commit I am on now" - a built-in name, no lookup needed. |

**How this leads to the next step.** You spot a small wording problem in the summary ("for *the*
encoded PowerShell rule" reads better). It has not been shared yet, so you can still fix it in place.

---

### Step 11 - Fix a commit message (and when not to)

**The idea.** `git commit --amend` replaces the last commit with a new one (new message, same
changes). That rewrites history: fine *before* you push, harmful *after*, because everyone who already
has the old commit must force-update. For a commit that is already shared, you add a new commit instead;
`git revert` creates one that undoes an earlier commit.

**What we're going to do.** Amend the last commit's message and check the log.

**Do it.** In PowerShell, in `$HOME\soc-lab`:

```powershell
git commit --amend -m "Document Intune as a false positive for the encoded PowerShell rule" -m "Adds the ATT&CK T1027 reference so analysts can read about obfuscated PowerShell."
git log --oneline -3
```

**What you should see.**

```text
[practice/encoded-powershell 90bb3aa] Document Intune as a false positive for the encoded PowerShell rule
 Date: Thu Dec 10 15:28:31 2026 +0400
 1 file changed, 2 insertions(+), 1 deletion(-)

90bb3aa Document Intune as a false positive for the encoded PowerShell rule
23ec978 Give the real commit hash in the git answer key instead of a placeholder
404efbf Note that the SOAR container needs a restart to load updated code
```

**What just happened.** The commit now has the corrected message and a **new hash** (`90bb3aa` instead
of `fd1fce9`): it is a different commit. The old one is no longer on your branch. The `Date:` line keeps
the original authoring time. Give `-m` twice again, otherwise the body is replaced by nothing.

If this commit had already been pushed and you wanted to undo it, you would run a revert (this example
is from a test copy of the repo; don't run it now):

```text
> git revert --no-edit 90bb3aa
[main 452bc15] Revert "Document Intune as a false positive for the encoded PowerShell rule"
 1 file changed, 1 insertion(+), 2 deletions(-)
```

A revert keeps the history honest: the mistake and its undo are both visible.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `git commit --amend` | Replace the last commit with one built from it plus anything staged. |
| `-m "..." -m "..."` | The new summary and body. |
| `git revert --no-edit 90bb3aa` | Make a new commit that undoes commit `90bb3aa`, with the default message. |
| `git log --oneline -3` | Check the last 3 commits. |

**How this leads to the next step.** The branch holds one clean, tested, well-described commit. Time to
bring it into `main`.

---

### Step 12 - Merge into main and tidy up

**The idea.** A merge brings a branch's commits into `main`. `--no-ff` ("no fast-forward") always
creates a **merge commit**, so the graph shows that the change came from a branch, exactly like a
merged pull request on GitHub. Afterwards, the branch name is no longer needed.

**What we're going to do.** Switch to `main`, merge with a merge commit, look at the graph, delete the
branch.

**Do it.** In PowerShell, in `$HOME\soc-lab`:

```powershell
git switch main
git merge --no-ff practice/encoded-powershell -m "Merge branch 'practice/encoded-powershell'"
git log --oneline --graph -8
git branch -d practice/encoded-powershell
```

**What you should see.**

```text
Switched to branch 'main'

Merge made by the 'ort' strategy.
 .../process_creation/proc_creation_win_powershell_encoded_command.yml  | 3 ++-
 1 file changed, 2 insertions(+), 1 deletion(-)

*   3d89baa Merge branch 'practice/encoded-powershell'
|\
| * 90bb3aa Document Intune as a false positive for the encoded PowerShell rule
|/
* 23ec978 Give the real commit hash in the git answer key instead of a placeholder
* 404efbf Note that the SOAR container needs a restart to load updated code
* 8f21f39 Document the AI query helper in the README and module 13
...

Deleted branch practice/encoded-powershell (was 90bb3aa).
```

**What just happened.** Read the graph from the top: `3d89baa` is the merge commit. Its two lines
(`|\` and `|/`) show the branch leaving `23ec978`, carrying `90bb3aa`, and joining back. `ort` is the
name of git's merge strategy (just informational). `git branch -d` removed only the *name*; the commits
are safely part of `main` now. `-d` refuses to delete a branch whose commits are not merged yet, which
protects you from losing work.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `git switch main` | Go back to `main`. |
| `git merge practice/encoded-powershell` | Bring that branch's commits into the current branch. |
| `--no-ff` | Always make a merge commit, even when git could just move `main` forward. |
| `-m "..."` | The merge commit's message. |
| `git log --graph` | Draw the branch lines next to the commits. |
| `git branch -d` | Delete a branch name, only if it is fully merged. |

**How this leads to the next step.** You ran the tests by hand. On GitHub, CI runs them on every push
without anyone remembering to. Let's read how.

---

### Step 13 - Read the CI workflow

**The idea.** A GitHub Actions workflow is a YAML file that says *when* to run (on push, on pull
request...) and *what* to run (jobs made of steps). If any step fails, the push or PR shows a red X.

**What we're going to do.** List the jobs in the CI file, find the one that only runs on `main`, and
find the check that catches a forgotten `lab sigma convert`.

**Do it.** In PowerShell, in `$HOME\soc-lab`:

```powershell
Select-String -Path .github\workflows\ci.yml -Pattern '^  [a-z]+-[a-z-]+:$', 'if: ', 'exit-code'
```

Then open the whole file to read it: `code .github\workflows\ci.yml`.

**What you should see.**

```text
.github\workflows\ci.yml:19:  lint-and-unit:
.github\workflows\ci.yml:37:          git diff --exit-code -- detections/generated stacks/splunk/apps/soclab/default/savedsearches.conf \
.github\workflows\ci.yml:44:  network-sensors:
.github\workflows\ci.yml:58:  kql-engine:
.github\workflows\ci.yml:78:  splunk-engine:
.github\workflows\ci.yml:81:    if: github.event_name == 'workflow_dispatch' || github.ref == 'refs/heads/main'
```

**What just happened.** Four jobs:

| Job | When | What it does |
|---|---|---|
| `lint-and-unit` | every push / PR | ruff (Python lint), `sigma check`, the generated-content check, the YARA self-test, unit tests |
| `network-sensors` | every push / PR | Zeek and Suricata on the lab pcap |
| `kql-engine` | every push / PR | starts the Kusto emulator and runs every KQL detection |
| `splunk-engine` | only on `main` or by hand | Splunk is a 7 GB image that takes minutes to start - too slow for every branch |

The `if:` on line 81 is the condition: run when started by hand (`workflow_dispatch`) or when the
pushed branch is `main`. The freshness check is lines 36-37:

```bash
python -m labctl sigma convert
git diff --exit-code -- detections/generated stacks/splunk/apps/soclab/default/savedsearches.conf
```

`git diff --exit-code` returns exit code **1** when the regenerated files differ from the committed
ones, and that fails the job. So if someone edits a rule but forgets `lab sigma convert`, CI goes red.
A second workflow, `.github\workflows\wazuh.yml`, tests the Wazuh rules weekly and whenever files under
`detections/wazuh/` change.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `Select-String -Path <file>` | Search the CI file for lines matching any of the patterns. |
| `'^  [a-z]+-[a-z-]+:$'` | A regular expression: a line that is two spaces, then a hyphenated name, then `:` - the job names. |
| `'if: '` | Lines with a condition. |
| `'exit-code'` | The freshness check. |
| `git diff --exit-code` | Like `git diff`, but also sets exit code 1 if there are differences (0 if none). |

**How this leads to the next step.** CI rebuilds everything from what is committed. Some things are
deliberately *never* committed. Which, and why?

---

### Step 14 - What git ignores, and why

**The idea.** `.gitignore` lists paths git should never track: generated output, local environments,
personal state, secrets. Committing them bloats the repo, breaks other people's setups, or leaks data.

**What we're going to do.** Ask git which `.gitignore` line ignores four example paths.

**Do it.** In PowerShell, in `$HOME\soc-lab`:

```powershell
git check-ignore -v data/out/scenario.json .venv/pyvenv.cfg soar/state/cases.db samples/decoded/x
Get-ChildItem samples
```

**What you should see.**

```text
.gitignore:7:data/out/          data/out/scenario.json
.gitignore:1:.venv/             .venv/pyvenv.cfg
.gitignore:10:soar/state/       soar/state/cases.db
.gitignore:15:samples/decoded/  samples/decoded/x

Name                           Length
----                           ------
a.ps1.b64                         726
dnsx.ps1.b64                      779
...
msteamsupd.exe.b64              16418
Q4_Payroll_Adjustment.xlsm.b64   1719
...
```

**What just happened.** Each line reads: *file:line:pattern* then the path it matched.

- **`data/out/`** (line 7): generated in seconds by `lab generate`, and large (the pcap alone is ~60 MB).
  Commit the generator, not its output.
- **`.venv/`** (line 1): your local Python environment; `requirements.txt` recreates it anywhere.
- **`soar/state/`** (line 10): runtime state (cases database, simulated block lists) personal to your machine.
- **`samples/decoded/`** (line 15): decoded copies of the malware-like samples. In git they are stored as
  `*.b64`: base64 + XOR encoded text. As plain files (a webshell, a downloader, a fake implant), Windows
  Defender would quarantine them and git checkouts would break. Encoded, they are inert; the lab decodes
  them in memory (`labctl/samples.py`).

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `git check-ignore` | Ask whether paths are ignored (the files don't have to exist). |
| `-v` | Verbose: also print which `.gitignore` line matched. |
| `Get-ChildItem samples` | List the encoded samples that *are* committed. |

**How this leads to the next step.** The repo is clean and ignores the right things. The last step is
planning how it gets to GitHub, so CI can run.

---

### Step 15 - Plan your GitHub repo (do not push yet)

**The idea.** GitHub hosts the repo, runs CI, and is where pull requests are reviewed. A lab repo with
your own notes should start **private**. You haven't decided yet whether to publish it, so this step is
a plan: check you are logged in, and write down the exact commands.

**What we're going to do.** Check the GitHub CLI login, then read (not run) the push commands.

**Do it.** In PowerShell, in `$HOME\soc-lab`:

```powershell
gh auth status
```

**What you should see.**

```text
github.com
  ✓ Logged in to github.com account omaralraas (keyring)
  - Active account: true
  - Git operations protocol: https
  - Token: gho_************************************
  - Token scopes: 'gist', 'read:org', 'repo', 'workflow'
```

**What just happened.** You are logged in (here as **omaralraas**; you'll see your own account), and the token has the `repo` and `workflow`
scopes needed to create a repo and run workflows. The plan, for when you decide (**don't run these
now**):

```powershell
git remote rename origin upstream                                      # keep the original lab as "upstream"
gh repo create soc-lab-practice --private --source . --remote origin --push   # create YOUR private repo and push main
gh run list --limit 5                                                # the CI runs triggered by the push
gh run watch                                                         # follow a running workflow live
gh workflow run CI --ref main                                        # start CI by hand (this also runs splunk-engine)
```

In the browser, the repo's **Actions** tab shows every run and its logs; a pull request shows its
checks at the bottom. Before ever making the repo public, re-read the README and make sure nothing
personal is in it.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `gh auth status` | Show which GitHub account the CLI uses and the token's permissions. |
| `git remote rename origin upstream` | You cloned the lab, so `origin` points to the lab's repo. Rename it to free the name for yours. |
| `gh repo create soc-lab-practice` | Create a repository named `soc-lab-practice` on your account. |
| `--private` | Only you can see it. |
| `--source .` | Use the current folder as the repo's content. |
| `--remote origin` | Add the GitHub repo as a remote called `origin`. |
| `--push` | Push the current branch right away. |
| `gh workflow run CI --ref main` | Trigger the workflow named `CI` on `main` (`workflow_dispatch`). |

**How this leads to the next step.** You can now change detections safely. The next lesson looks at
the data those detections search: Windows and Sysmon telemetry.

---

## What you learned

- `git log --oneline`, `--format`, `--grep` and `git show --stat` answer "who changed what, when, why".
  The Sigma commit `38004a4` touched 67 files.
- Always use real values: copy the hash from `git log`, or let `( ... )` look it up. `<...>` breaks PowerShell.
- Commands go in PowerShell; file content goes in VS Code (`code <file>`).
- Work on a branch (`git switch -c`), check with `git status` / `git diff --stat`, undo with `git restore`.
- Editing one Sigma rule changes four files: the rule plus three generated ones (`lab sigma convert`).
- Reading `assert 145 == 1`: left = what the rule found, right = the expectation from
  `tests/expectations.yml` line 16. 145 = 1 attacker + 144 SCCM health checks (6 workstations x 24 h).
- Commit with a summary + body; `--amend` only before pushing; `git revert` for shared commits.
- `git merge --no-ff` + `git branch -d` = what a merged pull request looks like.
- CI: four jobs, Splunk only on `main`/by hand, `git diff --exit-code` catches stale generated files.
- `.gitignore` keeps out generated data, `.venv`, runtime state and decoded samples.

## Practice on your own

**1. Which commit added curriculum modules 00-03, and how many files did it touch?**

<details><summary>Answer</summary>

```powershell
git log --oneline --grep "modules 00-03"
git show --stat e06908d
```

`e06908d Add curriculum modules 00-03: setup, git, Windows telemetry, Splunk triage`; the last line of
`--stat` says `8 files changed, 1107 insertions(+)`.
</details>

**2. Which Sigma rule must return 437 hits in Splunk, and why that number?**

<details><summary>Answer</summary>

```powershell
Select-String -Path tests\expectations.yml -Pattern "437"
```

```text
tests\expectations.yml:4:  lnx_sshd_failed_password:                       {splunk: 437}    # 411 brute force + 26 background scanners
```

411 failed SSH passwords from the brute-forcer (you saw 198.51.100.23 with 411 in lesson 00) plus 26
from background internet scanners.
</details>

**3. Which commits ever changed the encoded-PowerShell rule file?**

<details><summary>Answer</summary>

```powershell
git log --oneline -- detections/sigma/windows/process_creation/proc_creation_win_powershell_encoded_command.yml
```

Before this lesson only `38004a4 Add 22 Sigma rules ...`; after it, your own commit too. `--` followed by
a path limits `git log` to commits that touched that path.
</details>

**4. What exit code does `git diff --exit-code` give on a clean working tree?**

<details><summary>Answer</summary>

```powershell
git diff --exit-code
$LASTEXITCODE
```

It prints nothing and `$LASTEXITCODE` is `0`. With uncommitted changes it would print them and give `1` -
that difference is what fails the CI job.
</details>

## Clean up

When you are done with this lesson, in PowerShell in `$HOME\soc-lab`:

```powershell
.\lab lesson stop 01
```

This stops the services this lesson started, resets the lesson's state and frees the memory. Your git
history is not affected. `.\lab lesson stop 01 --wipe` also deletes the stored engine data, so the next
start rebuilds everything from scratch.

## Next lesson: [02 - Windows telemetry: Sysmon and the Security log](02-windows-telemetry-sysmon.md)
