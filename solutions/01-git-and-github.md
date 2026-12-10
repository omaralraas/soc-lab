# Solutions · 01 Git and GitHub

## 1. Read the history
```powershell
git log --oneline | Measure-Object -Line        # number of commits (20+ and growing)
git log --format="%h %an %s"                    # author of every commit
git log --oneline --grep "Sigma rules"           # find the Sigma commit -> 8601476 Add 22 Sigma rules ...
git show --stat 8601476                          # use the hash git printed (the first word of the line)
git show --stat (git log --format=%h --grep "Add 22 Sigma rules" -1)   # same thing in one line
```
Placeholders such as `<hash>` in docs are meant to be replaced, brackets included. In PowerShell a bare `<`
is even a syntax error ("The '<' operator is reserved for future use").
Every commit is authored by **omaralraas** (you). The commit "Add 22 Sigma rules with SPL and KQL
conversion tested on both engines" touched **67 files**: the 22 rules, their generated SPL and KQL,
the Splunk `savedsearches.conf`, the converter `labctl/sigma.py`, and `tests/expectations.yml`.

Why it matters: in an incident review or audit, `git log` answers "who changed this detection, when, and
why". That is the main reason SOCs keep detections in git.

## 2. Clean start
```powershell
git switch main
git status          # "nothing to commit, working tree clean"
```

## 3. Branch
```powershell
git switch -c practice/encoded-powershell
```

## 4. Break a rule on purpose
Change the last line of the detection to:
```yaml
  condition: all of selection_*
```
Then:
```powershell
.\lab sigma convert
git status
git diff --stat
```
Four files change: the rule you edited, plus three generated files you never opened:
`detections/generated/splunk/proc_creation_win_powershell_encoded_command.spl`,
`detections/generated/kql/proc_creation_win_powershell_encoded_command.kql` and
`stacks/splunk/apps/soclab/default/savedsearches.conf` (the Splunk alert built from the rule).
Generated files are derived from the source of truth (the Sigma rule). That is why CI regenerates them
and fails if the committed copies differ.

## 5. Let the tests catch it
```powershell
.\.venv\Scripts\python -m pytest tests/test_detections.py -k encoded -q
```
Both `test_sigma_rule_hits_in_splunk[...encoded_command]` and `..._in_kusto[...]` fail:
**expected 1, got 145**. Where the 144 extra hits come from:

```spl
index=sysmon EventID=1 Image="*\\powershell.exe" CommandLine IN ("* -enc *", "* -EncodedCommand *")
| stats count by ParentImage User
```
<!-- expect: CcmExec.exe; 144; cmd.exe -->

The ConfigMgr client (`C:\Windows\CCM\CcmExec.exe`, running as SYSTEM) runs an encoded PowerShell health
check every hour on all six workstations: 24 x 6 = 144 benign runs. The 1 remaining hit is the attacker.
A SOC would get 145 alerts a day from this rule and stop reading them; the test stops that regression
from reaching `main`.

## 6. Undo safely
```powershell
git restore detections/sigma stacks/splunk/apps/soclab/default/savedsearches.conf detections/generated
git status          # clean again
git diff            # prints nothing
```
`git restore` only touches tracked files you name; your untracked files are safe. (`git stash` is the
alternative when you want to keep the change for later.)

## 7. Make a real improvement
Edit the rule so the end looks like this:
```yaml
falsepositives: [Management agents (SCCM, Intune scripts) - add filters per parent, Intune management scripts]
...
references:
  - https://attack.mitre.org/
  - https://attack.mitre.org/techniques/T1027/
```
```powershell
.\lab sigma convert
.\.venv\Scripts\sigma check detections/sigma
.\.venv\Scripts\python -m pytest tests/test_detections.py -k encoded -q     # passes: still 1 hit
git add detections/sigma/windows/process_creation/proc_creation_win_powershell_encoded_command.yml
git commit -m "Document Intune as a false positive for encoded PowerShell rule" -m "Adds the ATT&CK T1027 reference so analysts can read about obfuscated PowerShell."
git show --stat HEAD
```
Metadata-only edits do not change the generated query (only the header comment may change - if
`git status` shows generated files, add them to the same commit).

## 8. Fix a commit
```powershell
git commit --amend -m "Document Intune as a false positive for the encoded PowerShell rule"
```
Amending rewrites the last commit. It is safe **before** you push. After pushing, amending forces
everyone else to rewrite their history (`push --force`), so on shared branches make a new commit instead.

## 9. Bring it home
```powershell
git switch main
git merge --no-ff practice/encoded-powershell -m "Merge branch 'practice/encoded-powershell'"
git log --oneline --graph -8
git branch -d practice/encoded-powershell
```
The graph shows your branch joining `main` through a merge commit. On GitHub the same thing happens when a
PR is merged.

## 10. CI
`.github/workflows/ci.yml` has four jobs:
- `lint-and-unit` (every push/PR): ruff, `sigma check`, the generated-content check, the YARA self-test, unit tests
- `network-sensors` (every push/PR): Zeek and Suricata on the lab pcap
- `kql-engine` (every push/PR): starts the Kusto emulator and runs every KQL detection
- `splunk-engine`: only `if: github.event_name == 'workflow_dispatch' || github.ref == 'refs/heads/main'`,
  because Splunk is a 7 GB image that takes minutes to start - too slow for every branch.

The freshness check is:
```bash
python -m labctl sigma convert
git diff --exit-code -- detections/generated stacks/splunk/apps/soclab/default/savedsearches.conf
```
`git diff --exit-code` returns 1 when the regenerated files differ from the committed ones, which fails the job.
`.github/workflows/wazuh.yml` tests the Wazuh rules weekly and when files under `detections/wazuh/` change.

## 11. What git ignores
- `data/out/` is generated in seconds by `lab generate` and is large (the pcap alone is ~60 MB). Commit
  the generator, not its output.
- `.venv/` is your local Python environment; `requirements.txt` recreates it anywhere.
- `soar/state/` is runtime state (cases database, simulated block lists) that is personal to your machine.
- The samples look like malware (webshell, downloader, fake implant). Stored as plain files, Windows
  Defender would quarantine them and git checkouts would break. Encoded, they are inert text; the lab
  decodes them in memory (`labctl/samples.py`).

## 12. Plan your GitHub repo (when you are ready)
```powershell
gh auth status                                   # you are already logged in as omaralraas
gh repo create soc-lab --private --source . --remote origin --push
gh run list --limit 5                            # CI runs for the push
gh run watch                                     # follow the running workflow
gh workflow run CI --ref main                    # run CI by hand (this also triggers splunk-engine)
```
In the browser: the repo's **Actions** tab shows every run and its logs; a PR shows the checks at the
bottom. Before making it public, re-read the README and make sure nothing personal is in the repo.
