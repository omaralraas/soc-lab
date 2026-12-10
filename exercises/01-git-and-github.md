# 01 · Git and GitHub for detection engineers

## Goal
Use git the way detection engineering teams do: every rule change on a branch, tested, committed with a
clear message, reviewed in a pull request, and checked by CI. You will practise on this lab's own repo.

## You will use
- `git` in PowerShell inside `C:\Users\omara\soc-lab`
- `.\lab sigma convert`, `pytest` (`.\.venv\Scripts\python -m pytest`)
- GitHub concepts: repositories, pull requests, GitHub Actions (`.github/workflows/`)

## Time
60-90 minutes

## Background
- A **commit** is a snapshot with a message. A **branch** is a movable name for a line of commits.
  `main` is the branch everyone trusts.
- **Detection-as-code**: detections (Sigma, Suricata, Wazuh, YARA, KQL) live in git, and automated
  tests prove they still fire on known-bad data and stay quiet on known-good data. This repo works that
  way: `tests/expectations.yml` records how many hits every Sigma rule must return.
- **GitHub** hosts the repo. A **pull request (PR)** asks to merge a branch into `main`; reviewers comment,
  and **GitHub Actions** runs the CI workflows in `.github/workflows/` on every push.
- Good commit messages: a short imperative summary ("Tune encoded PowerShell rule for SCCM"), a blank
  line, then *why*. Commits are authored by you; do not add co-author lines you did not intend.

Docs: [Pro Git book (free)](https://git-scm.com/book/en/v2) · [GitHub flow](https://docs.github.com/en/get-started/using-github/github-flow) ·
[GitHub Actions quickstart](https://docs.github.com/en/actions/writing-workflows/quickstart)

## Tasks

1. **Read the history.** How many commits does the repo have? Who is the author? Which commit added the
   Sigma rules, and how many files did it touch?
   <details><summary>Hint</summary>`git log --oneline`, `git log --format="%h %an %s"`, `git show --stat <hash>`</details>

2. **Clean start.** Confirm you have no uncommitted changes and that you are on `main`. What does
   `git status` say?

3. **Branch.** Create and switch to a branch named `practice/encoded-powershell`.

4. **Break a rule on purpose.** Open
   `detections/sigma/windows/process_creation/proc_creation_win_powershell_encoded_command.yml` and make
   the rule stop ignoring SCCM: change the condition to `all of selection_*` (leave the filter block
   there). Then run `.\lab sigma convert`. Which files did `git status` / `git diff --stat` show as changed,
   and why did files you never opened change?

5. **Let the tests catch it.** With Splunk and Kusto running, run
   `.\.venv\Scripts\python -m pytest tests/test_detections.py -k encoded -q`. What fails, what number did
   the test expect, and what did it get? What does that difference represent for a SOC?
   <details><summary>Hint</summary>Compare the SCCM client's PowerShell runs with the attacker's. A rule
   that fires every hour on every workstation is a rule analysts learn to ignore.</details>

6. **Undo safely.** Throw away the change to all four files without deleting anything else. Prove the
   working tree is clean again.
   <details><summary>Hint</summary>`git restore <files>` (or `git restore .` when you are sure)</details>

7. **Make a real improvement.** In the same rule, add a second `references:` entry pointing to
   https://attack.mitre.org/techniques/T1027/ and add `Intune management scripts` to `falsepositives`.
   Run `.\lab sigma convert`, `sigma check` (`.\.venv\Scripts\sigma check detections/sigma`) and the
   encoded test again. Commit with a good message. Show the commit with `git show --stat HEAD`.

8. **Fix a commit.** You noticed a typo in your commit message. Fix it without creating a new commit.
   When is this safe and when is it not?

9. **Bring it home.** Merge your branch into `main` with a merge commit (`--no-ff`), look at the graph,
   then delete the branch.
   <details><summary>Hint</summary>`git log --oneline --graph -8`</details>

10. **CI.** Open `.github/workflows/ci.yml`. Which jobs run on every push, which job only runs on `main`
    or by hand, and why? Which command makes the job fail if someone edits a Sigma rule but forgets to run
    `lab sigma convert`?

11. **What git ignores.** Open `.gitignore`. Why are `data/out/`, `.venv/` and `soar/state/` not committed?
    Why are the malware-like samples stored base64+XOR encoded instead of as files?

12. **Plan your GitHub repo (do not push yet).** Write the exact commands you would use to create a
    **private** GitHub repository for this lab with the GitHub CLI and push `main`. After pushing, where
    would you look to see the CI result, and how do you run the Splunk job by hand?

Done? Check your answers in [solutions/01-git-and-github.md](../solutions/01-git-and-github.md).

Next: [02 · Windows telemetry and Sysmon](02-windows-telemetry-sysmon.md)
