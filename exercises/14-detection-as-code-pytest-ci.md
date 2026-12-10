# 14 · Detection-as-code: pytest, Git and GitHub Actions

## Goal
Treat detections like software: every rule lives in Git, every change is tested against real engines, and
GitHub Actions refuses a broken rule before it reaches production. Leave with a public-quality repo you can
show an interviewer.

## You will use
- `pytest`, `tests/` (`conftest.py`, `expectations.yml`, `test_*.py`), markers in `pyproject.toml`
- `.github/workflows/ci.yml`, `.github/workflows/wazuh.yml`
- `git`, `gh` (GitHub CLI); [actionlint](https://github.com/rhysd/actionlint)
- Docs: [pytest markers](https://docs.pytest.org/en/stable/how-to/mark.html),
  [GitHub Actions workflow syntax](https://docs.github.com/actions/writing-workflows/workflow-syntax-for-github-actions),
  [protected branches](https://docs.github.com/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches/about-protected-branches)

## Time
2 hours

## Background
- **Unit tests** need nothing but Python (scenario determinism, pcap checksums, YARA precision, SOAR logic).
  **Integration tests** carry a marker (`splunk`, `kusto`, `network`, `wazuh`, `ai`) and skip themselves when
  that engine is not reachable (`tests/conftest.py`), so `pytest` is always safe to run.
- `tests/expectations.yml` pins how many hits each Sigma rule returns on the scenario, per engine.
  `tests/test_solutions.py` runs every query in the answer keys, so the curriculum can't silently rot.
- CI runs the fast checks on every push, the engine checks in Docker, Splunk only on `main` or on demand.

## Tasks

1. **Run everything.** With Splunk, Kusto and Wazuh up, run `.\.venv\Scripts\python -m pytest -q`.
   How many tests pass and skip? Stop Kusto (`lab down kusto`), run again: which tests now skip, and how
   does `conftest.py` decide?

2. **Select tests.** Run only the unit tests the way CI does, then only the Sigma checks on Kusto. Write the
   two commands.

3. **Expectations as a contract.** In `tests/expectations.yml`, change the expected Splunk count of
   `proc_creation_win_wevtutil_clear_log` from 1 to 2 and run the matching test. Read the failure. What
   should the policy be when a count changes legitimately?

4. **Write a unit test.** Add a test that fails if any (non-correlation) Sigma rule is missing `description`,
   `falsepositives`, `level` or `date`. Why is this worth automating?

5. **Write an engine test.** After adding the module 09 rule `proc_creation_win_discovery_via_cmd_c`, what
   makes the existing tests check it on both engines without writing new test code?

6. **Answer keys are tests.** Read `tests/test_solutions.py`. What does `<!-- expect: ... -->` do, and what
   does a block marked `norun` mean? Run it for this module's predecessors:
   `pytest -q tests/test_solutions.py -k "09 or 10"`.

7. **Read the pipeline.** In `.github/workflows/ci.yml`, list the jobs, what each proves, and when the
   Splunk job runs. What does the step "Generated SPL/KQL ... are up to date" catch?

8. **Lint the workflows** with actionlint:
   `docker run --rm -v "${PWD}:/repo" -w /repo rhysd/actionlint:latest`. What kinds of mistakes does it find
   that YAML parsing alone does not?

9. **The GitHub flow.** Create a **private** GitHub repo and push the lab (only when you decide to - it is
   your portfolio). Then: branch `detection/discovery-cmd-c` → add the rule, generated files and expectation
   → push → open a PR with `gh` → watch CI → merge. Protect `main` so CI must pass.

10. **Find the CI gap.** The KQL and Splunk jobs load the scenario but never run `lab network`. Which answer
    key queries would fail in CI because of that, and what one line fixes it?

Done? Check your answers in [solutions/14-detection-as-code-pytest-ci.md](../solutions/14-detection-as-code-pytest-ci.md)

Next: [15 · Capstone: incident response](15-capstone-incident-response.md)
