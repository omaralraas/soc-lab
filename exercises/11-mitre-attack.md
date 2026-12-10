# 11 · MITRE ATT&CK: map the attack, measure your coverage

## Goal
Use ATT&CK the way a SOC does: describe what an attacker did in a shared language, see which techniques
your detections cover, and decide which gaps to close first.

## You will use
- `lab attack` → `docs/attack/coverage.json`, `scenario.json`, `gaps.json`, `coverage.md`
- [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) (Open Existing Layer → Upload from local)
- `data/out/scenario.json` (`attack_steps`) - the ground truth, **spoilers**: use it only in task 3's check
- Python: `from sigma.data import mitre_attack` (the live ATT&CK data pySigma downloads)
- [attack.mitre.org](https://attack.mitre.org/) · [ATT&CK release notes](https://attack.mitre.org/resources/updates/)

## Time
1.5 hours

## Background
- **Tactic** = the attacker's goal at that moment (why). **Technique / sub-technique** = how (T1003 →
  T1003.001 LSASS Memory). A technique can serve several tactics.
- ATT&CK changes twice a year. IDs and tactics move; detections, reports and tools must keep up.
- Coverage ≠ protection: one weak rule "covers" a technique on paper. Coverage maps show where you are
  blind, not how good you are.

## Tasks

1. **Which ATT&CK?** In Python, print the ATT&CK version pySigma is using and the list of tactics. Which
   well-known tactic is missing, and what replaced it?

2. **Moved IDs.** Look up `T1562.001` (Impair Defenses: Disable or Modify Tools) and `T1070.001` (Clear
   Windows Event Logs) in the current data. What happened to them, and what are the current IDs? Find one
   place in the lab where a tool still uses the old tactic names.

3. **Map the attack.** Using only what you learned in modules 02-07, map each step of INC-A (phish →
   backdoor account use), INC-B (scan → webshell) and INC-C (spray → success) to a tactic and technique.
   Then compare with `attack_steps` in `data/out/scenario.json`. Which ones did you miss?

4. **Build the layers.** Run `lab attack`. Load `docs/attack/coverage.json` and then `gaps.json` into the
   Navigator. How many techniques do the lab's detections cover, how many did the attackers use, and how
   many used techniques have no detection?

5. **Read the gaps.** List the uncovered techniques. For each, name the log source that could detect it
   in this lab (Sysmon EID, Windows Security EID, Defender table...).

6. **Prioritise.** You can write two new detections this week. Which two gaps do you close first, and why?
   Consider which step it is in the kill chain, how noisy the data is, and what the attacker gained.

7. **ATT&CK in the SIEM.** Write KQL that counts the Defender alerts in `SecurityAlert` per ATT&CK technique.

8. **Close one.** Detect T1078.002 for this scenario: the brand-new account `svc_bkp` logging on to the DC.
   Write the KQL and say how you would turn it into a generic rule.

Done? Check your answers in [solutions/11-mitre-attack.md](../solutions/11-mitre-attack.md)

Next: [12 · SOAR playbooks](12-soar-playbooks.md)
