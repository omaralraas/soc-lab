# 15 · Capstone: respond to the whole day, write the report

## Goal
Work the scenario day end to end like an on-call analyst: prioritise the queue, scope three incidents
across every data source, make containment decisions, and write an incident report someone could act on.
This is the module to talk through in an interview.

## You will use
Everything: Splunk, the KQL console / Kusto, Wazuh, Zeek/Suricata/RITA output, the SOAR, YARA, ATT&CK.
- Template: [docs/templates/incident-report.md](../docs/templates/incident-report.md)
- Checklist: [docs/templates/triage-checklist.md](../docs/templates/triage-checklist.md)
- Briefing: [docs/scenario-briefing.md](../docs/scenario-briefing.md) · Cheat sheets: [docs/cheatsheets/](../docs/cheatsheets/)
- Process: [NIST SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final) (detection & analysis → containment, eradication, recovery → lessons learned)

## Time
4-6 hours. Do not open `lab facts` or `data/out/scenario.json` until you have finished the report.

## The situation
It is the morning after. The SOAR queue (run `lab alerts splunk`, `lab alerts sentinel`, `lab wazuh replay`
with the SOAR running) holds ~16 cases from three SIEMs. Your lead wants answers to four questions by noon:
*What happened? Is it still happening? What did we lose? What do we do now?*

## Tasks

1. **Prioritise the queue.** Sort the open cases into incidents. Which incident do you work first, and
   why? Consider privilege gained, data at risk, whether the attacker is still active, and how many assets are involved.

2. **INC-A (WS-FIN-07) - initial access and execution.** Find the email, every recipient, who opened it,
   and the full process chain from opening to the implant. Decode the encoded PowerShell.

3. **INC-A - persistence, C2, privilege and credentials.** List every persistence mechanism, the C2
   (domain, IP, interval, process), how the attacker became admin, what defences they turned off, and how
   they stole credentials. Why was an *IT admin's* password in WS-FIN-07's memory?

4. **INC-A - lateral movement, objectives and cleanup.** How did the attacker reach SRV-FILE-01 and DC01?
   What persistence did they leave in the domain? What data was staged and how did it leave? What did they
   try to erase?

5. **Scope INC-A.** Which hosts contacted attacker infrastructure? Did the other phishing recipients open
   the file? Which accounts must be treated as compromised?

6. **INC-B (WEB-01).** Reconstruct the attack on the web server: recon, credential attack, access,
   persistence, actions on objective. Which account, which file, what commands?

7. **INC-C (Entra ID).** Describe the spray, the one success, why MFA did not stop it, and what the attacker
   could do with that access.

8. **Related or not?** Are the three incidents one campaign? Argue from evidence (infrastructure, timing, TTPs).

9. **Contain, eradicate, recover.** For each incident, list actions in order with the reason for each. Note
   which ones must be coordinated so the attacker is not tipped off too early.

10. **Lessons learned.** At least five root causes or contributing factors, each with a concrete fix and the
    detection gap it relates to.

11. **Write the report** with `docs/templates/incident-report.md`: executive summary, timeline (UTC), scope,
    IOC table, ATT&CK mapping, actions, root cause, lessons learned, and the key queries as an appendix.

Done? Compare with the worked report in [solutions/15-capstone-incident-response.md](../solutions/15-capstone-incident-response.md)

Next: go back to the ATT&CK gaps (module 11), close one with a tested rule, open a PR (module 14), and add the
story to your CV.
