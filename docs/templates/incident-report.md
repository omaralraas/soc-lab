# Incident Report - <INC-ID>: <one-line title>

| Field | Value |
|---|---|
| Report status | Draft / Final |
| Severity | Low / Medium / High / Critical |
| Incident category | e.g. Malware + data exfiltration, Unauthorized access, Account compromise |
| Detection source | Which alert / analyst / user report first raised it |
| Date opened / closed (UTC) | |
| Incident lead | |
| Authors / reviewers | |
| Distribution | e.g. SOC, IR, IT ops, CISO (TLP:AMBER) |

> All times are **UTC**. Write facts you can show evidence for; mark assumptions as *assessed* and say why.

---

## 1. Executive summary
Four to six sentences a manager can read in one minute:
- **What happened:** the attack in plain words (no jargon).
- **Impact:** systems, accounts and data affected; is data confirmed lost?
- **Current status:** contained / eradicated / recovered / monitoring.
- **Key decisions needed:** e.g. notify regulators, reset all passwords, approve downtime.

## 2. Timeline
| Time (UTC) | Host / identity | Event | Evidence (query or log) | ATT&CK |
|---|---|---|---|---|
| | | First malicious event (initial access) | | |
| | | ... | | |
| | | Detection (first alert fired) | | |
| | | Containment action | | |

Also record: **dwell time** (first malicious event → detection) and **time to contain** (detection → containment).

## 3. Scope
| Type | Affected | How you confirmed it | Not affected (checked) |
|---|---|---|---|
| Hosts | | | |
| User accounts | | | |
| Cloud identities | | | |
| Data | | | |
| Network egress | | | |

## 4. Indicators of compromise (IOCs)
| Type | Value | Context | First / last seen | Source |
|---|---|---|---|---|
| IP | | | | |
| Domain | | | | |
| URL | | | | |
| File hash (SHA256) | | | | |
| File path | | | | |
| Account | | | | |
| Registry key / scheduled task | | | | |
| User agent | | | | |

## 5. MITRE ATT&CK mapping
| Tactic | Technique (ID) | What the attacker did | Detected by |
|---|---|---|---|
| | | | rule name / "not detected (gap)" |

Use the current ATT&CK version and say which one (e.g. v20.1).

## 6. Response actions
### 6.1 Containment
| Time (UTC) | Action | Target | By | Result |
|---|---|---|---|---|
### 6.2 Eradication
- Persistence removed (list each item)
- Malicious accounts disabled / deleted
- Credentials reset (which accounts, why)
### 6.3 Recovery
- Systems restored / reimaged, validation performed, monitoring added

## 7. Root cause and contributing factors
- **Root cause:** the first control that failed.
- **Contributing factors:** what made it worse or slower to detect.

## 8. Lessons learned and recommendations
| # | Finding | Recommendation | Owner | Priority | Due |
|---|---|---|---|---|---|

Include detection improvements (new rules, tuning, gaps closed) and process improvements.

## 9. Appendices
- A. Queries used (SPL / KQL), each with what it proves
- B. Alert list (rule, time, host, disposition)
- C. Evidence handling (what was collected, hashes, where stored)
- D. Glossary for non-technical readers
