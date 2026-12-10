# Alert triage checklist (one page)

Work top to bottom. Write a note in the case after each block - "checked X, found Y".

## 1. Read the alert (2 min)
- [ ] What rule fired, on which source (Splunk / Sentinel / Defender / Wazuh / Suricata)?
- [ ] Who / what / where / when: user, host, IPs, process, time (UTC).
- [ ] What does the rule look for? Open it (Sigma / SPL / KQL / Wazuh XML). What is its usual false-positive?
- [ ] ATT&CK technique and tactic: what stage of an attack would this be?

## 2. Context (5 min)
- [ ] **Asset:** role and criticality (`soclab_assets` lookup / `_GetWatchlist('HighValueAssets')`).
- [ ] **Identity:** department, privileged? normal for this user? (`soclab_identities` / `_GetWatchlist('Identities')`).
- [ ] **Threat intel:** any IP / domain / hash in TI? (`ti_match` macro / `ThreatIntelligenceIndicator`).
- [ ] **Prevalence:** how many hosts / users do the same thing? Rare = suspicious, everywhere = often benign.
- [ ] **History:** has this rule fired for this host / user before? How was it closed?

## 3. Verify (10 min)
- [ ] Look at the raw events, not just the alert summary.
- [ ] Parent / child process chain: who started it, what did it start?
- [ ] What happened 15 minutes before and after on the same host / account?
- [ ] Network: did the host talk to anything new or external right after?
- [ ] Decode anything encoded (base64 `-enc`, URL-encoded) before judging it.

## 4. Decide
- [ ] **True positive - malicious** → escalate / open incident, start containment.
- [ ] **True positive - benign** (real activity, expected, e.g. IT admin) → close, document who confirmed it.
- [ ] **False positive** (rule matched the wrong thing) → close, raise a tuning request with the exact filter.
- [ ] **Not enough data** → state what is missing and who can provide it.

## 5. Scope (if malicious)
- [ ] Same IOC elsewhere? (other hosts, users, mailboxes, cloud sign-ins)
- [ ] Credentials possibly exposed? (LSASS access, passwords in command lines, admin logons)
- [ ] Persistence? (Run keys, scheduled tasks, services, new accounts)
- [ ] Data leaving? (large uploads, DNS volume, archives created)

## 6. Act and record
- [ ] Containment proposed with justification (isolate host, block IP/domain, disable account) - get approval.
- [ ] Case updated: severity, disposition, IOCs, timeline, queries used.
- [ ] Hand-off note: what is done, what is pending, who owns it.

**Golden rules:** never close without a reason; never contain without recording why; assume an
attacker's first host is not their last.
