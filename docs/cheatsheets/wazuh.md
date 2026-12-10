# Wazuh quick reference

## Rule levels
| Level | Meaning (rule of thumb) |
|---|---|
| 0 | ignored (used as a parent / to silence) |
| 3–5 | low: successful logins, file added, single failures |
| 6–9 | medium: suspicious activity, errors |
| 10–12 | high: brute force, attacks, multiple failures; **the lab SOAR integration triggers at 10+** |
| 13–15 | critical: confirmed attack patterns |

## Rule syntax (local_rules.xml)
```xml
<rule id="100300" level="12">
  <if_sid>100101</if_sid>                         <!-- parent rule must match first -->
  <field name="win.eventdata.image" type="pcre2">(?i)\\rundll32\.exe$</field>
  <match>comsvcs</match>                           <!-- substring of the full log -->
  <description>rundll32 + comsvcs on $(win.system.computer)</description>
  <mitre><id>T1003.001</id></mitre>
  <group>credential_access,</group>
</rule>
<!-- frequency: N matches of a sid within T seconds, same field value -->
<rule id="100301" level="13" frequency="20" timeframe="120">
  <if_matched_sid>100140</if_matched_sid>
  <same_field>win.system.computer</same_field>
  <description>...</description>
</rule>
```
* FIM fields in rules: `file`, `sha256`, `md5`, `perm` (alerts show them under `syscheck.*`).
* Built-ins worth knowing: 5710/5760 SSH failures, 5712/5763 SSH brute force, 5715 SSH success,
  40112 failures followed by success, 31100+ web access, 550/553/554 FIM modified/deleted/added,
  651 active response block.

## Workflow
```powershell
.\lab wazuh logtest --file data\out\wazuh\auth.log     # what would fire, without sending anything
.\lab wazuh rules                                      # push edited rules + config test + restart
.\lab wazuh replay                                     # replay the scenario logs
.\lab wazuh attack                                     # live: real agent, hydra, active response, FIM
```
Dashboard: https://localhost:8443 → Threat Hunting / Discover → index `wazuh-alerts-*`.
Useful filters: `rule.level >= 10`, `rule.groups: soclab`, `agent.name: web01-live`, `rule.mitre.id: T1003.001`.
