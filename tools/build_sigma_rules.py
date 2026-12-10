"""One-off generator for the lab's Sigma rules (stable UUIDs derived from file names)."""
import sys
import uuid
from pathlib import Path

ROOT = Path(sys.argv[1])
NS = uuid.UUID("6f1c2a52-3b6e-4c84-9a1e-5d0c7b3e9f10")
DATE = "2026-12-10"

RULES = {
"windows/process_creation/proc_creation_win_office_spawns_shell.yml": """
title: Office Application Spawning a Shell or Script Host
description: An Office application started a command shell, PowerShell or a script host - typical of a malicious macro.
tags: [attack.execution, attack.t1204.002, attack.initial-access, attack.t1566.001]
logsource: {category: process_creation, product: windows}
detection:
  selection_parent:
    ParentImage|endswith: ['\\EXCEL.EXE', '\\WINWORD.EXE', '\\POWERPNT.EXE', '\\OUTLOOK.EXE', '\\MSACCESS.EXE']
  selection_child:
    Image|endswith: ['\\cmd.exe', '\\powershell.exe', '\\pwsh.exe', '\\wscript.exe', '\\cscript.exe', '\\mshta.exe', '\\rundll32.exe', '\\regsvr32.exe']
  condition: all of selection_*
falsepositives: [Line-of-business add-ins that call scripts (baseline them by parent command line)]
level: high
""",
"windows/process_creation/proc_creation_win_powershell_encoded_command.yml": """
title: PowerShell Encoded Command
description: PowerShell started with -EncodedCommand. Tuned to ignore the ConfigMgr (SCCM) client, which does this every hour on every workstation.
tags: [attack.execution, attack.t1059.001, attack.stealth, attack.t1027]
logsource: {category: process_creation, product: windows}
detection:
  selection_img:
    - Image|endswith: '\\powershell.exe'
    - OriginalFileName: 'PowerShell.EXE'
  selection_cli:
    CommandLine|contains: [' -enc ', ' -EncodedCommand ', ' -ec ']
  filter_optional_sccm:
    ParentImage|endswith: '\\CCM\\CcmExec.exe'
  condition: all of selection_* and not 1 of filter_optional_*
falsepositives: [Management agents (SCCM, Intune scripts) - add filters per parent]
level: medium
""",
"windows/process_creation/proc_creation_win_schtasks_create_user_path.yml": """
title: Scheduled Task Created Pointing to a User-Writable Path
description: schtasks.exe /create with an action in AppData, Users\\Public or Temp.
tags: [attack.persistence, attack.t1053.005, attack.execution]
logsource: {category: process_creation, product: windows}
detection:
  selection:
    Image|endswith: '\\schtasks.exe'
    CommandLine|contains: '/create'
  selection_path:
    CommandLine|contains: ['\\AppData\\', '\\Users\\Public\\', '\\Temp\\', '\\PerfLogs\\']
  condition: all of selection*
falsepositives: [Per-user installers (Teams, Zoom) - review the task name and binary signer]
level: high
""",
"windows/process_creation/proc_creation_win_defender_disable_powershell.yml": """
title: Microsoft Defender Disabled or Excluded via PowerShell
description: Set-MpPreference / Add-MpPreference used to turn off real-time protection or add exclusions.
tags: [attack.defense-impairment, attack.t1685]
logsource: {category: process_creation, product: windows}
detection:
  selection:
    CommandLine|contains:
      - 'Set-MpPreference'
      - 'Add-MpPreference'
  selection_args:
    CommandLine|contains: ['-DisableRealtimeMonitoring', '-DisableIOAVProtection', '-DisableBehaviorMonitoring', '-ExclusionPath', '-ExclusionProcess']
  condition: all of selection*
falsepositives: [Admin troubleshooting - should be rare and ticketed]
level: high
""",
"windows/process_creation/proc_creation_win_lsass_dump_comsvcs.yml": """
title: LSASS Memory Dump via comsvcs.dll MiniDump
description: rundll32 calling comsvcs.dll MiniDump - a living-off-the-land way to dump LSASS for credential theft.
tags: [attack.credential-access, attack.t1003.001]
logsource: {category: process_creation, product: windows}
detection:
  selection:
    CommandLine|contains|all: ['comsvcs', 'MiniDump']
  condition: selection
falsepositives: [Unlikely]
level: critical
""",
"windows/process_creation/proc_creation_win_renamed_psexec.yml": """
title: Renamed PsExec Execution
description: A binary whose PE metadata says it is PsExec (OriginalFileName psexec.c) runs under a different file name.
tags: [attack.execution, attack.t1569.002, attack.stealth, attack.t1036.003, attack.lateral-movement, attack.t1021.002]
logsource: {category: process_creation, product: windows}
detection:
  selection:
    OriginalFileName: 'psexec.c'
  filter_main_real_name:
    Image|endswith: ['\\PsExec.exe', '\\PsExec64.exe']
  condition: selection and not 1 of filter_main_*
falsepositives: [Admins renaming tools (should not happen)]
level: high
""",
"windows/process_creation/proc_creation_win_net_domain_admins_discovery.yml": """
title: Domain Admins Group Enumeration with net.exe
description: net group "Domain Admins" /domain - attacker reconnaissance for privileged accounts.
tags: [attack.discovery, attack.t1069.002]
logsource: {category: process_creation, product: windows}
detection:
  selection:
    Image|endswith: ['\\net.exe', '\\net1.exe']
    CommandLine|contains|all: ['group', 'domain admins']
  condition: selection
falsepositives: [Helpdesk scripts]
level: medium
""",
"windows/process_creation/proc_creation_win_nltest_dc_trust_discovery.yml": """
title: Domain Controller or Trust Discovery with nltest
description: nltest /dclist or /domain_trusts. (IT's routine nltest /dsgetdc is not matched.)
tags: [attack.discovery, attack.t1482, attack.t1018]
logsource: {category: process_creation, product: windows}
detection:
  selection:
    Image|endswith: '\\nltest.exe'
    CommandLine|contains: ['/dclist', '/domain_trusts', '/all_trusts']
  condition: selection
falsepositives: [Domain administration]
level: medium
""",
"windows/process_creation/proc_creation_win_net_user_add_domain.yml": """
title: Domain User Created with net.exe
description: net user <name> <password> /add /domain from a command line.
tags: [attack.persistence, attack.t1136.002]
logsource: {category: process_creation, product: windows}
detection:
  selection:
    Image|endswith: ['\\net.exe', '\\net1.exe']
    CommandLine|contains|all: [' user ', '/add', '/domain']
  condition: selection
falsepositives: [Legacy provisioning scripts]
level: high
""",
"windows/process_creation/proc_creation_win_rar_password_archive.yml": """
title: Password-Protected Archive Created with RAR or 7-Zip
description: Archiving with a password (-hp/-p) - data staging before exfiltration.
tags: [attack.collection, attack.t1560.001]
logsource: {category: process_creation, product: windows}
detection:
  selection_img:
    Image|endswith: ['\\rar.exe', '\\WinRAR.exe', '\\7z.exe', '\\7za.exe']
  selection_pw:
    CommandLine|contains: [' -hp', ' -p']
  condition: all of selection_*
falsepositives: [Users protecting personal archives]
level: medium
""",
"windows/process_creation/proc_creation_win_wevtutil_clear_log.yml": """
title: Event Log Cleared with wevtutil
description: wevtutil cl <log> - wipes local evidence.
tags: [attack.defense-impairment, attack.t1685.005]
logsource: {category: process_creation, product: windows}
detection:
  selection:
    Image|endswith: '\\wevtutil.exe'
    CommandLine|contains: [' cl ', ' clear-log ']
  condition: selection
falsepositives: [Rare admin maintenance]
level: high
""",
"windows/registry_set/registry_set_win_run_key_user_path.yml": """
title: Run Key Persistence Pointing to a User Profile Path
description: A Run/RunOnce value whose data lives under AppData or Users\\Public. OneDrive's own Run key is filtered.
tags: [attack.persistence, attack.t1547.001]
logsource: {category: registry_set, product: windows}
detection:
  selection:
    TargetObject|contains: '\\CurrentVersion\\Run'
    Details|contains: ['\\AppData\\', '\\Users\\Public\\', '\\Temp\\']
  filter_optional_onedrive:
    Details|endswith: '\\Microsoft\\OneDrive\\OneDrive.exe" /background'
  condition: selection and not 1 of filter_optional_*
falsepositives: [Per-user software that autostarts from AppData]
level: medium
""",
"windows/registry_set/registry_set_win_uac_bypass_ms_settings.yml": """
title: UAC Bypass via ms-settings Shell Open Command Hijack
description: HKCU ms-settings\\Shell\\Open\\command set - fodhelper/computerdefaults UAC bypass.
tags: [attack.privilege-escalation, attack.t1548.002]
logsource: {category: registry_set, product: windows}
detection:
  selection:
    TargetObject|contains: '\\ms-settings\\Shell\\Open\\command'
  condition: selection
falsepositives: [Unlikely]
level: high
""",
"windows/process_access/proc_access_win_lsass_full_access.yml": """
title: Suspicious LSASS Process Access
description: A process opened lsass.exe with rights that allow reading its memory.
tags: [attack.credential-access, attack.t1003.001]
logsource: {category: process_access, product: windows}
detection:
  selection:
    TargetImage|endswith: '\\lsass.exe'
    GrantedAccess: ['0x1FFFFF', '0x1F3FFF', '0x1010', '0x1410', '0x143A', '0x1438']
  filter_main_system:
    SourceImage|endswith: ['\\MsMpEng.exe', '\\wininit.exe', '\\csrss.exe', '\\svchost.exe']
  condition: selection and not 1 of filter_main_*
falsepositives: [EDR / AV products (add their paths)]
level: high
""",
"windows/dns_query/dns_query_win_long_base32_label.yml": """
title: DNS Query With a Very Long Base32 Label (DNS Tunnelling)
description: First label of 40+ base32 characters - typical of data encoded into DNS names.
tags: [attack.exfiltration, attack.t1048.003, attack.command-and-control, attack.t1071.004]
logsource: {category: dns_query, product: windows}
detection:
  selection:
    QueryName|re: '^[a-z2-7]{40,}\\.'
  condition: selection
falsepositives: [CDN and anti-virus cloud lookups that hash names into labels]
level: high
""",
"windows/builtin/security/win_security_member_added_privileged_group.yml": """
title: Member Added to a Privileged Domain or Local Group
description: 4728/4732/4756 for Domain Admins, Enterprise Admins or Administrators.
tags: [attack.persistence, attack.privilege-escalation, attack.t1098]
logsource: {product: windows, service: security}
detection:
  selection:
    EventID: [4728, 4732, 4756]
    TargetUserName: ['Domain Admins', 'Enterprise Admins', 'Administrators', 'Schema Admins']
  condition: selection
falsepositives: [Approved changes - correlate with the change ticket]
level: high
""",
"windows/builtin/security/win_security_audit_log_cleared.yml": """
title: Security Audit Log Cleared
description: Event 1102 - the Security event log was cleared.
tags: [attack.defense-impairment, attack.t1685.005]
logsource: {product: windows, service: security}
detection:
  selection:
    EventID: 1102
  condition: selection
falsepositives: [Rare, approved maintenance]
level: high
""",
"windows/builtin/system/win_system_psexec_service_install.yml": """
title: PsExec Service Installed
description: Service Control Manager event 7045 for PSEXESVC. Fires for admins too - triage by source host and account.
tags: [attack.execution, attack.t1569.002, attack.lateral-movement, attack.t1021.002]
logsource: {product: windows, service: system}
detection:
  selection:
    EventID: 7045
    ServiceName: 'PSEXESVC'
  condition: selection
falsepositives: [IT administrators using Sysinternals PsExec]
level: medium
""",
"web/webserver_webshell_command_param.yml": """
title: Webshell Command Passed in URL Parameter
description: Requests to a PHP file with an OS command in the c= parameter.
tags: [attack.persistence, attack.t1505.003]
logsource: {category: webserver}
detection:
  selection:
    cs-uri-query|re: '(^|&)c=(id|uname|cat|ls|wget|curl|whoami|ps|netstat|chmod|crontab)'
  condition: selection
falsepositives: [Applications that genuinely use a c= parameter (check the values)]
level: high
""",
"web/webserver_nikto_scanner.yml": """
title: Nikto Web Vulnerability Scanner
description: Nikto's default user-agent hitting the web server.
tags: [attack.reconnaissance, attack.t1595.002]
logsource: {category: webserver}
detection:
  selection:
    c-useragent|contains: 'Nikto'
  condition: selection
falsepositives: [Your own authorised scans]
level: low
""",
"linux/lnx_sshd_failed_password.yml": """
title: SSH Failed Password
description: sshd authentication failure (building block for the brute-force correlation).
tags: [attack.credential-access, attack.t1110.001]
logsource: {product: linux, service: sshd}
detection:
  keywords: ['Failed password']
  condition: keywords
falsepositives: [Users mistyping passwords]
level: low
""",
"linux/lnx_sshd_bruteforce_correlation.yml": """
title: SSH Brute Force (20+ failures from one source in 5 minutes)
description: Sigma correlation rule counting SSH failures per source IP.
correlation:
  type: event_count
  rules: [ssh_failed_password]
  group-by: [src]
  timespan: 5m
  condition:
    gte: 20
tags: [attack.credential-access, attack.t1110.001]
level: high
""",
}

for rel, body in RULES.items():
    path = ROOT / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    rid = uuid.uuid5(NS, rel)
    lines = body.strip().splitlines()
    title = lines[0]
    rest = "\n".join(lines[1:])
    name_line = "name: ssh_failed_password\n" if rel.endswith("lnx_sshd_failed_password.yml") else ""
    status = "" if "correlation:" in body else "status: test\n"
    text = (f"{title}\nid: {rid}\n{name_line}{status}{rest}\n"
            f"author: SOC Lab\ndate: {DATE}\n"
            f"references:\n  - https://attack.mitre.org/\n")
    path.write_text(text, encoding="utf-8", newline="\n")
print(len(RULES), "rules")
