# Windows and Sysmon event IDs worth knowing

## Sysmon (Microsoft-Windows-Sysmon/Operational)
| ID | Event | Use it to find |
|---|---|---|
| 1 | Process create (with command line, hashes, parent) | execution chains, LOLBins, encoded PowerShell |
| 3 | Network connection | C2, lateral movement (445/3389/5985), beacons |
| 7 | Image loaded | DLL side-loading (noisy, often filtered) |
| 8 | CreateRemoteThread | process injection |
| 10 | Process access | LSASS credential theft (`GrantedAccess` 0x1FFFFF / 0x1010) |
| 11 | File create | dropped payloads, dumps, archives |
| 12/13/14 | Registry create-delete / value set / rename | Run keys, UAC bypass hijacks |
| 15 | File stream created | Mark-of-the-Web (`Zone.Identifier`) |
| 22 | DNS query | C2 domains, DNS tunnelling |
| 23/26 | File delete (archived / logged) | clean-up |
| 25 | Process tampering | hollowing |

## Windows Security log
| ID | Event | Notes |
|---|---|---|
| 4624 / 4625 | Logon success / failure | `LogonType`: 2 interactive, 3 network, 7 unlock, 10 RDP, 11 cached |
| 4648 | Logon with explicit credentials | `runas`, PsExec `-u -p` |
| 4672 | Special privileges assigned | admin logons |
| 4688 | Process created | with command-line auditing on |
| 4698 | Scheduled task created | persistence |
| 4720 | User account created | backdoor accounts |
| 4728 / 4732 / 4756 | Member added to global / local / universal group | Domain Admins changes |
| 4740 | Account locked out | brute force |
| 4768 / 4769 / 4771 | Kerberos TGT / service ticket / pre-auth failed | Kerberoasting, spraying |
| 4776 | NTLM credential validation | NTLM spraying on DCs |
| 5140 / 5145 | Network share accessed / checked | `ADMIN$`, `C$` = remote admin |
| 1102 | Audit log cleared | always investigate |

## System and Defender
| Channel / ID | Event |
|---|---|
| System 7045 | Service installed (PsExec: `PSEXESVC`) |
| System 7036 | Service state change |
| Defender 1116 / 1117 | Malware detected / action taken |
| Defender 5001 | Real-time protection disabled |
| Defender 5007 | Configuration changed (e.g. exclusions) |
