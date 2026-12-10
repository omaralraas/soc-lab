# Scenario briefing (no spoilers)

You've just joined the SOC of **Meridian Freight**, a mid-sized logistics company with its office in
London. All logs are in **UTC** (London is on UTC in December). Your shift starts the morning
after the "incident day". The SIEMs, EDR and network sensors have recorded everything from
00:00 to 24:00 UTC yesterday. Several alerts fired, and nobody has looked at them yet.

## Network

| Host | IP | Role | Primary user |
|---|---|---|---|
| DC01 | 10.10.10.10 | Domain controller + internal DNS | - |
| SRV-FILE-01 | 10.10.10.20 | File server (Finance share) | - |
| WS-FIN-07 | 10.10.20.57 | Workstation | j.harlow (Accounts Payable) |
| WS-FIN-02 | 10.10.20.52 | Workstation | p.nakamura (Finance) |
| WS-FIN-04 | 10.10.20.54 | Workstation | d.whitfield (Finance Manager) |
| WS-HR-03 | 10.10.20.33 | Workstation | a.okafor (HR) |
| WS-SALES-11 | 10.10.20.71 | Workstation | t.brennan (Sales) |
| WS-IT-01 | 10.10.20.11 | Admin workstation | m.reyes (Systems Administrator) |
| WEB-01 | 10.10.30.5 | Public web server (Ubuntu, nginx) | - |

* Domain: `meridian.local` (NetBIOS `MERIDIAN`); email: `@meridianfreight.com` (Microsoft 365, Entra ID)
* Office internet egress: `192.0.2.10`
* Endpoint telemetry: Sysmon + Windows Security auditing (to Splunk) and Microsoft Defender for
  Endpoint (to Sentinel / Defender XDR)
* A network sensor (Zeek + Suricata) watches internet and core traffic
* Wazuh collects the Linux and Windows logs as a second opinion

## Normal business you'll see

Office apps, browsers, Teams and Outlook syncing all day. An SCCM agent runs a PowerShell health
check every hour. IT (m.reyes) administers machines with RDP, PsExec, SSH and scripts. The public
website gets visitors and the occasional scanner.

## Your job

Triage the alerts, find out what really happened, scope each incident (hosts, users, accounts,
data), contain it, and write it up. The exercises walk you through it tool by tool. The capstone
(exercise 15) asks for the full incident report.

Want to cheat? `lab facts` prints the ground truth. Try not to.
