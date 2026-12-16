# SOC Lab: Meridian Freight

[![CI](https://github.com/omaralraas/soc-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/omaralraas/soc-lab/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

![20-second demo of the lab](docs/media/demo.gif)

*The 20-second demo. With sound: [docs/media/demo.mp4](docs/media/demo.mp4) (click **Download raw file**).*

A free, local, hands-on lab for **SOC alert triage, threat hunting, detection engineering and
incident response**. One realistic day at a fictional freight company hides three intrusions.
You investigate them with the same tools real SOCs use:

| Area | Tools in this lab |
|---|---|
| SIEM / query languages | **Splunk** (SPL), **Microsoft Sentinel + Defender XDR** tables in a local **Kusto** engine (KQL) |
| Endpoint & host | **Sysmon** and Windows Security events, Defender XDR `Device*` tables, **Wazuh** (HIDS, FIM, active response, live agent) |
| Network | **Zeek**, **Suricata** (lab rules + ET Open), **RITA** (beacon hunting) on a real pcap |
| Detection engineering | **Sigma** → SPL + KQL, **YARA**, Suricata/Zeek/Wazuh rules, **MITRE ATT&CK** v20 coverage + Navigator layers |
| Response | a **custom SOAR** (YAML playbooks, cases, approvals), Sentinel-style analytics rules → incidents |
| AI | **AI-assisted SPL/KQL**, translation, triage and playbook drafts, validated against the real engines (free local model or Claude) |
| Engineering | **git**, **pytest** detection tests, **GitHub Actions** CI (detection-as-code) |

Everything runs on your PC in Docker. No cloud account is needed. Sentinel and Defender XDR are
cloud-only products, so the lab loads their **real table schemas** into Microsoft's own Kusto
engine (the Azure Data Explorer emulator). The KQL you write here runs unchanged in a real
workspace; see [docs/sentinel-cloud-optional.md](docs/sentinel-cloud-optional.md) for the free-trial route.

---

## Quick start (Windows)

**You need:** Windows 11 (Home is fine), 16 GB RAM, about 25 GB free disk space, and
**Docker Desktop**, **Git** and **Python 3.11+**. No prior SOC experience: lesson 00 starts from zero.

1. Install the tools, if you don't have them yet (then restart the PC once, for Docker Desktop):

   ```powershell
   winget install -e --id Docker.DockerDesktop
   winget install -e --id Git.Git
   winget install -e --id Python.Python.3.12
   ```

2. Give Docker enough memory: create `$HOME\.wslconfig` as shown in
   [docs/setup-windows.md](docs/setup-windows.md#2-give-docker-enough-memory-userprofilewslconfig),
   then open Docker Desktop and wait for **Engine running**.

3. Download the lab and start lesson 00, in PowerShell:

   ```powershell
   cd $HOME
   git clone https://github.com/omaralraas/soc-lab.git
   cd soc-lab
   .\lab doctor              # checks Docker, memory, ports and images (the first run creates .venv)
   .\lab lesson start 00     # starts exactly what lesson 00 needs (~5-15 min the first time: image downloads)
   ```

4. Open [lessons/00-setup-and-tour.md](lessons/00-setup-and-tour.md) and follow it.

On **Linux**, see [docs/setup-linux.md](docs/setup-linux.md). If `.\lab doctor` reports a problem, it
also says how to fix it; [docs/troubleshooting.md](docs/troubleshooting.md) covers the rest.

### One command in, one command out

Every lesson starts and ends the same way:

```powershell
.\lab lesson start 03     # stops services this lesson doesn't use, creates its data, starts what it needs
#   ... do the lesson ...
.\lab lesson stop 03      # stops them, resets lesson state (SOAR cases, live-attack containers), frees memory
```

* `.\lab lesson list` shows every lesson and the services it starts.
* `.\lab lesson stop 03 --wipe` also deletes the stored data, so the next start rebuilds everything from scratch.
* `.\lab lesson stop` (no number) stops every lab service.

On Linux/macOS/WSL use `./lab` instead of `.\lab`.

### Memory, and running stacks by hand

The lab is built for a 16 GB PC with 10 GB given to Docker. `lab lesson start` runs only what a lesson
needs, so you rarely need these. To manage a stack yourself:

| Stack | RAM | Start | Stop |
|---|---|---|---|
| Splunk | ~2.5 GB | `.\lab start splunk` | `.\lab down splunk` |
| Sentinel / Defender (KQL) | ~2 GB | `.\lab start sentinel` | `.\lab down kusto` |
| Wazuh | ~4 GB | `.\lab start wazuh` | `.\lab down wazuh` |
| RITA | ~0.7 GB | `.\lab rita` | `.\lab down rita` |
| AI (Ollama, GPU) | ~0.2 GB idle, more while answering | `.\lab start ai` | `.\lab down ai` |
| SOAR + KQL console | ~0.1 GB | `.\lab up soar` | `.\lab down soar` |

`.\lab status` shows what is running. Stopping a stack keeps its data, so `up`/`start` brings it back as it was.

### Logins

| What | URL | User / password |
|---|---|---|
| Splunk | http://localhost:8000 | `admin` / `SocLab!2026` |
| SOAR + KQL "Logs" console | http://localhost:5000 (container `soclab-soar`, always on) | none |
| Wazuh dashboard | https://localhost:8443 (self-signed certificate warning is expected) | `admin` / `SecretPassword` |
| Kusto engine (KQL API) | http://localhost:8080 (database `SOCLab`) | none |
| Wazuh API | https://localhost:55000 | `wazuh-wui` / `MyS3cr37P450r.*-` |

These are lab-only defaults, bound to `127.0.0.1`. Don't reuse them anywhere real.

---

## Curriculum

Work through these in order. Each lesson is a guided walkthrough written for someone who knows only the
basics. Every step explains **the idea**, **what we're going to do**, shows the exact command with the **real
output** from your lab, explains **what just happened**, breaks the command down **piece by piece**, and
says **how it leads to the next step**. Each lesson ends with a few practice challenges (answers hidden
until you click). Every query in the lessons is tested against the engines. Plan for roughly 40–60 hours.

| # | Module | Main tools |
|---|---|---|
| 00 | [Setup and lab tour](lessons/00-setup-and-tour.md) | lab CLI, Docker |
| 01 | [Git and GitHub](lessons/01-git-and-github.md) | git, GitHub |
| 02 | [Windows telemetry and Sysmon](lessons/02-windows-telemetry-sysmon.md) | Sysmon, Windows events |
| 03 | [Splunk SPL triage](lessons/03-splunk-spl-triage.md) | Splunk, SPL |
| 04 | [KQL for Sentinel and Defender XDR](lessons/04-kql-sentinel-defender.md) | KQL |
| 05 | [Zeek network forensics](lessons/05-zeek-network-forensics.md) | Zeek |
| 06 | [Suricata IDS](lessons/06-suricata-ids.md) | Suricata |
| 07 | [RITA beacon hunting](lessons/07-rita-beacon-hunting.md) | RITA |
| 08 | [Wazuh HIDS (+ live attack)](lessons/08-wazuh-hids.md) | Wazuh |
| 09 | [Sigma detection engineering](lessons/09-sigma-detection-engineering.md) | Sigma, SPL, KQL |
| 10 | [YARA](lessons/10-yara.md) | YARA |
| 11 | [MITRE ATT&CK mapping](lessons/11-mitre-attack.md) | ATT&CK Navigator |
| 12 | [SOAR playbooks](lessons/12-soar-playbooks.md) | custom SOAR |
| 13 | [AI-assisted SPL/KQL](lessons/13-ai-assisted-spl-kql.md) | Ollama / Claude |
| 14 | [Detection-as-code, pytest and CI](lessons/14-detection-as-code-pytest-ci.md) | pytest, GitHub Actions |
| 15 | [Capstone: incident response report](lessons/15-capstone-incident-response.md) | everything |

Cheat sheets: [SPL](docs/cheatsheets/spl.md) · [KQL](docs/cheatsheets/kql.md) ·
[SPL ↔ KQL](docs/cheatsheets/spl-vs-kql.md) · [Windows / Sysmon event IDs](docs/cheatsheets/windows-sysmon-events.md) ·
[Zeek / Suricata / RITA](docs/cheatsheets/network.md) · [Wazuh](docs/cheatsheets/wazuh.md).
Templates: [incident report](docs/templates/incident-report.md) · [triage checklist](docs/templates/triage-checklist.md).

---

## How it fits together

```mermaid
flowchart LR
  G[lab generate<br/>scenario day] --> W[Sysmon / Windows / Linux / web / cloud logs]
  G --> P[lab.pcap]
  P --> Z[Zeek] & S[Suricata]
  Z --> R[RITA]
  W & Z & S --> SPL[(Splunk)]
  W & Z & S --> K[(Kusto: Sentinel +<br/>Defender XDR tables)]
  W --> WZ[(Wazuh replay)]
  L[live web01 + attackers] --> WZ
  SIG[Sigma rules] -->|pySigma| SPL & K
  SPL -->|alert webhooks| SOAR[SOAR + playbooks]
  K -->|lab sentinel analytics| SOAR
  WZ -->|integration| SOAR
  AI[AI assistant] -.validated queries.-> SPL & K
```

* **One incident, every log source.** `lab generate` builds one canonical event list and
  writes it as Sysmon JSON, Windows Security events, Defender XDR and Sentinel tables, Linux
  syslog, nginx logs, email and Entra ID sign-ins, plus a real **pcap** that Zeek and Suricata
  parse. A detection that fires in Splunk should fire in KQL and Wazuh too, and the tests check that it does.
* **Ground truth** lives in `data/out/scenario.json` (`lab facts`, which is full of spoilers).
* Attacker IPs come from the RFC 5737 documentation ranges and attacker domains use `.test`.
  Nothing in the lab touches a real system. The "malware" samples are harmless look-alikes,
  stored XOR + base64 encoded so Windows Defender leaves them alone.
* Containment actions in the SOAR are **simulated**. They log the exact API call a real SOAR would make.

More detail: [docs/architecture.md](docs/architecture.md) · scenario briefing (no spoilers):
[docs/scenario-briefing.md](docs/scenario-briefing.md).

---

## The `lab` command

```text
lab doctor                      check Docker / memory / ports / images
lab generate                    (re)build the incident day         lab facts         ground truth (spoilers)
lab network                     Zeek + Suricata (+ ET Open) + RITA on the pcap
lab start splunk|sentinel|wazuh|rita|ai    start a stack and load the data
lab up / down <stack> [--wipe]  start/stop containers only         lab status        what's running + URLs
lab load splunk|kusto|wazuh [--force]      reload data
lab spl "<search>"              run SPL from the terminal           lab kql "<query>" run KQL from the terminal
lab up soar / lab soar          SOAR + KQL console on :5000 (container / or in this terminal)
lab alerts splunk|sentinel      fire SIEM alerts into the SOAR      lab sentinel      run Sentinel analytics rules
lab sigma check|convert|test    Sigma lint / convert to SPL+KQL / test hit counts on both engines
lab yara [path]                 YARA self-test on the samples, or scan a folder
lab samples list|extract        the malware-like samples
lab wazuh replay|logtest|rules|attack      replay logs, test rules, sync rules, LIVE attack lab
lab rita [view]                 RITA results / interactive TUI
lab attack                      MITRE ATT&CK Navigator layers + coverage matrix (docs/attack/)
lab ai "kql: <what you want>"    AI query helper (say kql: or spl: every time): writes + checks the query, copies it
lab ai chat                     same, as a conversation; every line starts with kql: or spl:
lab ai explain|translate|triage|playbook "<text>"   explain a query, SPL<->KQL, triage notes, draft a playbook
```

## Repository layout

```text
labctl/          the lab CLI and scenario generator (labctl/scenario/*)
soar/            SOAR engine, playbooks (soar/playbooks/*.yml), web console
ai/              AI assistant (grounding, validation, repair hints)
detections/      sigma/  suricata/  zeek/  wazuh/  yara/  sentinel/  generated/ (SPL+KQL from Sigma)
stacks/          docker compose + config per stack (splunk, kusto, wazuh, rita, network, ai)
lessons/         the curriculum: 16 guided, beginner-friendly walkthroughs
tests/           pytest: unit + engine-backed detection tests (expectations.yml)
docs/            setup, architecture, cheat sheets, templates, ATT&CK coverage
data/out/        generated data (git-ignored; rebuild with lab generate)
```

## Tests and CI

```powershell
.venv\Scripts\python -m pytest                 # everything; engine tests auto-skip when a stack is down
.venv\Scripts\python -m pytest -m kusto        # only the KQL engine tests (stack must be up)
```

`tests/expectations.yml` pins how many events each detection must find on the scenario.
`.github/workflows/ci.yml` runs lint, Sigma, YARA and unit tests on every push. It also runs the
detections against real Zeek, Suricata and Kusto engines (Splunk on `main`), and
`wazuh.yml` tests the Wazuh rules. To run CI on your own changes, publish your copy to your own
GitHub repo ([lesson 14](lessons/14-detection-as-code-pytest-ci.md)).

## When something breaks

Start with `.\lab doctor`, then see [docs/troubleshooting.md](docs/troubleshooting.md).

## License and third-party software

The lab's own code, lessons, rules and data generator are under the [MIT License](LICENSE).

The lab downloads and runs other projects in Docker: Splunk Enterprise, Microsoft's Kusto emulator,
Wazuh, Zeek, Suricata with the ET Open rules, RITA with ClickHouse, and optionally Ollama with an open
model. Each one keeps its own license, and running it means accepting that license (Splunk's and the
Kusto emulator's are accepted in their compose files). The Wazuh configuration in `stacks/wazuh/` is
adapted from the official `wazuh-docker` project.

Everything in the scenario is fictional: Meridian Freight, its people, hosts, domains and IP addresses
(RFC 5737 documentation ranges, `.test` domains). The "malware" samples are harmless look-alikes.
