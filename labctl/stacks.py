"""Start/stop the Docker stacks and report their health."""
from __future__ import annotations

import json
import subprocess

from . import STACKS

COMPOSE = {
    "splunk": STACKS / "splunk" / "compose.yml",
    "kusto": STACKS / "kusto" / "compose.yml",
    "wazuh": STACKS / "wazuh" / "compose.yml",
    "rita": STACKS / "rita" / "compose.yml",
    "ai": STACKS / "ai" / "compose.yml",
    "soar": STACKS / "soar" / "compose.yml",
}
# rough steady-state memory, used to warn before you overload a 16 GB laptop
MEMORY_GB = {"splunk": 2.5, "kusto": 2.0, "wazuh": 4.0, "rita": 0.7, "ai": 1.0, "soar": 0.2}
URLS = {
    "splunk": "Splunk Web      http://localhost:8000   (admin / SocLab!2026)",
    "kusto": "Kusto (KQL)     http://localhost:8080   (query it in the console at http://localhost:5000/kql)",
    "wazuh": "Wazuh dashboard https://localhost:8443  (admin / SecretPassword)",
    "rita": "RITA            lab rita view   (terminal UI)",
    "ai": "Ollama (AI)     http://localhost:11434   (lab ai kql \"...\")",
    "soar": "SOAR + KQL      http://localhost:5000    (cases, playbooks, Logs/KQL console)",
}


def compose(stack: str, *args: str, check: bool = True, capture: bool = False) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", "compose", "-f", str(COMPOSE[stack]), *args], check=check, text=True,
                          capture_output=capture)


def running() -> dict[str, str]:
    r = subprocess.run(["docker", "ps", "--filter", "name=soclab-", "--format", "{{json .}}"], text=True,
                       capture_output=True, check=False)
    out = {}
    for line in r.stdout.splitlines():
        d = json.loads(line)
        out[d["Names"]] = d["Status"]
    return out


def stack_running(stack: str) -> bool:
    names = running()
    prefix = {"rita": "soclab-clickhouse", "ai": "soclab-ollama"}.get(stack, f"soclab-{stack}")
    return any(n.startswith(prefix) for n in names)


def up(stack: str) -> None:
    if stack == "wazuh":
        from .wazuh import ensure_certs
        ensure_certs()
    others = [s for s in COMPOSE if s != stack and stack_running(s)]
    load = sum(MEMORY_GB[s] for s in others) + MEMORY_GB[stack]
    if load > 8.5:
        print(f"! Warning: {', '.join(others)} already running; adding {stack} needs ~{load:.0f} GB of the 10 GB "
              f"Docker has. Consider `lab down {' '.join(others)}` first.")
    if stack == "rita":
        compose(stack, "up", "-d", "--wait", "clickhouse")
    elif stack == "soar":
        compose(stack, "up", "-d", "--build")
    else:
        compose(stack, "up", "-d")
    print(f"{stack} started. {URLS[stack]}")


def down(stack: str, wipe: bool = False) -> None:
    args = ["down"] + (["-v"] if wipe else [])
    compose(stack, *args)


def status() -> None:
    names = running()
    if not names:
        print("No lab containers running. Start one with e.g. `lab start splunk`.")
        return
    for n, s in sorted(names.items()):
        print(f"  {n:<32} {s}")
    print()
    for stack, line in URLS.items():
        if stack_running(stack):
            print("  " + line)
