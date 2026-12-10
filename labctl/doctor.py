"""`lab doctor`: check the machine is ready for the lab and explain how to fix what isn't."""
from __future__ import annotations

import json
import shutil
import socket
import subprocess

from . import OUT

IMAGES = {
    "splunk/splunk:10.6.2": "Splunk",
    "mcr.microsoft.com/azuredataexplorer/kustainer-linux:latest": "Kusto emulator (KQL)",
    "zeek/zeek:8.0": "Zeek",
    "jasonish/suricata:8.0.8": "Suricata",
    "ghcr.io/activecm/rita:v5.1.2": "RITA",
    "clickhouse/clickhouse-server:24.1.6": "ClickHouse (RITA)",
    "wazuh/wazuh-manager:4.14.11": "Wazuh manager",
    "wazuh/wazuh-indexer:4.14.11": "Wazuh indexer",
    "wazuh/wazuh-dashboard:4.14.11": "Wazuh dashboard",
}
PORTS = {8000: "Splunk Web", 8089: "Splunk REST", 8088: "Splunk HEC", 8080: "Kusto", 8443: "Wazuh dashboard",
         55000: "Wazuh API", 5000: "SOAR / lab console", 11434: "Ollama (AI)"}


def ok(msg):
    print(f"  [ OK ] {msg}")


def bad(msg, fix):
    print(f"  [FAIL] {msg}\n         fix: {fix}")


def warn(msg):
    print(f"  [WARN] {msg}")


def run() -> int:
    failures = 0
    print("Docker")
    if not shutil.which("docker"):
        bad("docker CLI not found", "install Docker Desktop: https://www.docker.com/products/docker-desktop/")
        return 1
    r = subprocess.run(["docker", "info", "--format", "{{json .}}"], capture_output=True, text=True)
    if r.returncode != 0:
        bad("Docker engine not running", "start Docker Desktop and wait for 'Engine running'. If it never starts on "
            "Windows, the hypervisor may be off: admin terminal -> bcdedit /set \"{current}\" hypervisorlaunchtype auto, "
            "then reboot (see docs/setup-windows.md)")
        return 1
    info = json.loads(r.stdout)
    mem = info.get("MemTotal", 0) / 1024 ** 3
    ok(f"engine {info.get('ServerVersion')} - {info.get('NCPU')} CPUs, {mem:.1f} GB RAM")
    if mem < 7.5:
        warn("Docker has < 8 GB RAM: run one stack at a time (Splunk OR Kusto OR Wazuh). "
             "Raise it in %USERPROFILE%\\.wslconfig (memory=10GB).")
    r = subprocess.run(["docker", "run", "--rm", "alpine:latest", "sysctl", "-n", "vm.max_map_count"],
                       capture_output=True, text=True)
    mmc = int(r.stdout.strip() or 0) if r.returncode == 0 else 0
    if mmc >= 262144:
        ok(f"vm.max_map_count = {mmc} (Wazuh indexer OK)")
    else:
        warn(f"vm.max_map_count = {mmc}: the Wazuh indexer needs 262144. Add "
             "'kernelCommandLine = sysctl.vm.max_map_count=262144' under [wsl2] in .wslconfig, then `wsl --shutdown`.")

    print("Images")
    have = set(subprocess.run(["docker", "images", "--format", "{{.Repository}}:{{.Tag}}"], capture_output=True,
                              text=True).stdout.split())
    for img, name in IMAGES.items():
        if img in have:
            ok(name)
        else:
            warn(f"{name} image not pulled yet ({img}) - it downloads automatically on first start")

    print("Ports (free or used by the lab)")
    from .stacks import running
    lab_up = running()
    for port, what in PORTS.items():
        s = socket.socket()
        s.settimeout(0.3)
        busy = s.connect_ex(("127.0.0.1", port)) == 0
        s.close()
        if busy and not lab_up and port not in (5000, 11434):
            warn(f"port {port} ({what}) is in use by another program")
        else:
            ok(f"{port} {what}{' (in use)' if busy else ''}")

    print("Lab data")
    if (OUT / "scenario.json").exists():
        ok("scenario generated")
    else:
        warn("no scenario yet - run `lab generate`")
    if (OUT / "network" / "summary.json").exists():
        ok("network sensors ran (Zeek/Suricata)")
    else:
        warn("network sensor output missing - run `lab network`")
    print("\nAll good." if not failures else f"\n{failures} problem(s) found.")
    return 1 if failures else 0
