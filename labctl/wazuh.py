"""Wazuh helpers: certificates, readiness, scenario replay, rule testing, live attack."""
from __future__ import annotations

import json
import subprocess
import time
from pathlib import Path

import requests
import urllib3

from . import DETECTIONS, OUT, STACKS

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

WZ = STACKS / "wazuh"
CERTS = WZ / "config" / "wazuh_indexer_ssl_certs"
LIVE = OUT / "wazuh-live"
MANAGER = "soclab-wazuh-manager"
API = "https://localhost:55000"
API_AUTH = ("wazuh-wui", "MyS3cr37P450r.*-")
INDEXER_AUTH = ("admin", "SecretPassword")


def ensure_certs() -> None:
    """First start: create the replay folder and generate the TLS certificates once."""
    LIVE.mkdir(parents=True, exist_ok=True)
    for name in ("auth.log", "nginx-access.log", "windows-eventchannel.json"):
        (LIVE / name).touch()
    if (CERTS / "root-ca.pem").exists():
        return
    CERTS.mkdir(parents=True, exist_ok=True)
    print("Generating Wazuh TLS certificates (first start only)...")
    subprocess.run(["docker", "run", "--rm", "-e", "CERT_TOOL_VERSION=4.14", "-v", f"{CERTS}:/certificates/",
                    "-v", f"{WZ / 'config' / 'certs.yml'}:/config/certs.yml", "wazuh/wazuh-certs-generator:0.0.5"],
                   check=True)


def manager_running() -> bool:
    r = subprocess.run(["docker", "ps", "--filter", f"name={MANAGER}", "--format", "{{.Status}}"],
                       capture_output=True, text=True)
    return r.stdout.startswith("Up")


def api_token() -> str:
    r = requests.post(f"{API}/security/user/authenticate?raw=true", auth=API_AUTH, verify=False, timeout=10)
    r.raise_for_status()
    return r.text


def wait_ready(timeout: int = 600) -> None:
    print("Waiting for the Wazuh manager API and indexer (2-4 minutes on first start)...")
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            api_token()
            r = requests.get("https://localhost:8443/app/login", verify=False, timeout=5)
            if r.status_code < 500:
                print("Wazuh is ready: https://localhost:8443  (admin / SecretPassword)")
                return
        except requests.RequestException:
            pass
        time.sleep(10)
    raise SystemExit("Wazuh did not become ready. Check: docker logs soclab-wazuh-manager / soclab-wazuh-indexer")


def replay(rate: int = 400) -> dict:
    """Append the scenario's logs to the files the manager watches (truncates first)."""
    src = OUT / "wazuh"
    if not src.exists():
        raise SystemExit("No scenario data - run `lab generate` first.")
    ensure_certs()
    counts = {}
    for name in ("auth.log", "nginx-access.log", "windows-eventchannel.json"):
        lines = (src / name).read_text(encoding="utf-8").splitlines()
        target = LIVE / name
        target.write_text("", encoding="utf-8")
        time.sleep(1.5)  # let logcollector notice the truncation
        with target.open("a", encoding="utf-8", newline="\n") as f:
            for i in range(0, len(lines), rate):
                f.write("\n".join(lines[i:i + rate]) + "\n")
                f.flush()
                time.sleep(1)
        counts[name] = len(lines)
        print(f"  replayed {len(lines):>6} lines -> {name}")
    print("Alerts appear in the dashboard (Threat Hunting / Discover, index wazuh-alerts-*) within ~30 s.")
    return counts


def logtest(lines: list[str], location: str = "/var/log/lab/auth.log", log_format: str = "syslog") -> list[dict]:
    """Run log lines through the manager's analysis engine via the API (PUT /logtest)."""
    tok = api_token()
    h = {"Authorization": f"Bearer {tok}"}
    out, session = [], None
    for line in lines:
        body = {"event": line, "log_format": log_format, "location": location}
        if session:
            body["token"] = session
        r = requests.put(f"{API}/logtest", json=body, headers=h, verify=False, timeout=30)
        r.raise_for_status()
        data = r.json()["data"]
        session = data.get("token", session)
        out.append(data["output"])
    return out


def logtest_file(path: str | None) -> None:
    p = Path(path) if path else OUT / "wazuh" / "auth.log"
    fmt = "json" if p.suffix == ".json" else ("apache" if "nginx" in p.name else "syslog")
    lines = p.read_text(encoding="utf-8").splitlines()[:200]
    for line, res in zip(lines, logtest(lines, location=f"/var/log/lab/{p.name}", log_format=fmt), strict=True):
        rule = res.get("rule", {})
        if rule.get("level", 0) >= 5:
            print(f"[{rule.get('level'):>2}] {rule.get('id'):>6} {rule.get('description')}\n      {line[:150]}")


SYNC = [  # (mounted copy, live path) - the image only copies /wazuh-config-mount on the FIRST start
    ("/wazuh-config-mount/etc/rules/local_rules.xml", "/var/ossec/etc/rules/local_rules.xml"),
    ("/wazuh-config-mount/etc/decoders/local_decoder.xml", "/var/ossec/etc/decoders/local_decoder.xml"),
    ("/wazuh-config-mount/etc/ossec.conf", "/var/ossec/etc/ossec.conf"),
    ("/wazuh-config-mount/integrations/custom-soclab-soar", "/var/ossec/integrations/custom-soclab-soar"),
    ("/wazuh-config-mount/integrations/custom-soclab-soar.py", "/var/ossec/integrations/custom-soclab-soar.py"),
]


def sync_rules() -> None:
    """Push edited detections/wazuh/*.xml, ossec.conf and the integration into the running manager.

    `docker restart` is NOT enough: the image copies /wazuh-config-mount into /var/ossec only on the
    first start of a fresh volume, so later edits would be silently ignored.
    """
    cmds = []
    for src, dst in SYNC:
        owner = "root:wazuh" if "integrations" in dst else "wazuh:wazuh"
        mode = "750" if "integrations" in dst else "660"
        cmds.append(f"cp {src} {dst} && chown {owner} {dst} && chmod {mode} {dst}")
    script = " && ".join(cmds) + " && /var/ossec/bin/wazuh-analysisd -t && /var/ossec/bin/wazuh-control restart"
    r = subprocess.run(["docker", "exec", MANAGER, "sh", "-c", script], capture_output=True, text=True)
    if r.returncode != 0:
        raise SystemExit("Rule sync failed (nothing restarted if the config test failed):\n" + (r.stderr or r.stdout)[-2000:])
    print("Rules, decoders, ossec.conf and the SOAR integration synced; Wazuh manager restarted.")


def alerts(query: dict, size: int = 100) -> list[dict]:
    r = requests.post("https://localhost:9200/wazuh-alerts-*/_search", auth=INDEXER_AUTH, verify=False, timeout=30,
                      json={"size": size, "query": query, "sort": [{"timestamp": "desc"}]})
    if r.status_code == 404:
        return []
    r.raise_for_status()
    return [h["_source"] for h in r.json()["hits"]["hits"]]


def live_attack() -> None:
    from .wazuh_live import run
    run()


_ = (json, DETECTIONS)
