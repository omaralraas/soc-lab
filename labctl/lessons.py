"""`lab lesson start|stop|list`: run exactly what one lesson needs, then clean up after it.

start NN   stops lab services this lesson doesn't use (frees memory), creates the data it relies on
           (scenario logs, Zeek/Suricata output, SIEM loads, RITA results, Wazuh alerts, Sentinel
           incidents, an empty SOAR queue, the AI model) and starts only the services it needs.
stop NN    stops this lesson's services, resets lesson state (SOAR cases, simulated block lists,
           live-attack containers) and hands the memory back to Windows. Data is kept, so the next
           start is quick. With --wipe the stored data goes too and the next start rebuilds it.
stop       (no number) the same for every lab service.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import time
from pathlib import Path

from . import OUT, ROOT

LESSONS = ROOT / "lessons"
ORDER = ["splunk", "kusto", "wazuh", "rita", "ai", "soar"]

# services a lesson needs beyond what its own queries imply (```spl -> splunk, ```kql -> kusto)
EXTRA: dict[str, set[str]] = {
    "00": {"splunk", "kusto", "soar"},
    "01": {"splunk", "kusto"},            # runs the detection tests
    "04": {"soar"},                       # the KQL console lives in the SOAR web app
    "07": {"rita"},
    "08": {"wazuh", "soar"},              # Wazuh -> SOAR integration
    "09": {"splunk", "kusto"},            # lab sigma test
    "12": {"splunk", "kusto", "soar"},    # alerts come from Splunk and Sentinel
    "13": {"soar"},                       # Ask AI box in the KQL console (+ the local model, see uses_local_ai)
    "14": {"splunk", "kusto"},            # pytest engine tests
    "15": {"splunk", "kusto", "wazuh", "soar"},
}
# preparation beyond "start the service and load its data"
PREP: dict[str, list[str]] = {
    "04": ["sentinel_incidents"],
    "11": ["sentinel_incidents"],         # SecurityAlert counts per provider
    "12": ["soar_reset"],
    "13": ["soar_reset"],
    "15": ["sentinel_incidents", "soar_reset"],
}
URLS = {
    "splunk": "Splunk          http://localhost:8000   (admin / SocLab!2026, time picker: All time)",
    "kusto": "KQL console     http://localhost:5000/kql   (or .\\lab kql \"...\")",
    "wazuh": "Wazuh           https://localhost:8443  (admin / SecretPassword)",
    "rita": "RITA            data\\out\\network\\rita.csv   or   .\\lab rita view",
    "ai": "AI helper       .\\lab ai \"...\"   or   .\\lab ai chat",
    "soar": "SOAR            http://localhost:5000",
}


def norm(n: str | int) -> str:
    s = str(n).strip()
    if not s.isdigit() or not 0 <= int(s) <= 99:
        raise SystemExit(f"Lesson number must be 00-15, got {n!r}. See: lab lesson list")
    return f"{int(s):02d}"


def lesson_path(nn: str, folder: Path = LESSONS) -> Path | None:
    hits = sorted(folder.glob(f"{nn}-*.md"))
    return hits[0] if hits else None


def title(nn: str, folder: Path = LESSONS) -> str:
    p = lesson_path(nn, folder)
    if not p:
        return "(lesson file not found)"
    first = p.read_text(encoding="utf-8").splitlines()[0]
    return first.lstrip("# ").strip()


def needs(nn: str, folder: Path = LESSONS) -> list[str]:
    """Services for a lesson: from its runnable query blocks plus the EXTRA table."""
    need = set(EXTRA.get(nn, set()))
    p = lesson_path(nn, folder)
    if p:
        text = p.read_text(encoding="utf-8")
        if re.search(r"```spl(?![^\n]*norun)", text):
            need.add("splunk")
        if re.search(r"```kql(?![^\n]*norun)", text):
            need.add("kusto")
    if "kusto" in need:
        need.add("soar")  # the KQL console is part of the SOAR web app
    if nn == "13" and uses_local_ai():
        need.add("ai")
    return [s for s in ORDER if s in need]


def uses_local_ai() -> bool:
    """Lesson 13 runs the free local model unless Claude is chosen (LAB_AI_BACKEND) or signed in."""
    backend = os.environ.get("LAB_AI_BACKEND", "auto").lower()
    if backend in ("ollama", "anthropic"):
        return backend == "ollama"
    from ai.llm import Claude
    return not Claude.has_credentials()


def plan(nn: str, running: set[str], folder: Path = LESSONS) -> dict:
    need = needs(nn, folder)
    return {"lesson": nn, "need": need, "stop": [s for s in ORDER if s in running and s not in need],
            "prep": PREP.get(nn, [])}


# ----------------------------------------------------------------------------- helpers
def _running() -> set[str]:
    from .stacks import COMPOSE, stack_running
    return {s for s in COMPOSE if stack_running(s)}


def _say(msg: str) -> None:
    print(f"  - {msg}", flush=True)


def _wait_http(url: str, what: str, timeout: int = 180) -> None:
    import requests
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            if requests.get(url, timeout=3).ok:
                return
        except requests.RequestException:
            pass
        time.sleep(3)
    raise SystemExit(f"{what} did not come up. Check: .\\lab status")


def _kusto_loaded() -> bool:
    from .engines import Kusto
    try:
        k = Kusto()
        return (k.query("SigninLogs | count")[0]["Count"] > 0
                and k.query("Zeek_Conn_CL | count")[0]["Count"] > 0)
    except Exception:  # noqa: BLE001 - missing database/table means "not loaded"
        return False


def _incidents() -> int:
    from .engines import Kusto
    try:
        return int(Kusto().query("SecurityIncident | count")[0]["Count"])
    except Exception:  # noqa: BLE001
        return 0


def _wazuh_has_lab_alerts() -> bool:
    from .wazuh import alerts
    try:
        return bool(alerts({"term": {"rule.groups": "soclab"}}, size=1))
    except Exception:  # noqa: BLE001
        return False


def _reset_soar_state() -> None:
    import requests
    try:
        requests.post("http://127.0.0.1:5000/api/simulate/reset", timeout=10)
    except requests.RequestException:
        pass
    state = ROOT / "soar" / "state"
    for name in ("soar.db", "containment.json", "blocklist.json", "disabled_users.json", "soar-blocklist.rules"):
        (state / name).unlink(missing_ok=True)


def _remove_live_attack() -> None:
    subprocess.run(["docker", "rm", "-f", "soclab-attacker1", "soclab-attacker2"], capture_output=True)
    live = ROOT / "stacks" / "wazuh" / "live" / "compose.yml"
    subprocess.run(["docker", "compose", "-f", str(live), "down"], capture_output=True)


def _free_memory() -> None:
    """Ask the Docker VM to drop its file cache so WSL can hand the memory back to Windows."""
    subprocess.run(["docker", "run", "--rm", "--privileged", "alpine:latest", "sh", "-c",
                    "sync; echo 3 > /proc/sys/vm/drop_caches"], capture_output=True)


# ----------------------------------------------------------------------------- start / stop
def start(n) -> None:
    from . import loaders
    from .stacks import down, up
    nn = norm(n)
    p = plan(nn, _running())
    print(f"Lesson {nn}: {title(nn)}")
    print(f"Needs: {', '.join(p['need']) or 'nothing running (offline lesson)'}")

    for s in p["stop"]:
        down(s)
        _say(f"stopped {s} (not used in this lesson; its data is kept)")
    if nn != "08":
        _remove_live_attack()

    if not (OUT / "scenario.json").exists():
        _say("creating the scenario logs (lab generate)...")
        from .scenario.generate import generate
        generate(quiet=True)
    if set(p["need"]) & {"splunk", "kusto", "rita"} and not (OUT / "network" / "summary.json").exists():
        _say("running Zeek and Suricata on the network capture (first time ~2 min)...")
        from .network import run_all
        run_all(et_open=True, rita=False)

    for s in p["need"]:
        if s == "rita":
            _say("importing the Zeek logs into RITA (~1 min)...")
            from .network import run_rita
            run_rita()
            continue
        up(s)
        if s == "splunk":
            from .engines import Splunk
            _say("waiting for Splunk (first start 3-5 min)...")
            loaders.wait_for(Splunk().ping, "Splunk REST API")
            loaders.load_splunk(force=False)
        elif s == "kusto":
            from .engines import Kusto
            loaders.wait_for(Kusto().ping, "Kusto emulator")
            if loaders.ensure_kusto_db() == "attached":
                _say("re-attached the saved KQL database")
            if _kusto_loaded():
                _say("KQL tables already loaded")
            else:
                _say("loading the Sentinel / Defender tables...")
                loaders.load_kusto()
        elif s == "wazuh":
            from .wazuh import replay, wait_ready
            wait_ready()
            if _wazuh_has_lab_alerts():
                _say("Wazuh already has the lab alerts")
            else:
                _say("replaying the scenario logs into Wazuh...")
                replay()
        elif s == "ai":
            from ai.llm import Ollama
            Ollama().ensure_model()
        elif s == "soar":
            _wait_http("http://127.0.0.1:5000/healthz", "The SOAR web app")

    for step in p["prep"]:
        if step == "sentinel_incidents" and _incidents() == 0:
            _say("running the Sentinel analytics rules to create incidents...")
            from .sentinel import run_rules
            run_rules(post_to_soar=False, quiet=True)
        elif step == "soar_reset":
            _reset_soar_state()
            _say("SOAR case queue emptied")

    print(f"\nReady for lesson {nn}.")
    for s in p["need"]:
        print("  " + URLS[s])
    print(f"\nWhen you are done:  .\\lab lesson stop {nn}")


def stop(n=None, wipe: bool = False) -> None:
    from .stacks import COMPOSE, down
    nn = norm(n) if n is not None else None
    targets = needs(nn) if nn else list(COMPOSE)
    running = _running()
    print(f"Cleaning up {'lesson ' + nn if nn else 'every lab service'}{' (wiping stored data)' if wipe else ''}...")
    if "soar" in targets or nn is None:
        _reset_soar_state()
        _say("SOAR cases and simulated block/disable lists cleared")
    if nn in (None, "08", "15"):
        _remove_live_attack()
        _say("live-attack containers removed")
    for s in targets:
        if s in running or wipe:
            down(s, wipe=wipe)
            _say(f"stopped {s}{' and deleted its data' if wipe else ''}")
    if wipe:
        shutil.rmtree(OUT, ignore_errors=True)
        _say("deleted generated logs (data/out) - the next lesson start recreates them")
    _free_memory()
    _say("memory handed back to Windows")
    left = _running()
    print("\nDone." + (f" Still running: {', '.join(sorted(left))}" if left else " No lab services are running."))


def list_lessons() -> None:
    print(f"{'#':<4}{'Lesson':<52}Starts")
    for i in range(16):
        nn = f"{i:02d}"
        print(f"{nn:<4}{title(nn)[:50]:<52}{', '.join(needs(nn)) or '-'}")
    print("\nUse:  .\\lab lesson start NN   ...   .\\lab lesson stop NN")
