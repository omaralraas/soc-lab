"""`lab` - the SOC lab command line.  Run `lab --help` or `lab <command> --help`."""
from __future__ import annotations

import argparse
import json
import sys

from . import OUT


def _print_rows(rows: list[dict], limit: int = 50) -> None:
    if not rows:
        print("(no results)")
        return
    cols = list(rows[0].keys())
    widths = {c: min(60, max(len(c), *(len(str(r.get(c, ""))) for r in rows[:limit]))) for c in cols}
    print("  ".join(c.ljust(widths[c]) for c in cols))
    print("  ".join("-" * widths[c] for c in cols))
    for r in rows[:limit]:
        print("  ".join(str(r.get(c, ""))[:widths[c]].ljust(widths[c]) for c in cols))
    if len(rows) > limit:
        print(f"... {len(rows) - limit} more rows")


def cmd_generate(a):
    from .scenario.generate import generate
    generate(seed=a.seed)
    print("Next: `lab network` (Zeek/Suricata/RITA), then `lab start splunk` or `lab start kusto`.")


def cmd_network(a):
    from .network import run_all
    run_all(et_open=not a.no_et, rita=not a.no_rita)


def cmd_up(a):
    from .stacks import up
    for s in a.stacks:
        up(s)


def cmd_down(a):
    from .stacks import COMPOSE, down, stack_running
    for s in (list(COMPOSE) if "all" in a.stacks else a.stacks):
        if s in COMPOSE and (stack_running(s) or a.wipe):
            down(s, wipe=a.wipe)
            print(f"{s} stopped{' and its data wiped' if a.wipe else ''}.")


def cmd_status(a):
    from .stacks import status
    status()


def cmd_load(a):
    from . import loaders
    targets = ["splunk", "kusto"] if a.target == "all" else [a.target]
    if not (OUT / "scenario.json").exists():
        sys.exit("No scenario data yet: run `lab generate` (and `lab network`) first.")
    if not (OUT / "network" / "splunk").exists():
        print("! Network sensor data missing - run `lab network` first to include Zeek/Suricata logs.")
    for t in targets:
        if t == "splunk":
            loaders.load_splunk(force=a.force)
        elif t == "kusto":
            loaders.load_kusto()
        elif t == "wazuh":
            from .wazuh import replay
            replay()


def cmd_start(a):
    """up + wait + load, the one-liner for each SIEM."""
    from . import loaders
    from .stacks import up
    stack = {"sentinel": "kusto", "defender": "kusto", "kql": "kusto"}.get(a.stack, a.stack)
    if not (OUT / "scenario.json").exists():
        cmd_generate(argparse.Namespace(seed=1337))
    if stack in ("splunk", "kusto") and not (OUT / "network" / "splunk").exists():
        cmd_network(argparse.Namespace(no_et=False, no_rita=True))
    up(stack)
    if stack == "splunk":
        loaders.load_splunk(force=a.force)
    elif stack == "kusto":
        loaders.load_kusto()
    elif stack == "wazuh":
        from .wazuh import replay, wait_ready
        wait_ready()
        replay()
    elif stack == "ai":
        from ai.llm import Ollama
        Ollama().ensure_model()
        print("AI ready: lab ai kql \"which hosts talked to threat-intel domains?\"")
    elif stack == "rita":
        from .network import run_rita
        run_rita()
        print("RITA results: data/out/network/rita.csv   Interactive: lab rita view")


def cmd_spl(a):
    from .engines import Splunk
    _print_rows(Splunk().search(a.query, earliest=a.earliest), a.limit)


def cmd_kql(a):
    from .engines import Kusto
    _print_rows(Kusto().query(a.query), a.limit)


def cmd_rita(a):
    import subprocess

    from .stacks import COMPOSE
    if a.action == "view":
        subprocess.run(["docker", "compose", "-f", str(COMPOSE["rita"]), "run", "--rm", "rita", "view", "lab"])
    else:
        from .network import run_rita
        print(run_rita())


def cmd_sigma(a):
    from . import sigma
    if a.action == "convert":
        sigma.convert_all(write=True, verbose=True)
    elif a.action == "check":
        sys.exit(sigma.check())
    elif a.action == "test":
        sys.exit(sigma.test_against_engines(a.engine))


def cmd_yara(a):
    from . import yara_scan
    if a.path:
        sys.exit(yara_scan.scan_path(a.path))
    sys.exit(yara_scan.scan_samples())


def cmd_samples(a):
    from . import samples
    if a.action == "list":
        for n, m in samples.manifest().items():
            print(f"  {'MALICIOUS' if m['malicious'] else 'benign   '}  {n:<30} {m['sha256']}  {m['description']}")
    else:
        from pathlib import Path
        dest = Path(a.dest)
        dest.mkdir(parents=True, exist_ok=True)
        for n in samples.names():
            (dest / n).write_bytes(samples.load(n))
        print(f"Wrote {len(samples.names())} samples to {dest}. Windows Defender may quarantine some of them -"
              " that is expected (they imitate malware).")


def cmd_soar(a):
    from soar.app import serve
    serve(port=a.port)


def cmd_sentinel(a):
    from . import sentinel
    sentinel.run_rules(post_to_soar=not a.no_soar)


def cmd_alerts(a):
    if a.source == "splunk":
        from .alerts import dispatch_splunk_alerts
        dispatch_splunk_alerts()
    else:
        from . import sentinel
        sentinel.run_rules(post_to_soar=True)


def cmd_lesson(a):
    from . import lessons
    if a.action == "list":
        lessons.list_lessons()
    elif a.action == "start":
        if a.number is None:
            sys.exit("Which lesson?  e.g.  lab lesson start 03   (see: lab lesson list)")
        lessons.start(a.number)
    else:
        lessons.stop(a.number, wipe=a.wipe)


def cmd_attack(a):
    from . import attack
    attack.write_layer()


def cmd_ai(a):
    from ai import assistant
    sys.exit(assistant.cli(a))


def cmd_wazuh(a):
    from . import wazuh
    if a.action == "replay":
        wazuh.replay()
    elif a.action == "logtest":
        wazuh.logtest_file(a.file)
    elif a.action == "attack":
        wazuh.live_attack()
    elif a.action == "rules":
        wazuh.sync_rules()


def cmd_doctor(a):
    from .doctor import run
    sys.exit(run())


def cmd_facts(a):
    p = OUT / "scenario.json"
    if not p.exists():
        sys.exit("Run `lab generate` first.")
    print(json.dumps(json.loads(p.read_text())["facts"] if not a.all else json.loads(p.read_text()), indent=2))


def main(argv=None):
    p = argparse.ArgumentParser(prog="lab", description="Meridian Freight SOC lab. Start here: lab doctor, then lab start splunk")
    sub = p.add_subparsers(dest="cmd", required=True)
    stacks = ["splunk", "kusto", "wazuh", "rita", "ai", "soar"]

    s = sub.add_parser("lesson", help="start exactly what one lesson needs / clean up after it: lesson start 03 | lesson stop 03 | lesson list",
                       description="start NN: stop unneeded services, create the lesson's data, start its services. "
                                   "stop NN: stop them, reset lesson state, free memory (--wipe also deletes stored data). "
                                   "stop without a number: every lab service.")
    s.add_argument("action", choices=["start", "stop", "list"])
    s.add_argument("number", nargs="?", help="lesson number 00-15")
    s.add_argument("--wipe", action="store_true", help="with stop: also delete stored data (next start rebuilds it)")
    s.set_defaults(func=cmd_lesson)
    s = sub.add_parser("doctor", help="check Docker, memory, ports and images")
    s.set_defaults(func=cmd_doctor)
    s = sub.add_parser("generate", help="generate the incident-day data (all log formats + pcap)")
    s.add_argument("--seed", type=int, default=1337)
    s.set_defaults(func=cmd_generate)
    s = sub.add_parser("network", help="run Zeek + Suricata (+ RITA) on the lab pcap")
    s.add_argument("--no-et", action="store_true", help="skip ET Open rules (offline)")
    s.add_argument("--no-rita", action="store_true")
    s.set_defaults(func=cmd_network)
    s = sub.add_parser("start", help="start a SIEM and load the data: splunk | sentinel | wazuh | rita")
    s.add_argument("stack", choices=stacks + ["sentinel", "defender", "kql"])
    s.add_argument("--force", action="store_true", help="reload even if data is already there")
    s.set_defaults(func=cmd_start)
    s = sub.add_parser("up", help="start stack containers only")
    s.add_argument("stacks", nargs="+", choices=stacks)
    s.set_defaults(func=cmd_up)
    s = sub.add_parser("down", help="stop stacks (add --wipe to delete their data)")
    s.add_argument("stacks", nargs="+", choices=stacks + ["all"])
    s.add_argument("--wipe", action="store_true")
    s.set_defaults(func=cmd_down)
    s = sub.add_parser("status", help="show running lab containers and URLs")
    s.set_defaults(func=cmd_status)
    s = sub.add_parser("load", help="(re)load scenario data into a running stack")
    s.add_argument("target", choices=["splunk", "kusto", "wazuh", "all"])
    s.add_argument("--force", action="store_true")
    s.set_defaults(func=cmd_load)
    s = sub.add_parser("spl", help="run an SPL search from the terminal")
    s.add_argument("query")
    s.add_argument("--earliest", default="0")
    s.add_argument("--limit", type=int, default=50)
    s.set_defaults(func=cmd_spl)
    s = sub.add_parser("kql", help="run a KQL query against the Sentinel/Defender tables")
    s.add_argument("query")
    s.add_argument("--limit", type=int, default=50)
    s.set_defaults(func=cmd_kql)
    s = sub.add_parser("rita", help="RITA beacon hunting: `lab rita view` opens the TUI")
    s.add_argument("action", choices=["view", "report"], nargs="?", default="report")
    s.set_defaults(func=cmd_rita)
    s = sub.add_parser("sigma", help="Sigma rules: convert to SPL/KQL, lint, or test against the engines")
    s.add_argument("action", choices=["convert", "check", "test"])
    s.add_argument("--engine", choices=["splunk", "kusto", "both"], default="both")
    s.set_defaults(func=cmd_sigma)
    s = sub.add_parser("yara", help="scan the lab samples (default) or a folder with the lab YARA rules")
    s.add_argument("path", nargs="?")
    s.set_defaults(func=cmd_yara)
    s = sub.add_parser("samples", help="list or extract the (harmless) malware-like samples")
    s.add_argument("action", choices=["list", "extract"])
    s.add_argument("--dest", default="samples/decoded")
    s.set_defaults(func=cmd_samples)
    s = sub.add_parser("soar", help="run the SOAR + lab console web app on http://localhost:5000")
    s.add_argument("--port", type=int, default=5000)
    s.set_defaults(func=cmd_soar)
    s = sub.add_parser("sentinel", help="run the Sentinel analytics rules (KQL) and raise incidents")
    s.add_argument("--no-soar", action="store_true", help="don't forward incidents to the SOAR")
    s.set_defaults(func=cmd_sentinel)
    s = sub.add_parser("alerts", help="fire the SIEM alerts into the SOAR: splunk | sentinel")
    s.add_argument("source", choices=["splunk", "sentinel"])
    s.set_defaults(func=cmd_alerts)
    s = sub.add_parser("attack", help="build a MITRE ATT&CK Navigator layer from the lab detections")
    s.set_defaults(func=cmd_attack)
    s = sub.add_parser("wazuh", help="Wazuh: replay logs, test rules, run the live SSH attack")
    s.add_argument("action", choices=["replay", "logtest", "attack", "rules"])
    s.add_argument("--file", help="log file for logtest")
    s.set_defaults(func=cmd_wazuh)
    s = sub.add_parser("facts", help="print the scenario ground truth (spoilers!)")
    s.add_argument("--all", action="store_true")
    s.set_defaults(func=cmd_facts)
    s = sub.add_parser("ai", help='AI query helper: lab ai "what you want" | lab ai chat | lab ai explain|translate|triage|playbook ...',
                       description='Describe what you want to look at and get a working query back (it is checked on the '
                                   'lab data, then copied to your clipboard - you run it). Examples:  '
                                   'lab ai "failed sign-ins per IP"   lab ai --spl "top processes by count"   lab ai chat')
    s.add_argument("words", nargs="+", help='your request, or an action (spl, kql, chat, explain, translate, triage, playbook) followed by text')
    s.add_argument("--spl", action="store_true", help="answer in SPL")
    s.add_argument("--kql", action="store_true", help="answer in KQL (default unless you mention Splunk)")
    s.add_argument("--show", action="store_true", help="also print the first result rows")
    s.add_argument("--to", choices=["spl", "kql"], help="target language for translate")
    s.add_argument("--no-run", action="store_true", help="don't check the query on the engine")
    s.add_argument("--backend", choices=["ollama", "anthropic", "auto"], default="auto")
    s.add_argument("--model")
    s.set_defaults(func=cmd_ai)

    a = p.parse_args(argv)
    a.func(a)


if __name__ == "__main__":
    main()
