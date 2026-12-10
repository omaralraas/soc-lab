"""`lab network`: run Zeek + Suricata on the lab pcap, then RITA on the Zeek logs.

Outputs (data/out/network/):
  zeek/        JSON logs (ingested into Splunk index=zeek and Kusto Zeek_*_CL)
  zeek-tsv/    TSV logs  (imported by RITA)
  suricata/    eve.json + fast.log (Splunk index=suricata, Kusto Suricata_CL)
  splunk/      HEC payloads built from the above
"""
from __future__ import annotations

import csv
import json
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path

from . import DETECTIONS, OUT, ROOT, STACKS
from .scenario.tables import SCHEMAS
from .scenario.writers import _kv

NET = OUT / "network"
ZEEK_IMAGE = "zeek/zeek:8.0"
SURICATA_IMAGE = "jasonish/suricata:8.0.8"
ZEEK_LOGS = ["conn", "dns", "http", "ssl", "ssh", "files", "notice", "weird", "x509", "pe"]
ET_VOLUME = "soclab-suricata-rules"


def docker(*args: str, check: bool = True, capture: bool = False) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", *args], check=check, text=True, capture_output=capture)


def run_zeek() -> dict:
    counts = {}
    for sub, json_mode in (("zeek", True), ("zeek-tsv", False)):
        d = NET / sub
        shutil.rmtree(d, ignore_errors=True)
        d.mkdir(parents=True)
        args = ["run", "--rm", "-v", f"{NET}:/data", "-v", f"{STACKS / 'network' / 'zeek'}:/cfg:ro",
                "-v", f"{DETECTIONS / 'zeek'}:/det:ro", "-w", f"/data/{sub}", ZEEK_IMAGE,
                "zeek", "-C", "-r", "/data/lab.pcap", "/cfg/local.zeek"]
        if json_mode:
            args.append("LogAscii::use_json=T")
        docker(*args)
    for name in ZEEK_LOGS:
        f = NET / "zeek" / f"{name}.log"
        counts[name] = sum(1 for _ in f.open(encoding="utf-8")) if f.exists() else 0
    return counts


def fetch_et_open() -> bool:
    """Download Emerging Threats Open rules into a Docker volume (needs internet, ~1 min)."""
    r = docker("run", "--rm", "-v", f"{ET_VOLUME}:/var/lib/suricata", "--entrypoint", "suricata-update",
               SURICATA_IMAGE, "--no-test", "--no-reload", check=False, capture=True)
    return r.returncode == 0


def run_suricata(et_open: bool = True) -> dict:
    d = NET / "suricata"
    shutil.rmtree(d, ignore_errors=True)
    d.mkdir(parents=True)
    rules_dir = NET / "rules"
    rules_dir.mkdir(exist_ok=True)
    combined = (DETECTIONS / "suricata" / "lab.rules").read_text()
    used_et = False
    if et_open:
        r = docker("run", "--rm", "-v", f"{ET_VOLUME}:/rules", "--entrypoint", "cat", SURICATA_IMAGE,
                   "/rules/rules/suricata.rules", check=False, capture=True)
        if r.returncode != 0 and fetch_et_open():
            r = docker("run", "--rm", "-v", f"{ET_VOLUME}:/rules", "--entrypoint", "cat", SURICATA_IMAGE,
                       "/rules/rules/suricata.rules", check=False, capture=True)
        if r.returncode == 0 and r.stdout.strip():
            combined = r.stdout + "\n" + combined
            used_et = True
        else:
            print("  (ET Open rules unavailable - running the lab rules only)")
    (rules_dir / "all.rules").write_text(combined, encoding="utf-8", newline="\n")
    docker("run", "--rm", "-v", f"{NET}:/data", SURICATA_IMAGE, "-r", "/data/lab.pcap", "-S", "/data/rules/all.rules",
           "-l", "/data/suricata", "-k", "none", "--runmode", "single", "-v", check=True, capture=True)
    alerts = [json.loads(line) for line in (d / "eve.json").open(encoding="utf-8")
              if '"event_type":"alert"' in line]
    return {"alerts": len(alerts), "et_open": used_et,
            "lab_rule_alerts": sum(1 for a in alerts if a["alert"]["signature_id"] >= 9000000)}


# ----------------------------------------------------------------------------- converters
def _ts(epoch: float) -> datetime:
    return datetime.fromtimestamp(epoch, tz=timezone.utc)


def _flat(d: dict) -> dict:
    return {k.replace(".", "_"): v for k, v in d.items()}


def build_outputs() -> dict:
    """Write HEC payloads (Splunk) and *_CL tables (Kusto) from the Zeek/Suricata output."""
    sp_dir = NET / "splunk"
    shutil.rmtree(sp_dir, ignore_errors=True)
    sp_dir.mkdir(parents=True)
    kusto: dict[str, list[dict]] = {t: [] for t in SCHEMAS if t.startswith(("Zeek_", "Suricata_"))}
    table_for = {"conn": "Zeek_Conn_CL", "dns": "Zeek_Dns_CL", "http": "Zeek_Http_CL", "ssl": "Zeek_Ssl_CL",
                 "files": "Zeek_Files_CL", "notice": "Zeek_Notice_CL"}
    counts = {}
    for name in ZEEK_LOGS:
        f = NET / "zeek" / f"{name}.log"
        if not f.exists():
            continue
        out = []
        for line in f.open(encoding="utf-8"):
            rec = json.loads(line)
            out.append({"time": rec["ts"], "host": "zeek-sensor", "source": f"/opt/zeek/logs/{name}.log",
                        "sourcetype": f"zeek:{name}", "index": "zeek", "event": rec})
            if name in table_for:
                row = _flat(rec)
                row["TimeGenerated"] = _ts(rec["ts"])
                kusto[table_for[name]].append(row)
        (sp_dir / f"zeek_{name}.json").write_text("".join(json.dumps(e, separators=(",", ":")) + "\n" for e in out),
                                                  encoding="utf-8")
        counts[f"zeek:{name}"] = len(out)
    eve = NET / "suricata" / "eve.json"
    sur = []
    for line in eve.open(encoding="utf-8"):
        rec = json.loads(line)
        et = rec.get("event_type")
        if et in ("stats", "flow"):
            continue
        ts = datetime.fromisoformat(rec["timestamp"].replace("+0000", "+00:00"))
        sur.append({"time": ts.timestamp(), "host": "suricata-sensor", "source": "/var/log/suricata/eve.json",
                    "sourcetype": "suricata:eve", "index": "suricata", "event": rec})
        if et in ("alert", "http", "dns", "tls", "fileinfo"):
            a = rec.get("alert", {})
            kusto["Suricata_CL"].append({
                "TimeGenerated": ts, "event_type": et, "src_ip": rec.get("src_ip"), "src_port": rec.get("src_port"),
                "dest_ip": rec.get("dest_ip"), "dest_port": rec.get("dest_port"), "proto": rec.get("proto"),
                "app_proto": rec.get("app_proto"), "alert_signature": a.get("signature"),
                "alert_signature_id": a.get("signature_id"), "alert_category": a.get("category"),
                "alert_severity": a.get("severity"), "alert_action": a.get("action"), "flow_id": rec.get("flow_id"),
                "http_hostname": rec.get("http", {}).get("hostname"), "http_url": rec.get("http", {}).get("url"),
                "http_user_agent": rec.get("http", {}).get("http_user_agent"),
                "dns_rrname": (rec.get("dns", {}).get("queries") or [{}])[0].get("rrname") if et == "dns" else None,
                "tls_sni": rec.get("tls", {}).get("sni"), "raw": rec if et == "alert" else None})
    (sp_dir / "suricata.json").write_text("".join(json.dumps(e, separators=(",", ":")) + "\n" for e in sur),
                                          encoding="utf-8")
    counts["suricata:eve"] = len(sur)
    kdir = OUT / "kusto"
    manifest_path = kdir / "manifest.json"
    manifest = json.loads(manifest_path.read_text()) if manifest_path.exists() else {}
    for table, rows in kusto.items():
        cols = SCHEMAS[table]
        with open(kdir / f"{table}.csv", "w", encoding="utf-8", newline="") as fh:
            w = csv.writer(fh, lineterminator="\n")
            w.writerow([c for c, _ in cols])
            for r in rows:
                w.writerow([_kv(r.get(c)) for c, _ in cols])
        manifest[table] = len(rows)
    manifest_path.write_text(json.dumps(manifest, indent=2))
    return counts


# ----------------------------------------------------------------------------- RITA
RITA_COMPOSE = STACKS / "rita" / "compose.yml"


def write_rita_feed() -> None:
    from .scenario.intel import threat_intel
    feed = STACKS / "rita" / "deployment" / "threat_intel_feeds" / "lab_feed.txt"
    feed.parent.mkdir(parents=True, exist_ok=True)
    lines = [r["indicator"] for r in threat_intel() if r["type"] in ("ip", "domain")]
    feed.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")


def run_rita(database: str = "lab") -> str:
    write_rita_feed()
    compose = ["compose", "-f", str(RITA_COMPOSE)]
    docker(*compose, "up", "-d", "--wait", "clickhouse")
    docker(*compose, "run", "--rm", "rita", "import", f"--database={database}", "--logs=/logs", "--rebuild")
    r = docker(*compose, "run", "--rm", "rita", "view", "--stdout", database, capture=True)
    out = NET / "rita.csv"
    out.write_text(r.stdout, encoding="utf-8")
    return r.stdout


def run_all(et_open: bool = True, rita: bool = True) -> dict:
    pcap = NET / "lab.pcap"
    if not pcap.exists():
        raise SystemExit("No pcap yet - run `lab generate` first.")
    print("Zeek ...")
    res = {"zeek": run_zeek()}
    print(f"  {res['zeek']}")
    print("Suricata ...")
    res["suricata"] = run_suricata(et_open)
    print(f"  {res['suricata']}")
    res["outputs"] = build_outputs()
    if rita:
        print("RITA ...")
        csv_text = run_rita()
        res["rita_rows"] = max(0, len(csv_text.strip().splitlines()) - 1)
        print(f"  {res['rita_rows']} results -> {NET / 'rita.csv'}")
    (NET / "summary.json").write_text(json.dumps(res, indent=2))
    _ = ROOT
    return res
