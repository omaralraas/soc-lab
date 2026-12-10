"""Load generated scenario data into the running engines."""
from __future__ import annotations

import json
import time
from pathlib import Path

from . import OUT, STACKS
from .engines import Kusto, QueryError, Splunk
from .scenario.tables import SCHEMAS, create_table_command

SPLUNK_INDEXES = ["sysmon", "wineventlog", "linux", "web", "zeek", "suricata", "email", "azure", "defender"]


def wait_for(check, what: str, timeout: int = 600) -> None:
    t0 = time.time()
    while not check():
        if time.time() - t0 > timeout:
            raise SystemExit(f"{what} is not reachable after {timeout}s. Is the stack up? (lab up ...)")
        time.sleep(5)


# ----------------------------------------------------------------------------- Splunk
def splunk_event_count(sp: Splunk) -> int:
    rows = sp.search("| tstats count where index IN (" + ",".join(SPLUNK_INDEXES) + ")")
    return int(rows[0]["count"]) if rows else 0


def load_splunk(force: bool = False, out: Path = OUT) -> dict:
    sp = Splunk()
    wait_for(sp.ping, "Splunk REST API")
    existing = splunk_event_count(sp)
    if existing and not force:
        print(f"Splunk already holds {existing:,} lab events. Use --force to wipe the lab indexes and reload.")
        return {"skipped": existing}
    if existing:
        clean_splunk(sp)
    files = sorted((out / "splunk").glob("*.json"))
    files += sorted((out / "network" / "splunk").glob("*.json"))
    counts = {}
    for f in files:
        if f.name == "manifest.json":
            continue
        events = [json.loads(line) for line in f.read_text(encoding="utf-8").splitlines() if line.strip()]
        counts[f.name] = sp.hec_send(events)
        print(f"  {f.name:<28} {counts[f.name]:>7,} events")
    expected = sum(counts.values())
    t0 = time.time()
    while time.time() - t0 < 180:  # indexing is asynchronous; wait until everything is searchable
        n = splunk_event_count(sp)
        if n >= expected:
            break
        time.sleep(3)
    print(f"Splunk: {splunk_event_count(sp):,} events searchable (sent {expected:,}).")
    return counts


def clean_splunk(sp: Splunk) -> None:
    """Delete lab events. `| delete` needs the can_delete role, so grant it to admin first."""
    sp.rest("POST", "/services/authentication/users/admin", data={"roles": ["admin", "can_delete"]})
    for idx in SPLUNK_INDEXES:
        sp.search(f"index={idx} | delete")
    print("Splunk: lab indexes emptied.")


# ----------------------------------------------------------------------------- Kusto
def ensure_kusto_db(ku: Kusto | None = None) -> str:
    """Make sure database SOCLab is available. Returns "present", "attached" or "created".

    The emulator keeps a persistent database's files in its volume but forgets the database when
    the container restarts, so after a restart it must be re-attached, not created again.
    """
    ku = ku or Kusto()
    dbs = {r["DatabaseName"] for r in ku.mgmt(".show databases", db="NetDefaultDB")}
    if ku.db in dbs:
        return "present"
    try:
        ku.mgmt(f'.create database {ku.db} persist (@"/kustodata/dbs/{ku.db}/md", @"/kustodata/dbs/{ku.db}/data")',
                db="NetDefaultDB")
        return "created"
    except QueryError as e:
        if "must be empty" not in str(e):
            raise
    ku.mgmt(f'.attach database {ku.db} from @"/kustodata/dbs/{ku.db}/md"', db="NetDefaultDB")
    return "attached"


def load_kusto(out: Path = OUT) -> dict:
    ku = Kusto()
    wait_for(ku.ping, "Kusto emulator")
    ensure_kusto_db(ku)
    counts = {}
    for table in SCHEMAS:
        csv_path = out / "kusto" / f"{table}.csv"
        ku.mgmt(f".drop table ['{table}'] ifexists")
        ku.mgmt(create_table_command(table))
        if not csv_path.exists():
            continue
        ku.mgmt(f'.ingest into table [\'{table}\'] (@"/ingest/{table}.csv") with (format="csv", ignoreFirstRecord=true)')
        n = ku.query(f"['{table}'] | count")[0]["Count"]
        counts[table] = n
        print(f"  {table:<30} {n:>7,} rows")
    for fn in sorted((STACKS / "kusto" / "functions").glob("*.kql")):
        cmd = "\n".join(line for line in fn.read_text().splitlines() if not line.lstrip().startswith("//"))
        try:
            ku.mgmt(cmd.strip())
        except QueryError as e:
            print(f"  ! function {fn.name}: {e}")
    print(f"Kusto: database {ku.db} loaded ({sum(counts.values()):,} rows in {len(counts)} tables).")
    return counts
