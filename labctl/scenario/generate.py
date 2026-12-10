"""`lab generate`: build the scenario and write every output format."""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .. import OUT, STACKS
from . import intel, story
from .builder import Gen
from .pcap import write_pcap
from .writers import write_facts, write_kusto, write_splunk, write_wazuh


def default_base() -> datetime:
    """Midnight UTC yesterday: the whole incident day lies in the past, times of day are stable."""
    today = datetime.now(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
    return today - timedelta(days=1)


def generate(out: Path = OUT, seed: int = 1337, base: datetime | None = None, quiet: bool = False,
             write_lookups: bool = True) -> dict:
    t0 = time.time()
    base = base or default_base()
    g = Gen(base, seed)
    story.build(g)
    counts = {
        "events": len(g.events),
        "splunk": write_splunk(g, out / "splunk"),
        "kusto": write_kusto(g, out / "kusto", extra=intel.kusto_rows(base)),
        "wazuh": write_wazuh(g, out / "wazuh"),
        "flows": len(g.flows),
        "pcap_packets": write_pcap(g.flows, out / "network" / "lab.pcap"),
    }
    if write_lookups:
        intel.write_lookups(STACKS / "splunk" / "apps" / "soclab" / "lookups")
    write_facts(g, out / "scenario.json", counts)
    if not quiet:
        print(f"Scenario day: {base:%Y-%m-%d} (UTC)   seed={seed}   built in {time.time() - t0:.1f}s")
        print(f"  canonical events: {counts['events']:,}   network flows: {counts['flows']:,}   "
              f"pcap packets: {counts['pcap_packets']:,}")
        print(f"  Splunk files:  {sum(counts['splunk'].values()):,} events  -> {out / 'splunk'}")
        print(f"  Kusto tables:  {sum(counts['kusto'].values()):,} rows    -> {out / 'kusto'}")
        print(f"  Wazuh replay:  {counts['wazuh']}")
        print(f"  Ground truth:  {out / 'scenario.json'}")
    return counts
