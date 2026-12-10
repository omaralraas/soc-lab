"""Sigma -> SPL and KQL, plus testing every converted query against the running engines.

Where each Sigma log source lands:

  Sigma logsource                    Splunk                                  KQL
  ---------------------------------  --------------------------------------  -------------------------------------
  windows / process_creation         index=sysmon EventID=1                  DeviceProcessEvents   (microsoft_xdr pipeline)
  windows / registry_set             index=sysmon EventID=13                 DeviceRegistryEvents  (microsoft_xdr pipeline)
  windows / file_event               index=sysmon EventID=11                 DeviceFileEvents      (microsoft_xdr pipeline)
  windows / network_connection       index=sysmon EventID=3                  DeviceNetworkEvents   (microsoft_xdr pipeline)
  windows / process_access           index=sysmon EventID=10                 Sysmon parser, EventID 10
  windows / dns_query                index=sysmon EventID=22                 Sysmon parser, EventID 22
  windows / security (service)       index=wineventlog WinEventLog:Security  SecurityEvent
  windows / system (service)         index=wineventlog WinEventLog:System    SystemEvents parser
  webserver                          index=web access_combined               (Splunk only)
  linux / sshd                       index=linux linux_secure                (Splunk only)
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from . import DETECTIONS

SIGMA_DIR = DETECTIONS / "sigma"
GEN_DIR = DETECTIONS / "generated"

TARGETS = {
    ("windows", "process_creation", None): ("index=sysmon EventID=1", "xdr", None, None),
    ("windows", "registry_set", None): ("index=sysmon EventID=13", "xdr", None, None),
    ("windows", "file_event", None): ("index=sysmon EventID=11", "xdr", None, None),
    ("windows", "network_connection", None): ("index=sysmon EventID=3", "xdr", None, None),
    ("windows", "process_access", None): ("index=sysmon EventID=10", "plain", "Sysmon", "EventID == 10"),
    ("windows", "dns_query", None): ("index=sysmon EventID=22", "plain", "Sysmon", "EventID == 22"),
    ("windows", None, "security"): ('index=wineventlog source="WinEventLog:Security"', "plain", "SecurityEvent", None),
    ("windows", None, "system"): ('index=wineventlog source="WinEventLog:System"', "plain", "SystemEvents", None),
    (None, "webserver", None): ("index=web sourcetype=access_combined", None, None, None),
    ("linux", None, "sshd"): ("index=linux sourcetype=linux_secure", None, None, None),
}
WEB_FIELDS = {"cs-uri-query": "uri_query", "c-useragent": "useragent", "cs-method": "method", "sc-status": "status",
              "c-ip": "clientip", "cs-uri-stem": "uri_path", "c-uri": "uri", "cs-referer": "referer"}


@dataclass
class Converted:
    path: Path
    rule_id: str
    title: str
    level: str
    techniques: list[str]
    tactics: list[str]
    spl: str | None
    kql: str | None
    error: str | None = None
    building_block: bool = False  # only used inside a correlation rule; never alerts on its own

    @property
    def slug(self) -> str:
        return self.path.stem


def _splunk_backend():
    from sigma.backends.splunk import SplunkBackend
    from sigma.processing.conditions import LogsourceCondition
    from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
    from sigma.processing.transformations import FieldMappingTransformation
    pipe = ProcessingPipeline(name="soc-lab splunk field names", priority=20, items=[
        ProcessingItem(identifier="web_fields", transformation=FieldMappingTransformation(WEB_FIELDS),
                       rule_conditions=[LogsourceCondition(category="webserver")])])
    return SplunkBackend(processing_pipeline=pipe)


def _target(rule) -> tuple:
    ls = rule.logsource
    key = (ls.product, ls.category, ls.service)
    for k, v in TARGETS.items():
        if all(a is None or a == b for a, b in zip(k, key, strict=True)) and (k[1] == key[1] or k[2] == key[2]):
            return v
    return (None, None, None, None)


def _fix_kql_types(q: str) -> str:
    """The plain Kusto backend quotes numbers: EventID in~ ("4728") fails on int columns."""
    q = re.sub(r'EventID in~ \(([^)]*)\)', lambda m: "EventID in (" + m.group(1).replace('"', "") + ")", q)
    return re.sub(r'EventID =~ "(\d+)"', r"EventID == \1", q)


def _tags(rule) -> tuple[list[str], list[str]]:
    techs, tactics = [], []
    for t in rule.tags:
        if t.namespace != "attack":
            continue
        if re.fullmatch(r"t\d{4}(\.\d{3})?", t.name):
            techs.append(t.name.upper())
        else:
            tactics.append(t.name)
    return techs, tactics


def load_collection():
    from sigma.collection import SigmaCollection
    col = SigmaCollection.load_ruleset([SIGMA_DIR])
    col.resolve_rule_references()
    return col


def convert_all(write: bool = False, verbose: bool = False) -> list[Converted]:
    from sigma.backends.kusto import KustoBackend
    from sigma.collection import SigmaCollection
    from sigma.correlations import SigmaCorrelationRule
    from sigma.pipelines.microsoftxdr import microsoft_xdr_pipeline

    col = load_collection()
    referenced = {str(ref.rule.id) for r in col.rules if isinstance(r, SigmaCorrelationRule) for ref in r.rules}
    sp, xdr, plain = _splunk_backend(), KustoBackend(processing_pipeline=microsoft_xdr_pipeline()), KustoBackend()
    out: list[Converted] = []
    for rule in col.rules:
        path = Path(str(rule.source.path)) if rule.source else Path(rule.title)
        techs, tactics = _tags(rule)
        level = str(rule.level.name).lower() if getattr(rule, "level", None) else "medium"
        spl = kql = err = None
        try:
            if isinstance(rule, SigmaCorrelationRule):
                base = rule.rules[0].rule
                prefix = _target(base)[0]
                q = _splunk_backend().convert(SigmaCollection([base, rule]))[-1]
                spl = f"{prefix} {q}" if prefix else q
            else:
                prefix, mode, table, pre = _target(rule)
                qs = sp.convert_rule(rule)
                if not qs:  # building block of a correlation: pySigma doesn't emit those, convert it alone
                    qs = _splunk_backend().convert(SigmaCollection.from_yaml(path.read_text(encoding="utf-8")))
                q = qs[0]
                spl = f"{prefix} {q}" if prefix else q
                if mode == "xdr":
                    kql = xdr.convert_rule(rule)[0]
                elif mode == "plain":
                    cond = _fix_kql_types(plain.convert_rule(rule)[0])
                    kql = f"{table}\n" + (f"| where {pre}\n" if pre else "") + f"| where {cond}"
        except Exception as e:  # noqa: BLE001 - report conversion problems per rule
            err = f"{type(e).__name__}: {e}"
        c = Converted(path, str(rule.id), rule.title, level, techs, tactics, spl, kql, err,
                      building_block=str(rule.id) in referenced)
        out.append(c)
        if verbose:
            print(f"{'ERR ' if err else 'ok  '} {c.slug:<55} SPL:{'yes' if spl else ' - '} KQL:{'yes' if kql else ' - '}"
                  + (f"  {err}" if err else ""))
    if write:
        write_outputs(out)
    return out


def write_outputs(rules: list[Converted]) -> None:
    (GEN_DIR / "splunk").mkdir(parents=True, exist_ok=True)
    (GEN_DIR / "kql").mkdir(parents=True, exist_ok=True)
    for r in rules:
        header = f"Sigma: {r.title}  ({r.path.name}, id {r.rule_id})\nATT&CK: {', '.join(r.techniques)}  level: {r.level}"
        if r.spl:
            (GEN_DIR / "splunk" / f"{r.slug}.spl").write_text(
                "``` " + header.replace("\n", " | ") + " ```\n" + r.spl + "\n", encoding="utf-8", newline="\n")
        if r.kql:
            (GEN_DIR / "kql" / f"{r.slug}.kql").write_text(
                "// " + header.replace("\n", "\n// ") + "\n" + r.kql + "\n", encoding="utf-8", newline="\n")
    write_savedsearches(rules)
    print(f"Wrote {sum(1 for r in rules if r.spl)} SPL and {sum(1 for r in rules if r.kql)} KQL queries to {GEN_DIR}")


def write_savedsearches(rules: list[Converted]) -> None:
    """Splunk alerts for every Sigma rule, wired to the SOAR webhook (stacks/splunk/.../savedsearches.conf)."""
    sev = {"informational": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}
    lines = ["# GENERATED by `lab sigma convert` from detections/sigma - edit the Sigma rule, not this file.",
             "# Alerts are unscheduled; `lab alerts splunk` dispatches them once and fires the SOAR webhook.", ""]
    for r in sorted(rules, key=lambda x: x.slug):
        if not r.spl or r.building_block:
            continue
        # stamp severity + ATT&CK into the results: Splunk's webhook payload carries the first result row only
        search = " ".join(r.spl.split("\n")) + f' | eval soc_severity="{r.level}", soc_mitre="{",".join(r.techniques)}"'
        lines += [f"[SOC Lab - {r.title}]",
                  f"description = Sigma {r.rule_id} | ATT&CK {' '.join(r.techniques)}",
                  f"search = {search}",
                  "dispatch.earliest_time = 0", "dispatch.latest_time = now",
                  "is_scheduled = 0", "alert_type = number of events", "alert_comparator = greater than",
                  "alert_threshold = 0", "alert.track = 1", f"alert.severity = {sev.get(r.level, 3)}",
                  "actions = webhook", "action.webhook = 1",
                  "action.webhook.param.url = http://host.docker.internal:5000/webhook/splunk",
                  f"action.webhook.param.mitre = {','.join(r.techniques)}", ""]
    path = Path(__file__).resolve().parent.parent / "stacks" / "splunk" / "apps" / "soclab" / "default" / "savedsearches.conf"
    path.write_text("\n".join(lines), encoding="utf-8", newline="\n")


def check() -> int:
    """Lint with sigma-cli (same as CI)."""
    import subprocess
    import sys
    exe = Path(sys.executable).parent / ("sigma.exe" if sys.platform == "win32" else "sigma")
    return subprocess.run([str(exe), "check", str(SIGMA_DIR)]).returncode


def test_against_engines(engine: str = "both") -> int:
    """Run every converted query and compare hit counts with tests/expectations.yml."""
    import yaml

    from .engines import Kusto, Splunk
    exp = yaml.safe_load((Path(__file__).resolve().parent.parent / "tests" / "expectations.yml").read_text())["sigma"]
    failures = 0
    for r in convert_all():
        e = exp.get(r.slug, {})
        for eng, query, runner in (("splunk", r.spl, lambda q: Splunk().search(q)),
                                   ("kusto", r.kql, lambda q: Kusto().query(q))):
            if engine not in (eng, "both") or not query:
                continue
            want = e.get(eng)
            try:
                got = len(runner(query))
                ok = want is None or got == want
            except Exception as ex:  # noqa: BLE001
                got, ok = f"ERROR {ex}", False
            failures += 0 if ok else 1
            print(f"{'PASS' if ok else 'FAIL'}  {eng:<6} {r.slug:<55} hits={got} expected={want}")
    return 1 if failures else 0
