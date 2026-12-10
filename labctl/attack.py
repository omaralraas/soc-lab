"""MITRE ATT&CK coverage: Navigator layers + a markdown matrix of detections vs. the attack.

Outputs (docs/attack/):
  coverage.json   techniques the lab's detections cover (score = number of detections)
  scenario.json   techniques the attacker used in the scenario
  gaps.json       scenario techniques coloured by coverage (red = no detection)
  coverage.md     the same as a table, grouped by tactic
Open the JSON files in https://mitre-attack.github.io/attack-navigator/ (Open Existing Layer -> Upload).
"""
from __future__ import annotations

import json
import re
from collections import defaultdict
from pathlib import Path

from . import DETECTIONS, OUT, ROOT

DOCS = ROOT / "docs" / "attack"
TACTIC_ORDER = ["reconnaissance", "resource-development", "initial-access", "execution", "persistence",
                "privilege-escalation", "stealth", "defense-impairment", "credential-access", "discovery",
                "lateral-movement", "collection", "command-and-control", "exfiltration", "impact"]


def detections() -> dict[str, list[str]]:
    """technique -> ["sigma: title", "suricata: msg", ...]"""
    cov: dict[str, list[str]] = defaultdict(list)
    from .sigma import convert_all
    for r in convert_all():
        for t in r.techniques:
            cov[t].append(f"Sigma: {r.title}")
    for line in (DETECTIONS / "suricata" / "lab.rules").read_text().splitlines():
        m = re.search(r'msg:"([^"]+)".*mitre_technique_id (T[\d.]+)', line)
        if m:
            cov[m.group(2)].append(f"Suricata: {m.group(1)}")
    for p in (DETECTIONS / "zeek").glob("*.zeek"):
        txt = p.read_text()
        for t in re.findall(r"\bT\d{4}(?:\.\d{3})?\b", txt.split("\n\n")[0]):
            cov[t].append(f"Zeek: {p.stem}")
    for p in (DETECTIONS / "yara").glob("*.yar"):
        txt = p.read_text()
        m = re.search(r'mitre_attack = "([^"]+)"', txt)
        name = re.search(r"rule (\w+)", txt).group(1)
        for t in re.findall(r"T\d{4}(?:\.\d{3})?", m.group(1) if m else ""):
            cov[t].append(f"YARA: {name}")
    wz = (DETECTIONS / "wazuh" / "local_rules.xml").read_text()
    for rule in re.findall(r"<rule id=\"(\d+)\".*?</rule>", wz, re.S):
        pass
    for m in re.finditer(r'<rule id="(\d+)"[^>]*>(.*?)</rule>', wz, re.S):
        desc = re.search(r"<description>(.*?)</description>", m.group(2))
        for t in re.findall(r"<id>(T[\d.]+)</id>", m.group(2)):
            cov[t].append(f"Wazuh {m.group(1)}: {re.sub(r'\$\([^)]*\)', '…', desc.group(1)) if desc else ''}")
    import yaml
    for p in (DETECTIONS / "sentinel").glob("*.yaml"):
        r = yaml.safe_load(p.read_text())
        for t in r.get("relevantTechniques", []):
            cov[t].append(f"Sentinel: {r['name']}")
    return {t: sorted(set(v)) for t, v in cov.items()}


def scenario_techniques() -> dict[str, list[str]]:
    p = OUT / "scenario.json"
    if not p.exists():
        return {}
    steps = json.loads(p.read_text())["attack_steps"]
    out: dict[str, list[str]] = defaultdict(list)
    for step, info in steps.items():
        for t in info["techniques"]:
            out[t].append(step)
    return dict(out)


def _layer(name: str, desc: str, techniques: list[dict], max_score: int = 5) -> dict:
    return {"name": name, "description": desc, "domain": "enterprise-attack",
            "versions": {"attack": "20", "navigator": "5.1.0", "layer": "4.5"},
            "techniques": techniques, "sorting": 3, "hideDisabled": False,
            "layout": {"layout": "side", "showID": True, "showName": True},
            "gradient": {"colors": ["#ffe6e6", "#9fd4a3", "#2f9e44"], "minValue": 0, "maxValue": max_score},
            "showTacticRowBackground": True, "tacticRowBackground": "#dddddd", "selectTechniquesAcrossTactics": True}


def write_layer() -> None:
    from sigma.data import mitre_attack as m
    names, tac = m.mitre_attack_techniques, m.mitre_attack_techniques_tactics_mapping
    cov, scen = detections(), scenario_techniques()
    DOCS.mkdir(parents=True, exist_ok=True)
    cov_items = [{"techniqueID": t, "score": len(d), "comment": "\n".join(d), "enabled": True} for t, d in sorted(cov.items())]
    (DOCS / "coverage.json").write_text(json.dumps(_layer("SOC Lab - detection coverage",
        "Techniques covered by the lab's Sigma, Sentinel, Suricata, Zeek, Wazuh and YARA content", cov_items), indent=1))
    scen_items = [{"techniqueID": t, "score": 1, "color": "#c92a2a", "comment": "Scenario steps: " + ", ".join(s),
                   "enabled": True} for t, s in sorted(scen.items())]
    (DOCS / "scenario.json").write_text(json.dumps(_layer("SOC Lab - QuillBeacon / WEB-01 / spray scenario",
        "Techniques the attackers used in the lab scenario", scen_items), indent=1))
    gap_items = []
    for t, s in sorted(scen.items()):
        n = len(cov.get(t, []))
        gap_items.append({"techniqueID": t, "score": n, "color": "#e03131" if n == 0 else "",
                          "comment": f"{n} detection(s); scenario steps: {', '.join(s)}", "enabled": True})
    (DOCS / "gaps.json").write_text(json.dumps(_layer("SOC Lab - coverage of the scenario (red = gap)",
        "Scenario techniques scored by number of lab detections", gap_items), indent=1))
    # markdown
    rows = defaultdict(list)
    for t in sorted(set(cov) | set(scen)):
        for tactic in tac.get(t, ["(unknown)"]):
            rows[tactic].append(t)
    lines = ["# MITRE ATT&CK coverage (generated by `lab attack`)", "",
             f"ATT&CK version used by pySigma: the live enterprise data (v20.1 when generated). "
             f"{len(cov)} techniques detected, {len(scen)} used in the scenario, "
             f"{sum(1 for t in scen if t not in cov)} scenario technique(s) without a detection.", "",
             "Load `coverage.json`, `scenario.json` or `gaps.json` into the "
             "[ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) to see them on the matrix.", ""]
    for tactic in TACTIC_ORDER + sorted(set(rows) - set(TACTIC_ORDER)):
        if tactic not in rows:
            continue
        lines += [f"## {tactic.replace('-', ' ').title()}", "", "| Technique | In scenario | Detections |", "|---|---|---|"]
        for t in sorted(set(rows[tactic])):
            d = cov.get(t, [])
            lines.append(f"| [{t}](https://attack.mitre.org/techniques/{t.replace('.', '/')}/) {names.get(t, '')} | "
                         f"{', '.join(scen.get(t, [])) or '-'} | {'<br>'.join(d) if d else '**GAP**' if t in scen else '-'} |")
        lines.append("")
    (DOCS / "coverage.md").write_text("\n".join(lines), encoding="utf-8", newline="\n")
    print(f"ATT&CK: {len(cov)} techniques covered; scenario uses {len(scen)}; "
          f"gaps: {sorted(t for t in scen if t not in cov) or 'none'}")
    print(f"Wrote {DOCS / 'coverage.json'}, scenario.json, gaps.json, coverage.md")
    _ = Path
