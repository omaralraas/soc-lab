"""Detection content: Sigma converts cleanly, YARA is precise, Suricata/Zeek files are sane.

Engine-backed checks (does each converted query return the expected number of hits on the
scenario?) are marked `splunk` / `kusto` and run when those stacks are up.
"""
import re
from pathlib import Path

import pytest
import yaml

from labctl import DETECTIONS
from labctl.sigma import convert_all

EXPECT = yaml.safe_load((Path(__file__).parent / "expectations.yml").read_text())["sigma"]


@pytest.fixture(scope="module")
def converted():
    return convert_all()


def test_every_sigma_rule_converts(converted):
    assert len(converted) >= 20
    errors = {r.slug: r.error for r in converted if r.error}
    assert not errors, errors
    for r in converted:
        assert r.spl, r.slug


def test_every_sigma_rule_has_attack_tags_and_expectation(converted):
    for r in converted:
        assert r.techniques, f"{r.slug} has no ATT&CK technique tag"
        assert r.slug in EXPECT, f"add {r.slug} to tests/expectations.yml"


def test_windows_rules_have_kql(converted):
    for r in converted:
        if r.path.parts[-3:-1][0] in ("windows",) or "windows" in r.path.parts:
            assert r.kql, f"{r.slug} should convert to KQL"


def test_sigma_ids_are_unique(converted):
    ids = [r.rule_id for r in converted]
    assert len(ids) == len(set(ids))


@pytest.mark.splunk
@pytest.mark.parametrize("slug", sorted(EXPECT))
def test_sigma_rule_hits_in_splunk(converted, slug):
    from labctl.engines import Splunk
    rule = next(r for r in converted if r.slug == slug)
    want = EXPECT[slug].get("splunk")
    if want is None or not rule.spl:
        pytest.skip("no Splunk expectation")
    assert len(Splunk().search(rule.spl)) == want


@pytest.mark.kusto
@pytest.mark.parametrize("slug", sorted(s for s, e in EXPECT.items() if "kusto" in e))
def test_sigma_rule_hits_in_kusto(converted, slug):
    from labctl.engines import Kusto
    rule = next(r for r in converted if r.slug == slug)
    assert len(Kusto().query(rule.kql)) == EXPECT[slug]["kusto"]


# ----------------------------------------------------------------------------- YARA
def test_yara_samples_match_precisely():
    from labctl import samples
    from labctl.yara_scan import compile_rules, match_bytes
    rules = compile_rules()
    for name, meta in samples.manifest().items():
        hits = match_bytes(samples.load(name), rules)
        if meta["malicious"]:
            assert hits, f"no YARA rule matched malicious sample {name}"
        else:
            assert not hits, f"false positive on benign sample {name}: {hits}"


def test_yara_rules_have_metadata():
    for p in (DETECTIONS / "yara").glob("*.yar"):
        text = p.read_text()
        assert "description =" in text and "mitre_attack =" in text, p.name


# ----------------------------------------------------------------------------- Suricata / Zeek
def test_suricata_rules_have_unique_lab_sids_and_attack_metadata():
    sids = []
    for line in (DETECTIONS / "suricata" / "lab.rules").read_text().splitlines():
        if not line.startswith("alert"):
            continue
        sid = int(re.search(r"sid:(\d+);", line).group(1))
        assert 9000000 <= sid < 9000100
        assert "mitre_technique_id" in line
        sids.append(sid)
    assert len(sids) == len(set(sids)) >= 8


# ----------------------------------------------------------------------------- Wazuh XML
def test_wazuh_rule_files_are_well_formed_xml():
    """Wazuh refuses to start on malformed rules; catch that before it reaches the manager."""
    import xml.etree.ElementTree as ET
    for p in (DETECTIONS / "wazuh").glob("*.xml"):
        ET.fromstring(f"<root>{p.read_text(encoding='utf-8')}</root>")  # raises on a stray tag


def test_wazuh_rule_ids_are_unique_and_in_lab_range():
    ids = re.findall(r'<rule id="(\d+)"', (DETECTIONS / "wazuh" / "local_rules.xml").read_text())
    assert len(ids) == len(set(ids))
    assert all(100000 <= int(i) < 120000 for i in ids)
