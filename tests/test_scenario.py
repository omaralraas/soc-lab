"""The generated incident day is deterministic, internally consistent and safe."""
import hashlib
import ipaddress
import json
import re

from labctl import samples
from labctl.scenario.generate import generate
from labctl.scenario.model import INFRA

from .conftest import FIXED_BASE


def _sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_generation_is_deterministic(scenario_dir, tmp_path):
    generate(out=tmp_path, base=FIXED_BASE, quiet=True, write_lookups=False)
    for rel in ("splunk/sysmon.json", "kusto/SigninLogs.csv", "wazuh/auth.log", "network/lab.pcap"):
        assert _sha(scenario_dir / rel) == _sha(tmp_path / rel), rel


def test_every_attack_step_is_present(facts):
    steps = facts["attack_steps"]
    expected = {"A01-phish", "A03-macro", "A04-stager", "A05-persist", "A07-c2", "A09-uac-bypass",
                "A11-cred-dump", "A13-lateral", "A14-backdoor", "A16-dns-exfil", "A17-log-clear",
                "B01-bruteforce", "B02-valid-account", "B03-webshell", "C01-spray", "C02-spray-success"}
    assert expected <= set(steps)
    assert all(s["events"] > 0 for s in steps.values())


def test_key_facts(facts):
    f = facts["facts"]
    assert f["patient_zero"]["host"] == "WS-FIN-07"
    assert f["c2"]["domain"] == INFRA.c2_domain
    assert 800 < f["c2"]["beacons"] < 900  # ~60 s beacon from 09:32 to midnight
    assert f["ssh_bruteforce"]["compromised_account"] == "deploy"
    assert f["ssh_bruteforce"]["failed_attempts"] == 411
    assert f["password_spray"]["accounts_targeted"] == 40
    assert f["lateral_movement"]["to"] == "SRV-FILE-01"
    assert f["implant"]["sha256"] == samples.manifest()["msteamsupd.exe"]["sha256"]


def test_techniques_are_attack_ids(facts):
    for t in facts["techniques"]:
        assert re.fullmatch(r"T\d{4}(\.\d{3})?", t), t
    # ATT&CK v18+ moved these; the lab must use the current IDs
    assert "T1562.001" not in facts["techniques"] and "T1070.001" not in facts["techniques"]


def test_ground_truth_labels_do_not_leak_into_logs(scenario_dir):
    for p in list((scenario_dir / "splunk").glob("*.json")) + list((scenario_dir / "kusto").glob("*.csv")):
        text = p.read_text(encoding="utf-8")
        for leak in ('"mal":', '"step":', "A07-c2", "B01-bruteforce"):
            assert leak not in text, f"{leak} leaked into {p.name}"


def test_attacker_infrastructure_is_reserved_space():
    reserved = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
    for name, value in vars(INFRA).items():
        if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", str(value)):
            assert any(ipaddress.ip_address(value) in n for n in reserved), name
        if name.endswith("domain"):
            assert value.endswith(".test"), name


def test_same_incident_in_splunk_and_kusto(scenario_dir):
    implant = samples.manifest()["msteamsupd.exe"]["sha256"]
    sysmon = (scenario_dir / "splunk" / "sysmon.json").read_text()
    dpe = (scenario_dir / "kusto" / "DeviceProcessEvents.csv").read_text()
    assert implant.upper() in sysmon and implant in dpe
    sysmon_c2 = sum(1 for line in sysmon.splitlines()
                    if '"EventID":3' in line and INFRA.c2_ip in line and "msteamsupd.exe" in line)
    kql_c2 = sum(1 for line in (scenario_dir / "kusto" / "DeviceNetworkEvents.csv").read_text().splitlines()
                 if INFRA.c2_ip in line and "msteamsupd.exe" in line)
    assert sysmon_c2 == kql_c2 > 800


def test_splunk_payloads_are_valid_hec_events(scenario_dir):
    for p in (scenario_dir / "splunk").glob("*.json"):
        if p.name == "manifest.json":
            continue
        for line in p.read_text(encoding="utf-8").splitlines()[:200]:
            ev = json.loads(line)
            assert {"time", "host", "sourcetype", "index", "event"} <= set(ev)
