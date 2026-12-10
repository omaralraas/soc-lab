"""Wazuh: each custom rule fires on the scenario's own log lines (via the manager's logtest API)."""
import pytest

from labctl import OUT

pytestmark = pytest.mark.wazuh


def _lines(name, *needles):
    text = (OUT / "wazuh" / name).read_text(encoding="utf-8").splitlines()
    return [line for line in text if all(n in line for n in needles)]


CASES = [
    ("windows-eventchannel.json", ("comsvcs", '"eventID":"1"'), "json", "100111"),
    ("windows-eventchannel.json", ('"eventID":"10"', "lsass"), "json", "100130"),
    ("windows-eventchannel.json", ("ms-settings", '"eventID":"13"'), "json", "100120"),
    ("windows-eventchannel.json", ('"eventID":"4728"',), "json", "100150"),
    ("windows-eventchannel.json", ('"eventID":"1102"',), "json", "100151"),
    ("windows-eventchannel.json", ("psexec.c", "pe.exe", '"eventID":"1"'), "json", "100113"),
    ("windows-eventchannel.json", ("Set-MpPreference",), "json", "100112"),
    ("nginx-access.log", ("img.php?c=",), "apache", "100210"),
    ("nginx-access.log", ("Nikto",), "apache", "100211"),
]


@pytest.mark.parametrize("fname,needles,fmt,rule_id", CASES, ids=[c[3] for c in CASES])
def test_custom_rule_fires(fname, needles, fmt, rule_id):
    from labctl.wazuh import logtest
    line = _lines(fname, *needles)[0]
    out = logtest([line], location=f"/var/log/lab/{fname}", log_format=fmt)[0]
    assert out.get("rule", {}).get("id") == rule_id, out.get("rule")


def test_dns_burst_escalates_to_frequency_rule():
    from labctl.wazuh import logtest
    lines = _lines("windows-eventchannel.json", "exfil-dns", '"eventID":"22"')[:25]
    ids = {o.get("rule", {}).get("id") for o in logtest(lines, location="/var/log/lab/windows-eventchannel.json",
                                                         log_format="json")}
    assert {"100140", "100141"} <= ids


def test_ssh_bruteforce_then_success_uses_builtin_rules():
    from labctl.wazuh import logtest
    brute = _lines("auth.log", "198.51.100.23")
    ids = {o.get("rule", {}).get("id") for o in logtest(brute[:60] + [b for b in brute if "Accepted" in b][:1])}
    assert {"5763", "40112"} <= ids  # brute force (active response trigger) + "failures followed by a success"
