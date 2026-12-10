"""SOAR: normalisation, playbook matching, correlation, approvals, safety. No engines needed."""
import pytest
from jinja2.exceptions import SecurityError

from soar import actions
from soar.engine import Engine, _render, load_playbooks
from soar.models import from_sentinel, from_splunk, from_wazuh
from soar.store import Store

SPLUNK_PAYLOAD = {"search_name": "SOC Lab - LSASS Memory Dump via comsvcs.dll MiniDump", "sid": "x",
                  "result": {"Computer": "WS-FIN-07.meridian.local", "soc_severity": "critical", "soc_mitre": "T1003.001",
                             "CommandLine": r"rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump 724 C:\Users\Public\lsass.dmp full",
                             "User": r"MERIDIAN\j.harlow"}}
SPRAY_INCIDENT = {"IncidentNumber": 1, "Title": "Password spray against Entra ID from a single IP", "Severity": "Medium",
                  "Techniques": ["T1110.003"], "Entities": [{"Type": "ip", "Address": "198.51.100.77", "Value": "198.51.100.77"}]}
WAZUH_ALERT = {"rule": {"id": "5712", "level": 10, "description": "sshd: brute force trying to get access to the system. Authentication failed.",
                        "mitre": {"id": ["T1110.001"]}},
               "agent": {"name": "wazuh.manager"}, "data": {"srcip": "198.51.100.23", "dstuser": "root"},
               "full_log": "Failed password for root from 198.51.100.23 port 41234 ssh2"}


@pytest.fixture()
def eng(tmp_path, monkeypatch):
    monkeypatch.setattr(actions, "STATE", tmp_path)
    canned = {
        "successful sign-ins from the spraying IP": [{"UserPrincipalName": "a.okafor@meridianfreight.com",
                                                      "ClientAppUsed": "Authenticated SMTP"}],
        "successful logins from the attacking IP": [{"src": "198.51.100.23", "user": "deploy", "count": "1"}],
    }

    def fake_query(run, name="", **_):
        rows = canned.get(name, [])
        run.log(f"(canned) {name}: {len(rows)} row(s)", kind="query", data={"rows": rows})
        return {"count": len(rows), "rows": rows}

    monkeypatch.setitem(actions.ACTIONS, "query_splunk", fake_query)
    monkeypatch.setitem(actions.ACTIONS, "query_kql", fake_query)
    monkeypatch.setitem(actions.ACTIONS, "ai_summary", lambda run, **_: {"summary": None})
    return Engine(Store(tmp_path / "soar.db"))


def test_playbooks_load_and_use_known_actions():
    pbs = load_playbooks()
    assert {p["name"] for p in pbs} >= {"endpoint-compromise", "phishing-macro", "c2-beacon", "ssh-bruteforce",
                                        "password-spray", "web-attack"}
    for p in pbs:
        assert p["steps"] and p.get("trigger"), p["name"]


def test_normalisers_extract_entities():
    a = from_splunk(SPLUNK_PAYLOAD)
    assert a.severity == "critical" and a.techniques == ["T1003.001"] and a.hosts == ["WS-FIN-07"]
    assert "j.harlow" in a.users
    w = from_wazuh(WAZUH_ALERT)
    assert w.severity == "high" and "198.51.100.23" in w.ips and "root" in w.users
    s = from_sentinel(SPRAY_INCIDENT)
    assert s.ips == ["198.51.100.77"]


def test_spray_playbook_waits_for_approval_then_disables_user(eng, tmp_path):
    case_id = eng.handle("sentinel", SPRAY_INCIDENT)
    case = eng.store.case(case_id)
    assert case["playbook"] == "password-spray"
    assert case["status"] == "Awaiting approval"
    pending = [a for a in case["approvals"] if a["state"] == "pending"]
    assert len(pending) == 1
    assert not (tmp_path / "disabled_users.json").exists()  # nothing disruptive before a human says yes
    eng.decide(pending[0]["id"], approve=True)
    disabled = (tmp_path / "disabled_users.json").read_text()
    assert "a.okafor@meridianfreight.com" in disabled
    assert "198.51.100.77" in (tmp_path / "blocklist.json").read_text()


def test_rejected_approval_takes_no_action(eng, tmp_path):
    case_id = eng.handle("sentinel", SPRAY_INCIDENT)
    aid = [a for a in eng.store.case(case_id)["approvals"] if a["state"] == "pending"][0]["id"]
    eng.decide(aid, approve=False)
    assert not (tmp_path / "disabled_users.json").exists()


def test_alerts_on_same_host_join_one_case_and_escalate(eng):
    low = dict(SPLUNK_PAYLOAD, search_name="SOC Lab - Domain Controller or Trust Discovery with nltest",
               result=dict(SPLUNK_PAYLOAD["result"], soc_severity="medium", soc_mitre="T1482"))
    c1 = eng.handle("splunk", low)
    c2 = eng.handle("splunk", SPLUNK_PAYLOAD)
    assert c1 == c2
    case = eng.store.case(c1)
    assert len(case["alerts"]) == 2 and case["severity"] == "critical"
    assert any("escalated" in t["message"] for t in case["timeline"])


def test_ssh_bruteforce_success_raises_risk(eng):
    case_id = eng.handle("wazuh", WAZUH_ALERT)
    case = eng.store.case(case_id)
    assert case["playbook"] == "ssh-bruteforce"
    assert case["score"] >= 90


def test_block_ip_refuses_company_addresses(eng, tmp_path):
    case_id = eng.store.create_case("t", "low", "k", "x", [])

    class R:
        store, log = eng.store, staticmethod(lambda *a, **k: None)
    R.case_id = case_id
    assert actions.ACTIONS["block_ip"](R, ip="10.10.20.57") == {"blocked": None}
    assert actions.ip_kind("198.51.100.23") == "external"  # documentation range is NOT ours


def test_playbook_templates_are_sandboxed():
    with pytest.raises(SecurityError):
        _render("{{ ''.__class__.__mro__[1].__subclasses__() }}", {})


def test_web_console_pages_render(eng):
    """Every page renders (no server needed - FastAPI's test client calls the app in-process)."""
    from fastapi.testclient import TestClient

    import soar.app as web
    web._engine = eng
    case_id = eng.handle("sentinel", SPRAY_INCIDENT)
    client = TestClient(web.app)
    for path in ("/", f"/cases/{case_id}", "/kql", "/playbooks", "/simulate", "/favicon.ico", "/healthz",
                 "/api/cases", f"/api/cases/{case_id}"):
        r = client.get(path)
        assert r.status_code == 200, (path, r.status_code)
    assert "Password spray" in client.get("/").text
    pending = [a for a in eng.store.case(case_id)["approvals"] if a["state"] == "pending"][0]
    r = client.post(f"/approvals/{pending['id']}", data={"decision": "approve"}, follow_redirects=False)
    assert r.status_code == 303 and eng.store.case(case_id)["status"] != "Awaiting approval"
    web._engine = None
