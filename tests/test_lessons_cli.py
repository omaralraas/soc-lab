"""`lab lesson`: which services each lesson starts and stops (planning only - nothing is started)."""
import pytest

from labctl import lessons


@pytest.fixture()
def folder(tmp_path):
    (tmp_path / "03-splunk-spl-triage.md").write_text("# 03 Splunk\n```spl\nindex=sysmon\n```\n```kql norun\nX\n```\n")
    (tmp_path / "04-kql.md").write_text("# 04 KQL\n```kql\nSigninLogs\n```\n")
    (tmp_path / "07-rita.md").write_text("# 07 RITA\n```spl\nindex=zeek\n```\n```kql\nZeek_Conn_CL\n```\n")
    (tmp_path / "10-yara.md").write_text("# 10 YARA\n```powershell\n.\\lab yara\n```\n")
    return tmp_path


def test_needs_come_from_query_blocks_and_extras(folder, monkeypatch):
    monkeypatch.setenv("LAB_AI_BACKEND", "anthropic")
    assert lessons.needs("03", folder) == ["splunk"]             # kql norun block doesn't count
    assert lessons.needs("04", folder) == ["kusto", "soar"]       # KQL console is in the SOAR app
    assert lessons.needs("07", folder) == ["splunk", "kusto", "rita", "soar"]
    assert lessons.needs("10", folder) == []                      # YARA runs locally
    assert lessons.needs("13", folder) == ["soar"]                # file missing: extras still apply


def test_lesson_13_starts_the_local_model_unless_claude_is_chosen(folder, monkeypatch):
    monkeypatch.setenv("LAB_AI_BACKEND", "ollama")
    assert lessons.needs("13", folder) == ["ai", "soar"]
    monkeypatch.setenv("LAB_AI_BACKEND", "anthropic")
    assert lessons.needs("13", folder) == ["soar"]


def test_plan_stops_what_the_lesson_does_not_use(folder):
    p = lessons.plan("03", {"splunk", "kusto", "wazuh", "ai", "soar"}, folder)
    assert p["need"] == ["splunk"] and p["stop"] == ["kusto", "wazuh", "ai", "soar"]


def test_lesson_numbers_are_normalised():
    assert lessons.norm("3") == "03" and lessons.norm(12) == "12"
    with pytest.raises(SystemExit):
        lessons.norm("x")
