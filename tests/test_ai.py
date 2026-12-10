"""AI assistant: the generate -> validate -> repair loop, safety guards, playbook validation.

Unit tests use a scripted fake model, so they run without Ollama/Claude. The `ai`-marked test
asks the real local model a question and checks the validated answer.
"""
import pytest

from ai import assistant


class FakeLLM:
    name, model = "fake", "scripted"

    def __init__(self, replies):
        self.replies, self.calls = list(replies), []

    def chat(self, system, messages, max_tokens=2048):
        self.calls.append(messages[-1]["content"])
        return self.replies.pop(0)


@pytest.fixture()
def no_schema(monkeypatch):
    monkeypatch.setattr(assistant, "kql_context", lambda q: "TABLE SigninLogs(IPAddress:string)")
    monkeypatch.setattr(assistant, "spl_context", lambda q: "index=linux fields: src; user")
    monkeypatch.setattr(assistant, "repair_hint", lambda *a, **k: "")


def test_engine_error_is_fed_back_and_fixed(monkeypatch, no_schema):
    from labctl.engines import QueryError
    calls = []

    def fake_run(lang, q):
        calls.append(q)
        if "IpAddress" in q:
            raise QueryError("Failed to resolve scalar expression named 'IpAddress'")
        return [{"IPAddress": "198.51.100.77"}]
    monkeypatch.setattr(assistant, "run_query", fake_run)
    llm = FakeLLM(["```kql\nSigninLogs | summarize by IpAddress\n```", "```kql\nSigninLogs | summarize by IPAddress\n```"])
    res = assistant.generate_query("kql", "spray?", backend=llm)
    assert res["valid"] and res["attempts"] == 2 and res["rows"] == 1
    assert "IpAddress" in llm.calls[1]  # the engine's error went back to the model


def test_destructive_spl_is_never_executed(monkeypatch):
    from labctl import engines
    monkeypatch.setattr(engines.Splunk, "search", lambda *a, **k: pytest.fail("must not reach Splunk"))
    for q in ("index=sysmon | delete", "index=x | outputlookup soclab_assets", "index=x | sendemail to=a@b.c",
              "| rest /services/apps/local"):
        with pytest.raises(PermissionError):
            assistant.run_query("spl", q)
    with pytest.raises(PermissionError):
        assistant.run_query("kql", ".drop table SigninLogs")


def test_refused_query_is_rewritten(monkeypatch, no_schema):
    monkeypatch.setattr(assistant, "run_query", lambda lang, q: (_ for _ in ()).throw(PermissionError("refused"))
                        if "delete" in q else [{"n": 1}])
    llm = FakeLLM(["```spl\nindex=linux | delete\n```", "```spl\nindex=linux | stats count\n```"])
    res = assistant.generate_query("spl", "x", backend=llm)
    assert res["valid"] and "delete" not in res["query"]


def test_playbook_validation_catches_unknown_actions_and_bad_templates():
    good = """name: t\ntitle: T\ntrigger: {title_any: [x]}\nsteps:\n  - {id: a, action: extract_iocs}\n"""
    assert assistant._validate_playbook(good)[1] == []
    bad = """name: t\ntitle: T\ntrigger: {title_any: [x]}\nsteps:\n  - {id: a, action: launch_missiles}\n  - id: b\n    action: notify\n    when: "ctx.score >>> 3"\n"""
    errs = assistant._validate_playbook(bad)[1]
    assert any("launch_missiles" in e for e in errs) and any("when" in e for e in errs)


@pytest.mark.ai
@pytest.mark.kusto
def test_local_model_answers_a_spray_question():
    res = assistant.generate_query("kql", "Which IP addresses tried wrong passwords against more than 10 different "
                                          "accounts in SigninLogs, and how many accounts each?")
    assert res["valid"] and any("198.51.100.77" in str(r) for r in res["preview"])


def test_shipped_playbooks_pass_the_validator():
    """The validator used for AI drafts must accept every playbook the lab ships."""
    from soar import PLAYBOOKS
    for p in PLAYBOOKS.glob("*.yml"):
        assert assistant._validate_playbook(p.read_text(encoding="utf-8"))[1] == [], p.name
