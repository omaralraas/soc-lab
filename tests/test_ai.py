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

    def chat(self, system, messages, max_tokens=2048, attempt=1):
        self.system = system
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
@pytest.mark.parametrize("question,expected", [
    ("How many failed sign-ins with ResultType 50126 came from each IP address in SigninLogs? "
     "Show the busiest IPs first.", "198.51.100.77"),
    ("Which devices made network connections to the domain sync.cloudmetrics-api.test, and how many "
     "connections each?", "ws-fin-07"),
])
def test_local_model_answers_everyday_questions(question, expected):
    """Everyday analyst questions the local model answers reliably (deterministic first attempt).

    Harder multi-step logic (e.g. "count accounts per IP, then filter") can defeat a 7B model even with
    the repair hints - lesson 13 shows that failure mode on purpose. Judge AI output, don't trust it.
    """
    res = assistant.generate_query("kql", question)
    assert res["valid"] and any(expected in str(r).lower() for r in res["preview"]), res["query"]


def test_fabricated_data_is_rejected_and_sent_back(monkeypatch, no_schema):
    """A query that invents its rows (datatable) must not be reported as valid."""
    monkeypatch.setattr(assistant, "run_query", lambda lang, q: [{"TableName": "SigninLogs", "Rows": 92}])
    fake = '```kql\nlet t = datatable(table_name:string, row_count:int) ["SigninLogs", 700];\nt | order by row_count desc\n```'
    real = "```kql\nunion withsource=TableName * | summarize Rows = count() by TableName | order by Rows desc\n```"
    llm = FakeLLM([fake, real])
    res = assistant.generate_query("kql", "list all tables ordered by row count", backend=llm)
    assert res["valid"] and res["attempts"] == 2 and "union" in res["query"]
    assert "invents its own data" in llm.calls[1]


def test_fabricated_data_that_never_gets_fixed_is_not_valid(monkeypatch, no_schema):
    monkeypatch.setattr(assistant, "run_query", lambda lang, q: pytest.fail("fabricated query must not be run"))
    spl = "```spl\n| makeresults count=3 | eval index=\"sysmon\", count=999\n```"
    res = assistant.generate_query("spl", "how many events per index?", backend=FakeLLM([spl] * 4))
    assert res["valid"] is False and "fabricates" in res["engine_error"]


def test_literal_values_are_fine_when_the_question_asks_for_them(monkeypatch, no_schema):
    monkeypatch.setattr(assistant, "run_query", lambda lang, q: [{"decoded": "IEX ..."}])
    q = '```kql\nprint decoded = base64_decode_tostring("SQBFAFgA")\n```'
    res = assistant.generate_query("kql", "decode this base64 string: SQBFAFgA", backend=FakeLLM([q]))
    assert res["valid"] and res["attempts"] == 1


def test_helper_knows_the_lab_and_follow_ups(monkeypatch, no_schema):
    monkeypatch.setattr(assistant, "run_query", lambda lang, q: [{"n": 1}])
    llm = FakeLLM(["```kql\nSigninLogs | take 5\n```"])
    assistant.generate_query("kql", "now only failures", backend=llm,
                             history=[{"question": "sign-ins per user", "lang": "kql", "query": "SigninLogs | summarize count() by UserPrincipalName"}])
    assert "query-writing helper" in llm.system and "Meridian Freight" in llm.system and "WS-FIN-07" in llm.system
    assert "sign-ins per user" in llm.calls[0]  # earlier turn passed along for the follow-up


def test_language_must_be_named_in_each_request():
    from ai.context import language_in
    assert language_in("kql: failed sign-ins per IP") == ("kql", "failed sign-ins per IP")
    assert language_in("SPL top processes by count") == ("spl", "top processes by count")
    assert language_in("failed sign-ins per IP in kql please") == ("kql", "failed sign-ins per IP in kql please")
    assert language_in("failed sign-ins per IP")[0] is None          # no language: the helper must ask
    assert language_in("in splunk, top processes")[0] is None         # tool names don't count, only SPL/KQL
    assert language_in("translate this spl to kql")[0] is None        # both named: ambiguous, ask


def test_cli_hides_result_rows_unless_asked(monkeypatch, capsys):
    import argparse
    monkeypatch.setattr(assistant, "get_backend", lambda *a, **k: FakeLLM([]))
    monkeypatch.setattr(assistant, "_copy_to_clipboard", lambda text: False)
    monkeypatch.setattr(assistant, "generate_query", lambda *a, **k: {
        "query": "SigninLogs | take 1", "valid": True, "rows": 1, "attempts": 1, "engine_error": None,
        "explanation": "", "preview": [{"UserPrincipalName": "SECRET-ROW"}]})
    base = dict(spl=False, kql=False, to=None, no_run=False, backend="auto", model=None)
    assert assistant.cli(argparse.Namespace(words=["failed", "sign-ins"], show=False, **base)) == 1
    assert "Which language - SPL or KQL?" in capsys.readouterr().out     # no language named: ask, no query
    assistant.cli(argparse.Namespace(words=["kql:", "failed", "sign-ins"], show=False, **base))
    out = capsys.readouterr().out
    assert "SigninLogs | take 1" in out and "SECRET-ROW" not in out and "Run it yourself" in out
    assistant.cli(argparse.Namespace(words=["kql", "failed", "sign-ins"], show=True, **base))
    assert "SECRET-ROW" in capsys.readouterr().out
