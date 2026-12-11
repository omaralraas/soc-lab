"""AI-assisted SPL / KQL / playbooks - with the guard rails a SOC needs.

The pattern (worth copying into real work):
  1. GROUND   send the model the real schema + sample rows, not just the question
  2. GENERATE ask for one query in a fenced block
  3. VALIDATE run it on the real engine (read-only); feed errors / empty results back
  4. REVIEW   a human reads the query before trusting the answer - the model can be confidently wrong

Generated SPL that could change data (delete, outputlookup, collect, sendemail, script...) is
refused before it reaches Splunk. KQL goes to the read-only query endpoint. Playbook drafts are
validated and saved to soar/playbooks/drafts/ - never activated automatically.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import yaml

from .context import ASK_LANGUAGE, ROLE, briefing, language_in
from .llm import get_backend
from .schema import kql_context, spl_context

UNSAFE_SPL = re.compile(r"\|\s*(delete|outputlookup|outputcsv|collect|mcollect|meventcollect|sendemail|sendalert|"
                        r"script|run|tscollect|dbxoutput|rest)\b", re.I)
FENCE = re.compile(r"```(?:[a-zA-Z0-9_-]*)\s*\n(.*?)```", re.S)
# queries that make up their own rows instead of reading the lab's data (a classic LLM failure: the query
# runs, returns rows, and every number is invented)
FABRICATED = {
    "kql": re.compile(r"\bdatatable\s*\(|(^|\|)\s*print\b|(^|\|)\s*range\s+\w+\s+from\b", re.I | re.M),
    "spl": re.compile(r"(^|\|)\s*makeresults\b", re.I | re.M),
}
# ...unless the analyst actually asked for literal values (decode a string, build test data, etc.)
LITERAL_OK = re.compile(r"\b(datatable|makeresults|print|sample data|test data|fake data|example data|mock|"
                        r"decode|base64|calculate|convert this)\b", re.I)
FABRICATED_FEEDBACK = ("Your query invents its own data ({what}) instead of reading the lab's tables, so every number "
                       "in it is made up. Query the real data. Tip: to cover every table use "
                       "`union withsource=TableName *` in KQL, or `| tstats count where index=* by index sourcetype` in SPL.")

SYSTEM = {
    "kql": """You are a senior detection engineer writing KQL for Microsoft Sentinel and Defender XDR advanced hunting.
Write ONE KQL query that answers the analyst's question using ONLY the tables, functions and columns provided.
Rules: no control commands (lines starting with '.'); prefer summarize/project for readable output; use =~ / has / in~
for case-insensitive matching; do not add time filters unless asked; never invent columns; never invent data
(no datatable/print/range with typed-in values - always read the real tables; across all tables use
`union withsource=TableName *`).
Answer with the query in a single ```kql code block, then ONE short sentence explaining it.

Examples of good answers (different data than the question):
Q: Which folders did Office applications write files to, and how many files each?
```kql
DeviceFileEvents
| where InitiatingProcessFileName in~ ("excel.exe", "winword.exe")
| summarize Files = count(), Devices = dcount(DeviceName) by Folder = tostring(split(FolderPath, @"\")[2])
| order by Files desc
```
Q: Which parent processes started PowerShell, on how many devices?
```kql
DeviceProcessEvents
| where FileName =~ "powershell.exe"
| summarize Devices = dcount(DeviceName), Runs = count() by InitiatingProcessFileName
| order by Runs desc
```
Q: How many rows does each table have, most first?
```kql
union withsource=TableName *
| summarize Rows = count() by TableName
| order by Rows desc
```
Notes: to count things PER something, put it after `by` in summarize. Column names differ between tables (IPAddress vs IpAddress vs RemoteIP): copy them exactly from the TABLE line.""",
    "spl": """You are a senior Splunk detection engineer writing SPL for Splunk Enterprise.
Write ONE SPL search that answers the analyst's question using ONLY the indexes, sourcetypes, fields, macros and
lookups provided. Rules: start with index=... (or a provided macro); prefer stats/table for readable output; never use
delete, outputlookup, collect, sendemail, script or rest; do not add earliest/latest unless asked; never invent fields;
never invent data with makeresults - always search the real indexes (across all of them: `| tstats count where
index=* by index sourcetype`).
Answer with the search in a single ```spl code block, then ONE short sentence explaining it.

Examples of good answers (different data than the question):
Q: Which client IPs got the most 404 responses from the web server?
```spl
index=web sourcetype=access_combined status=404
| stats count AS not_found dc(uri_path) AS paths by clientip
| sort - not_found
```
Q: Which parent processes started PowerShell, on how many hosts?
```spl
index=sysmon EventID=1 Image="*\\powershell.exe"
| stats count AS runs dc(Computer) AS hosts by ParentImage
| sort - runs
```
Notes: to count things PER something, put it after `by` in stats. Field names differ per sourcetype: copy them exactly from the fields list.""",
}


def _extract(text: str) -> tuple[str, str]:
    m = FENCE.search(text)
    if m:
        return m.group(1).strip(), FENCE.sub("", text).strip()
    return text.strip(), ""


def run_query(lang: str, query: str) -> list[dict]:
    from labctl.engines import Kusto, Splunk
    if lang == "spl":
        if UNSAFE_SPL.search(query):
            raise PermissionError("refused: the search uses a command that can modify data or call out "
                                  "(delete/outputlookup/collect/sendemail/script/rest...)")
        return Splunk().search(query, earliest="0", limit=5000)
    if query.lstrip().startswith("."):
        raise PermissionError("refused: control commands are not allowed")
    return Kusto().query(query)


KQL_MISUSE = [  # common small-model mistakes -> what to do instead
    (r"\bcountof\s*\(", "countof() counts occurrences of a substring inside a string. To count distinct things use "
                         "dcount(x) inside summarize; to count items in an array use array_length(arr)."),
    (r"count\s*\(\s*distinct", "KQL has no COUNT(DISTINCT x): use dcount(x) inside summarize."),
    (r"\bgroup\s+by\b", "KQL has no GROUP BY: use `| summarize ... by col`."),
    (r"\bhaving\b", "KQL has no HAVING: filter with `| where` after summarize."),
    (r"\blike\s+'", "KQL has no LIKE: use contains / startswith / endswith / matches regex."),
    (r"\blen\s*\(", "Use strlen() for strings and array_length() for arrays."),
    (r"\bselect\b.+\bfrom\b", "This is SQL. KQL starts with the table name, then | where | summarize | project."),
    (r"\w+\s+union\b|withsource\b.*\bwithsource\b",
     "union syntax: the query STARTS with union, `withsource=TableName` appears once, tables are comma-separated: "
     "`union withsource=TableName *` (every table) or `union withsource=TableName SigninLogs, Syslog`."),
]


def _close(name: str, candidates: list[str]) -> list[str]:
    import difflib
    low = {c.lower(): c for c in candidates}
    hits = [low[m] for m in difflib.get_close_matches(name.lower(), list(low), n=3, cutoff=0.6)]
    return hits


def repair_hint(lang: str, query: str, question: str, error: str | None) -> str:
    """Deterministic help for small models: map unknown names to the closest real ones."""
    from .schema import KQL_HINTS, SPL_HINTS, _pick, _spl_fields, kusto_schema
    tips = []
    if lang == "kql":
        for pat, tip in KQL_MISUSE:
            if re.search(pat, query, re.I) or (error and re.search(pat, error, re.I)):
                tips.append(tip)
        if re.search(r'(=~|==|!=|!~|in~?\s*\()\s*"[^"]*\*', query):
            tips.append('KQL has no wildcards in ==, =~ or in(): "*\\EXCEL.EXE" never matches. Use endswith "\\EXCEL.EXE" '
                        '(SPL "*X"), startswith (SPL "X*") or contains / has (SPL "*X*").')
        sch = kusto_schema()["tables"]
        picked = [t for t in _pick(question, KQL_HINTS, []) if t in sch]
        cols = sorted({c for t in (picked or sch) for c, _ in sch[t]})
        if error:
            for name in re.findall(r"named '([A-Za-z_][\w]*)'|column '([A-Za-z_][\w]*)'", error):
                name = next(n for n in name if n)
                close = _close(name, cols) or _close(name, list(sch))
                if close:
                    tips.append(f"'{name}' does not exist here. Did you mean: {', '.join(close)}?")
    else:
        fields = []
        for idx, st in _pick(question, SPL_HINTS, []):
            try:
                fields += [f.split(" (")[0] for f in _spl_fields(idx, st)]
            except Exception:  # noqa: BLE001
                pass
        used = set(re.findall(r"\b([A-Za-z_][\w.]*)\s*(?:!?=|IN\s*\()", query)) | set(
            re.findall(r"\bby\s+([\w.]+(?:\s*,?\s*[\w.]+)*)", query))
        known = {f.lower() for f in fields} | {"index", "sourcetype", "source", "host", "count", "_time"}
        for u in used:
            for name in re.split(r"[\s,]+", u):
                if name and name.lower() not in known and not name.isdigit() and fields:
                    close = _close(name, fields)
                    if close:
                        tips.append(f"field '{name}' is not in this data. Did you mean: {', '.join(close)}?")
    return " ".join(dict.fromkeys(tips))


def diagnose_empty_spl(query: str) -> str:
    """Add the base-search filters one by one and report the one that empties the result."""
    from labctl.engines import Splunk
    base = query.split("|")[0]
    toks = re.findall(r'([A-Za-z_][\w.]*)\s*=\s*("[^"]*"|[^\s()]+)', base)
    scope = " ".join(f"{k}={v}" for k, v in toks if k in ("index", "sourcetype", "source")) or "index=*"
    applied = []
    for k, v in toks:
        if k in ("index", "sourcetype", "source"):
            continue
        try:
            n = int(Splunk().search(f"{scope} {' '.join(applied)} {k}={v} | head 1 | stats count", earliest="0")[0]["count"])
        except Exception:  # noqa: BLE001
            return ""
        if n == 0:
            prev = " ".join(applied) or "(no other filters)"
            return f"Adding the filter {k}={v} to {prev} leaves 0 events - that combination never occurs; drop or change it."
        applied.append(f"{k}={v}")
    return ""


def _kql_stages(query: str) -> list[str]:
    """Split a KQL query on top-level pipes (not inside strings, brackets or parentheses)."""
    stages, buf, depth, quote = [], "", 0, None
    for ch in query:
        if quote:
            buf += ch
            if ch == quote:
                quote = None
            continue
        if ch in "\"'":
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "|" and depth == 0:
            stages.append(buf.strip())
            buf = ""
            continue
        buf += ch
    stages.append(buf.strip())
    return [st for st in stages if st]


def diagnose_empty_kql(query: str) -> str:
    """Run the pipeline one stage at a time; report the stage that empties it plus a row from just before."""
    from labctl.engines import Kusto
    if query.lstrip().startswith("let ") or ";" in query:
        return ""  # multi-statement queries: skip (keep it simple and safe)
    stages = _kql_stages(query)
    for i in range(1, len(stages)):
        before = " | ".join(stages[:i])
        try:
            rows_before = Kusto().query(f"{before} | take 3")
            n_after = Kusto().query(" | ".join(stages[: i + 1]) + " | count")[0]["Count"]
        except Exception:  # noqa: BLE001
            return ""
        if rows_before and n_after == 0:
            sample = "; ".join(f"{k}={_short(v)}" for k, v in rows_before[0].items())[:600]
            return (f"Rows disappear at the stage `| {stages[i]}`. Just before it a row looks like: {sample}. "
                    "Compare that row with what this stage expects (which column, which value, which type).")
    return ""


def _short(v, n=60) -> str:
    t = json.dumps(v, default=str) if isinstance(v, (dict, list)) else str(v)
    return t if len(t) <= n else t[:n] + "..."


def generate_query(lang: str, question: str, run: bool = True, max_attempts: int = 4, backend=None,
                   source_query: str | None = None, source_lang: str | None = None,
                   history: list[dict] | None = None) -> dict:
    """Write a query for `question`, check it on the real engine, repair it if needed.

    `history` = earlier turns of a chat session ([{"question", "lang", "query"}]) so follow-ups like
    "now only for WS-FIN-07" work.
    """
    from labctl.engines import QueryError
    lang = lang.lower()
    llm = backend or get_backend()
    # pick the schema from the whole conversation, so follow-ups ("now only failures") keep their tables
    context_text = question + "".join(f" {h['question']} {h['query']}" for h in (history or [])[-3:])
    if source_query:
        context_text += " " + source_query
    ctx = kql_context(context_text) if lang == "kql" else spl_context(context_text)
    mapping = ("\nSPL->KQL notes: SPL wildcards become endswith/startswith/contains (KQL == and =~ have no wildcards). "
               "Sysmon fields map to Defender columns: Image->FolderPath (FileName = just the exe), ParentImage->"
               "InitiatingProcessFolderPath / InitiatingProcessFileName, CommandLine->ProcessCommandLine, "
               "Computer->DeviceName (lower-case FQDN), User->AccountName. stats count by -> summarize count() by. "
               "Or use the Sysmon() function, which keeps the Sysmon field names." if source_query and lang == "kql" else
               "\nKQL->SPL notes: summarize -> stats, project -> table, endswith X -> field=\"*X\", has/contains -> "
               "\"*X*\". Defender columns map back to Sysmon fields (FolderPath->Image, ProcessCommandLine->CommandLine, "
               "DeviceName->Computer)." if source_query else "")
    earlier = ""
    if history:
        earlier = "Earlier in this session (the new request may build on these):\n" + "\n".join(
            f"- request: {h['question']}\n  {h['lang'].upper()} query:\n```\n{h['query']}\n```" for h in history[-3:]) + "\n\n"
    task = (f"Translate this {source_lang.upper()} query to {lang.upper()} (same logic, same output columns where "
            f"possible):\n```\n{source_query}\n```\nWhat it is for: {question}{mapping}" if source_query else
            f"{earlier}Request: {question}")
    system = f"{ROLE}\n\n{SYSTEM[lang]}\n\n{briefing()}"
    messages = [{"role": "user", "content": f"Schema and sample data:\n{ctx}\n\n{task}"}]
    result = {"backend": llm.name, "model": llm.model, "query": "", "valid": False, "rows": 0, "attempts": 0,
              "engine_error": None, "explanation": "", "preview": []}
    empty_warnings = 0
    for attempt in range(1, max_attempts + 1):
        reply = llm.chat(system, messages, attempt=attempt)
        query, explanation = _extract(reply)
        result.update(query=query, explanation=explanation, attempts=attempt)
        fake = FABRICATED[lang].search(query)
        if fake and not LITERAL_OK.search(question):
            what = fake.group(0).strip(" |")
            result.update(valid=False, rows=0, preview=[],
                          engine_error=f"rejected: the query fabricates its own data ({what}) instead of reading the tables")
            messages += [{"role": "assistant", "content": reply},
                         {"role": "user", "content": FABRICATED_FEEDBACK.format(what=what) + f"\nQuestion: {question}"}]
            continue
        if not run:
            result["valid"] = None
            return result
        try:
            rows = run_query(lang, query)
        except PermissionError as e:
            result["engine_error"] = str(e)
            messages += [{"role": "assistant", "content": reply},
                         {"role": "user", "content": f"{e}. Rewrite it as a read-only search."}]
            continue
        except QueryError as e:
            result["engine_error"] = str(e)[:1500]
            hint = repair_hint(lang, query, context_text, str(e))
            messages += [{"role": "assistant", "content": reply},
                         {"role": "user", "content": f"The engine rejected it with this error:\n{str(e)[:1500]}\n"
                                                     f"{hint}\nFix the query. Use only the provided tables/fields."}]
            continue
        result.update(valid=True, rows=len(rows), preview=rows[:10], engine_error=None)
        if rows or empty_warnings >= 2 or attempt == max_attempts:
            return result
        empty_warnings += 1
        diag = diagnose_empty_spl(query) if lang == "spl" else diagnose_empty_kql(query)
        hint = (diag + " " + repair_hint(lang, query, context_text, None)).strip()
        if diag:  # we know where the rows vanish: no "maybe 0 is right" escape hatch
            fb = (f"It ran but returned 0 rows. {hint}\nRe-read the question: {question}\n"
                  "Rewrite that stage so it answers the question.")
        else:
            fb = (f"{hint} It ran but returned 0 rows. Check the field names and values against the sample rows "
                  "(case, exact strings, string vs number). If 0 rows is truly the right answer, return the same "
                  "query again.")
        messages += [{"role": "assistant", "content": reply}, {"role": "user", "content": fb}]
    return result


def explain(query: str, backend=None) -> str:
    llm = backend or get_backend()
    lang = "KQL" if re.search(r"^\s*[A-Z][A-Za-z_]+\s*(\n|\|)", query) and "index=" not in query else "SPL"
    return llm.chat("You are a patient SOC mentor. Explain queries to a junior analyst.",
                    [{"role": "user", "content": f"Explain this {lang} query step by step (one bullet per pipe stage), "
                                                 f"then say what a hit would mean for an analyst and one way it could "
                                                 f"produce false positives.\n```\n{query}\n```"}])


def triage(alert_text: str, backend=None) -> str:
    llm = backend or get_backend()
    return llm.chat("You are a tier-2 SOC analyst coaching a tier-1 analyst. Be concrete and brief.",
                    [{"role": "user", "content":
                      "Triage this alert from the Meridian Freight lab. Give: 1) what happened in plain words, "
                      "2) likely MITRE ATT&CK technique IDs, 3) true/false positive leaning and why, "
                      "4) the next 5 checks, each with an SPL search (indexes: sysmon, wineventlog, linux, web, zeek, "
                      "suricata, azure, email) AND a KQL query (tables: DeviceProcessEvents, DeviceNetworkEvents, "
                      "SecurityEvent, SigninLogs, Syslog, EmailEvents). Mark the queries as untested.\n\n" + alert_text}])


# ----------------------------------------------------------------------------- playbooks
def _validate_playbook(text: str) -> tuple[dict | None, list[str]]:
    from soar.actions import ACTIONS
    from soar.engine import _env
    errs = []
    try:
        pb = yaml.safe_load(text)
    except yaml.YAMLError as e:
        return None, [f"YAML does not parse: {e}"]
    if not isinstance(pb, dict):
        return None, ["top level must be a mapping"]
    for key in ("name", "title", "trigger", "steps"):
        if key not in pb:
            errs.append(f"missing key: {key}")
    ids = set()
    for i, s in enumerate(pb.get("steps") or []):
        if not isinstance(s, dict) or "action" not in s or "id" not in s:
            errs.append(f"step {i} needs 'id' and 'action'")
            continue
        if s["action"] not in ACTIONS:
            errs.append(f"step {s['id']}: unknown action {s['action']!r}")
        if s["id"] in ids:
            errs.append(f"duplicate step id {s['id']}")
        ids.add(s["id"])
        for k in ("when", "foreach"):
            if s.get(k):
                try:
                    _env.compile_expression(s[k])
                except Exception as e:  # noqa: BLE001
                    errs.append(f"step {s['id']}: bad {k} expression: {e}")
        for v in _strings(s.get("with", {})):
            if "{{" in v or "{%" in v:
                try:
                    _env.from_string(v)
                except Exception as e:  # noqa: BLE001
                    errs.append(f"step {s['id']}: bad template {v[:60]!r}: {e}")
    return pb, errs


def _strings(value):
    """Every string inside a nested `with:` block (walk the structure; never re-parse JSON text)."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for v in value.values():
            yield from _strings(v)
    elif isinstance(value, list):
        for v in value:
            yield from _strings(v)


def draft_playbook(description: str, backend=None, max_attempts: int = 3) -> dict:
    from soar import PLAYBOOKS
    from soar.actions import ACTIONS
    llm = backend or get_backend()
    example = (PLAYBOOKS / "ssh-bruteforce.yml").read_text(encoding="utf-8")
    spec = (Path(__file__).resolve().parent.parent / "soar" / "engine.py").read_text(encoding="utf-8").split('"""')[1]
    system = ("You write SOAR playbooks in the lab's YAML format. Use ONLY these actions: " + ", ".join(sorted(ACTIONS))
              + ". Disruptive actions (contain_host, disable_user, block_ip, purge_email, reset_password) must come after a "
                "require_approval step. Reply with the playbook in one ```yaml block.\n\nFormat:\n" + spec
              + "\n\nExample:\n```yaml\n" + example + "\n```")
    messages = [{"role": "user", "content": f"Write a playbook for: {description}"}]
    errs: list[str] = []
    text = ""
    for attempt in range(1, max_attempts + 1):
        reply = llm.chat(system, messages, max_tokens=4096, attempt=attempt)
        text, _ = _extract(reply)
        pb, errs = _validate_playbook(text)
        if not errs:
            drafts = PLAYBOOKS / "drafts"
            drafts.mkdir(exist_ok=True)
            path = drafts / f"{re.sub(r'[^a-z0-9-]', '-', str(pb['name']).lower())}.yml"
            path.write_text(text + "\n", encoding="utf-8", newline="\n")
            return {"valid": True, "path": str(path), "yaml": text, "attempts": attempt}
        messages += [{"role": "assistant", "content": reply},
                     {"role": "user", "content": "The playbook failed validation:\n- " + "\n- ".join(errs) + "\nFix it."}]
    return {"valid": False, "errors": errs, "yaml": text, "attempts": max_attempts}


def summarize_case(case: dict, backend=None) -> str:
    llm = backend or get_backend()
    slim = {k: case.get(k) for k in ("title", "severity", "score", "status", "techniques")}
    slim["alerts"] = [a["title"] for a in case.get("alerts", [])][:30]
    slim["artifacts"] = [(a["type"], a["value"], a["verdict"]) for a in case.get("artifacts", [])][:40]
    slim["timeline"] = [t["message"][:200] for t in case.get("timeline", [])][-40:]
    return llm.chat("You are a SOC lead writing case notes. Plain language, no speculation beyond the evidence.",
                    [{"role": "user", "content": "Summarise this case in at most 8 short lines: what happened, scope "
                                                 "(hosts/users/IPs), what the playbook already did, and the 2 most "
                                                 "important next steps.\n" + json.dumps(slim, default=str)}],
                    max_tokens=600)


# ----------------------------------------------------------------------------- CLI
ACTIONS = ("spl", "kql", "translate", "explain", "triage", "playbook", "chat")


def cli(a) -> int:
    from .llm import LLMError
    words = list(a.words)
    action = words[0].lower() if words[0].lower() in ACTIONS else "ask"
    text = " ".join(words[1:] if action != "ask" else words).strip()
    if action not in ("chat",) and not text:
        print('Tell me what you want, e.g.:  lab ai "failed sign-ins per IP address"')
        return 1
    try:
        llm = get_backend(a.backend, a.model)
    except LLMError as e:
        print(e)
        return 1
    print(f"[query helper: {llm.name} / {llm.model}]")
    if action in ("ask", "spl", "kql"):
        lang = action if action != "ask" else ("spl" if a.spl else "kql" if a.kql else None)
        if lang is None:
            lang, text = language_in(text)
        if lang is None or not text:
            print(ASK_LANGUAGE if lang is None else "And what should the query look for?")
            return 1
        res = generate_query(lang, text, run=not a.no_run, backend=llm)
        _show(lang, res, show_rows=a.show)
        return 0 if res["valid"] in (True, None) else 1
    if action == "chat":
        return chat(llm, show_rows=a.show)
    if action == "translate":
        target = a.to or ("kql" if "index=" in text or text.lstrip().startswith("|") else "spl")
        src = "spl" if target == "kql" else "kql"
        res = generate_query(target, "same as the source query", run=not a.no_run, backend=llm, source_query=text,
                             source_lang=src)
        _show(target, res, show_rows=a.show)
        return 0 if res["valid"] in (True, None) else 1
    if action == "explain":
        print(explain(text, llm))
    elif action == "triage":
        print(triage(text, llm))
    elif action == "playbook":
        res = draft_playbook(text, llm)
        print(res["yaml"])
        print(f"\nValid draft saved to {res['path']} - review it, then move it to soar/playbooks/ to activate."
              if res["valid"] else "\nDraft did NOT validate:\n- " + "\n- ".join(res["errors"]))
    return 0


def chat(llm, show_rows: bool = False) -> int:
    """Interactive helper: keeps the last few requests so follow-ups work. Every line must say SPL or KQL."""
    print("Query helper - say what you want to look at, and say SPL or KQL in EVERY request.\n"
          "  e.g.  kql: failed sign-ins per user      spl: now add the source IPs\n"
          "  Follow-ups build on earlier queries. 'new' forgets history, 'exit' quits.")
    history = []
    while True:
        try:
            line = input("\nquery> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return 0
        if not line:
            continue
        if line.lower() in ("exit", "quit", "q"):
            return 0
        if line.lower() == "new":
            history = []
            print("(history cleared)")
            continue
        lang, line = language_in(line)
        if lang is None or not line:
            print(ASK_LANGUAGE if lang is None else "And what should the query look for?")
            continue
        res = generate_query(lang, line, backend=llm, history=history)
        _show(lang, res, show_rows=show_rows, footer=False)
        if res["query"]:
            history.append({"question": line, "lang": lang, "query": res["query"]})


def _copy_to_clipboard(text: str) -> bool:
    import subprocess
    import sys
    try:
        if sys.platform == "win32":
            subprocess.run(["clip"], input=text.encode("utf-16"), check=True, timeout=5)
            return True
    except (OSError, subprocess.SubprocessError):
        pass
    return False


def _show(lang: str, res: dict, show_rows: bool = False, footer: bool = True) -> None:
    print(f"\n{lang.upper()}:\n\n{res['query']}\n")
    if res.get("explanation"):
        print(res["explanation"])
    where = ("http://localhost:5000/kql (Logs console) or  .\\lab kql '<query>'" if lang == "kql"
             else "Splunk http://localhost:8000 (time: All time) or  .\\lab spl '<query>'")
    if res["valid"] is None:
        print("\n(not checked: --no-run)")
    elif res["valid"]:
        print(f"\nChecked: it runs on the lab data and returns {res['rows']} row(s)"
              f"{' after ' + str(res['attempts']) + ' tries' if res['attempts'] > 1 else ''}. Run it yourself in {where}")
        if show_rows:
            for r in res["preview"][:5]:
                print("  ", {k: v for k, v in list(r.items())[:6]})
    else:
        print(f"\nCould NOT get a working query ({res['engine_error']}). Use it as a starting point, or rephrase.")
    if res["query"] and _copy_to_clipboard(res["query"]):
        print("(copied to clipboard)")
    if footer:
        print("Read it before you trust it: a query can run, return rows and still be wrong.")
