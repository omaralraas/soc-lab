"""Answer keys stay true: every ```spl / ```kql block in solutions/*.md runs on the real engine.

Convention in solutions/*.md:
  ```spl  /  ```kql          the block is executed (SPL against Splunk, KQL against the Kusto emulator)
  ```spl norun / ```kql norun  shown only (templates, placeholders, destructive examples)
  <!-- expect: A; B -->       on the line right after a block: each value must appear in the results
Blocks run only when that engine is up (markers splunk / kusto), like the other integration tests.
"""
import re
from pathlib import Path

import pytest

SOLUTIONS = Path(__file__).resolve().parent.parent / "solutions"
BLOCK = re.compile(r"```(spl|kql)([^\n]*)\n(.*?)```[ \t]*\n(?:[ \t]*\n)*(?:<!--\s*expect:\s*(.*?)\s*-->)?", re.S)


def _blocks():
    out = []
    for p in sorted(SOLUTIONS.glob("*.md")):
        text = p.read_text(encoding="utf-8")
        for i, m in enumerate(BLOCK.finditer(text)):
            lang, flags, body, expect = m.group(1), m.group(2), m.group(3).strip(), m.group(4)
            if "norun" in flags:
                continue
            line = text[: m.start()].count("\n") + 1
            marks = [pytest.mark.splunk] if lang == "spl" else [pytest.mark.kusto]
            out.append(pytest.param(lang, body, expect, id=f"{p.stem}:L{line}:{lang}", marks=marks))
    return out


@pytest.mark.parametrize("lang,query,expect", _blocks())
def test_solution_query(lang, query, expect):
    from labctl.engines import Kusto, Splunk
    rows = Splunk().search(query, earliest="0") if lang == "spl" else Kusto().query(query)
    assert rows, "query returned no rows"
    if expect:
        blob = str(rows)
        missing = [e.strip() for e in expect.split(";") if e.strip() and e.strip() not in blob]
        assert not missing, f"expected values not in results: {missing}"
