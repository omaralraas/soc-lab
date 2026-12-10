"""YARA: compile the lab rules and scan the (in-memory) samples or any folder."""
from __future__ import annotations

from pathlib import Path

from . import DETECTIONS, samples

RULE_DIR = DETECTIONS / "yara"


def compile_rules():
    import yara
    files = {p.stem: str(p) for p in sorted(RULE_DIR.glob("*.yar"))}
    return yara.compile(filepaths=files)


def match_bytes(data: bytes, rules=None) -> list[str]:
    rules = rules or compile_rules()
    return sorted(m.rule for m in rules.match(data=data))


def scan_samples(verbose: bool = True) -> int:
    """Every malicious sample must match >= 1 rule; no benign sample may match. Returns exit code."""
    rules = compile_rules()
    bad = 0
    for name, meta in samples.manifest().items():
        hits = match_bytes(samples.load(name), rules)
        ok = bool(hits) == meta["malicious"]
        bad += 0 if ok else 1
        if verbose:
            label = "MALICIOUS" if meta["malicious"] else "benign"
            print(f"{'PASS' if ok else 'FAIL'}  {label:<9} {name:<28} -> {', '.join(hits) or 'no match'}")
    return 1 if bad else 0


def scan_path(path: str) -> int:
    rules = compile_rules()
    root = Path(path)
    files = [root] if root.is_file() else [p for p in root.rglob("*") if p.is_file()]
    found = 0
    for f in files:
        try:
            ms = rules.match(str(f), timeout=30)
        except Exception as e:  # noqa: BLE001 - unreadable files are reported, not fatal
            print(f"  skip {f}: {e}")
            continue
        for m in ms:
            found += 1
            strings = ", ".join(sorted({s.identifier for s in m.strings}))
            print(f"{m.rule:<40} {f}   [{strings}]")
    print(f"{found} match(es) in {len(files)} file(s).")
    return 0
