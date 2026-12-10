"""Access to the lab's YARA samples.

The samples are harmless, but several look like malware (a webshell, a PowerShell
downloader, a fake implant), so host antivirus could quarantine them. They are stored
XOR(0x5A) + base64 in samples/*.b64 and decoded in memory. Use `lab samples extract`
only if you want them on disk (preferably inside a Linux container).
"""
from __future__ import annotations

import base64
import json
from functools import lru_cache

from . import SAMPLES

KEY = 0x5A


@lru_cache(maxsize=None)
def manifest() -> dict:
    return json.loads((SAMPLES / "manifest.json").read_text())


@lru_cache(maxsize=None)
def load(name: str) -> bytes:
    raw = base64.b64decode((SAMPLES / f"{name}.b64").read_text())
    return bytes(b ^ KEY for b in raw)


def encoded_command() -> str:
    return (SAMPLES / "encoded_command.txt").read_text().strip()


def names(malicious: bool | None = None) -> list[str]:
    return [n for n, m in manifest().items() if malicious is None or m["malicious"] == malicious]
