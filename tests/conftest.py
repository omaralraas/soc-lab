"""Shared fixtures.

Unit tests run anywhere (no Docker). Integration tests carry a marker (splunk, kusto, network,
rita, wazuh, ai) and skip themselves when that engine is not reachable, so `pytest` is always
safe to run. In CI each job starts the engine it needs.
"""
from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

FIXED_BASE = datetime(2026, 12, 9, tzinfo=timezone.utc)


@pytest.fixture(scope="session")
def scenario_dir(tmp_path_factory) -> Path:
    """A fresh scenario generated into a temp dir (fixed day, default seed)."""
    from labctl.scenario.generate import generate
    out = tmp_path_factory.mktemp("scenario")
    generate(out=out, base=FIXED_BASE, quiet=True, write_lookups=False)
    return out


@pytest.fixture(scope="session")
def facts(scenario_dir) -> dict:
    return json.loads((scenario_dir / "scenario.json").read_text())


def _reachable(kind: str) -> bool:
    try:
        if kind == "splunk":
            from labctl.engines import Splunk
            return Splunk().ping()
        if kind == "kusto":
            from labctl.engines import Kusto
            return Kusto().ping()
        if kind in ("network", "rita", "wazuh"):
            import subprocess
            ok = subprocess.run(["docker", "info"], capture_output=True).returncode == 0
            if kind != "wazuh" or not ok:
                return ok
            from labctl.wazuh import manager_running
            return manager_running()
        if kind == "ai":
            from ai.llm import available_backend
            return available_backend() is not None
    except Exception:  # noqa: BLE001 - anything failing here means "not available"
        return False
    return True


def pytest_collection_modifyitems(config, items):
    cache: dict[str, bool] = {}
    for item in items:
        for kind in ("splunk", "kusto", "network", "rita", "wazuh", "ai"):
            if kind in item.keywords:
                if kind not in cache:
                    cache[kind] = _reachable(kind)
                if not cache[kind]:
                    item.add_marker(pytest.mark.skip(reason=f"{kind} not available (start it with `lab start ...`)"))
