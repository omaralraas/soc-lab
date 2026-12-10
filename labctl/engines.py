"""Thin REST clients for the lab's query engines (Splunk, Kusto emulator).

Used by `lab load`, the tests, the SOAR playbooks and the AI query assistant.
"""
from __future__ import annotations

import json
import os
import time

import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

SPLUNK_URL = os.environ.get("SPLUNK_URL", "https://localhost:8089")
SPLUNK_HEC = os.environ.get("SPLUNK_HEC_URL", "https://localhost:8088")
SPLUNK_USER = os.environ.get("SPLUNK_USER", "admin")
SPLUNK_PASSWORD = os.environ.get("SPLUNK_PASSWORD", "SocLab!2026")
HEC_TOKEN = os.environ.get("SPLUNK_HEC_TOKEN", "5ec1ab00-0000-4000-8000-000000000001")
KUSTO_URL = os.environ.get("KUSTO_URL", "http://localhost:8080")
KUSTO_DB = os.environ.get("KUSTO_DB", "SOCLab")


class QueryError(RuntimeError):
    """The engine rejected the query (syntax/semantic error). Message is the engine's own text."""


class Splunk:
    def __init__(self, url=SPLUNK_URL, user=SPLUNK_USER, password=SPLUNK_PASSWORD, hec=SPLUNK_HEC, token=HEC_TOKEN):
        self.url, self.auth, self.hec, self.token = url.rstrip("/"), (user, password), hec.rstrip("/"), token

    def ping(self) -> bool:
        try:
            r = requests.get(f"{self.url}/services/server/info", params={"output_mode": "json"}, auth=self.auth,
                             verify=False, timeout=5)
            return r.status_code == 200
        except requests.RequestException:
            return False

    def search(self, spl: str, earliest: str = "0", latest: str = "now", limit: int = 50000,
               timeout: int = 300) -> list[dict]:
        q = spl.strip()
        if not q.startswith(("search ", "|")):
            q = "search " + q
        r = requests.post(f"{self.url}/services/search/jobs", auth=self.auth, verify=False, timeout=timeout,
                          data={"search": q, "exec_mode": "oneshot", "output_mode": "json", "count": limit,
                                "earliest_time": earliest, "latest_time": latest})
        if r.status_code >= 400:
            try:
                msgs = "; ".join(m.get("text", "") for m in r.json().get("messages", []))
            except ValueError:
                msgs = r.text[:500]
            raise QueryError(msgs or f"HTTP {r.status_code}")
        if not r.text.strip():
            return []
        body = r.json()
        errs = [m.get("text", "") for m in body.get("messages", []) if m.get("type") in ("FATAL", "ERROR")]
        if errs and not body.get("results"):
            raise QueryError("; ".join(errs))
        return body.get("results", [])

    def rest(self, method: str, path: str, **kw):
        r = requests.request(method, f"{self.url}{path}", auth=self.auth, verify=False, timeout=60,
                             params={"output_mode": "json", **kw.pop("params", {})}, **kw)
        r.raise_for_status()
        return r.json() if r.text.strip() else {}

    def hec_send(self, events: list[dict], batch: int = 2000) -> int:
        sent = 0
        headers = {"Authorization": f"Splunk {self.token}"}
        for i in range(0, len(events), batch):
            body = "\n".join(json.dumps(e, separators=(",", ":")) for e in events[i:i + batch])
            for attempt in range(5):
                r = requests.post(f"{self.hec}/services/collector/event", data=body.encode(), headers=headers,
                                  verify=False, timeout=120)
                if r.status_code == 200:
                    break
                if attempt == 4:
                    raise RuntimeError(f"HEC rejected batch: {r.status_code} {r.text[:300]}")
                time.sleep(2)
            sent += len(events[i:i + batch])
        return sent


class Kusto:
    def __init__(self, url=KUSTO_URL, db=KUSTO_DB):
        self.url, self.db = url.rstrip("/"), db

    def ping(self) -> bool:
        try:
            self.mgmt(".show version", db="NetDefaultDB")
            return True
        except (requests.RequestException, QueryError):
            return False

    def _post(self, endpoint: str, csl: str, db: str | None, timeout: int) -> list[dict]:
        r = requests.post(f"{self.url}/v1/rest/{endpoint}", json={"db": db or self.db, "csl": csl},
                          headers={"Accept": "application/json"}, timeout=timeout)
        if r.status_code >= 400:
            try:
                err = r.json().get("error", {})
                msg = err.get("@message") or err.get("message") or r.text
            except ValueError:
                msg = r.text
            raise QueryError(str(msg)[:2000])
        tables = r.json().get("Tables", [])
        if not tables:
            return []
        t = tables[0]
        cols = [c["ColumnName"] for c in t["Columns"]]
        return [dict(zip(cols, row, strict=True)) for row in t["Rows"]]

    def query(self, kql: str, db: str | None = None, timeout: int = 300) -> list[dict]:
        return self._post("query", kql, db, timeout)

    def mgmt(self, csl: str, db: str | None = None, timeout: int = 600) -> list[dict]:
        return self._post("mgmt", csl, db, timeout)
