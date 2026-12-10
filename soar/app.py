"""SOAR web app + lab console (FastAPI). Start with `lab soar`, open http://localhost:5000

Webhooks (POST JSON):
  /webhook/splunk     Splunk alert action "webhook"
  /webhook/wazuh      Wazuh integration (stacks/wazuh/integrations/custom-soclab-soar)
  /webhook/sentinel   `lab sentinel` analytics runner (Sentinel-style incidents)
  /webhook/generic    anything: {"title": ..., "severity": ..., "description": ...}
"""
from __future__ import annotations

import json
import threading
from pathlib import Path

import yaml
from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from . import PLAYBOOKS, SOAR_DIR
from .engine import Engine, load_playbooks
from .store import Store

app = FastAPI(title="SOC Lab SOAR", docs_url="/api/docs")
templates = Jinja2Templates(directory=str(SOAR_DIR / "templates"))
templates.env.filters["fromjson"] = json.loads
app.mount("/static", StaticFiles(directory=str(SOAR_DIR / "static")), name="static")
_engine: Engine | None = None
_lock = threading.Lock()

SAMPLE_KQL = {
    "Office app spawned a shell": "DeviceProcessEvents\n| where InitiatingProcessFileName in~ (\"excel.exe\", \"winword.exe\", \"outlook.exe\")\n| where FileName in~ (\"cmd.exe\", \"powershell.exe\", \"wscript.exe\", \"mshta.exe\")\n| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, FileName, ProcessCommandLine",
    "Password spray (Entra ID)": "SigninLogs\n| where ResultType == \"50126\"\n| summarize Users = dcount(UserPrincipalName), Attempts = count(), First = min(TimeGenerated) by IPAddress, Country = tostring(LocationDetails.countryOrRegion)\n| where Users > 10",
    "Threat-intel domain match": "ThreatIntelligenceIndicator\n| where isnotempty(DomainName)\n| join kind=inner (DeviceNetworkEvents | where isnotempty(RemoteUrl)) on $left.DomainName == $right.RemoteUrl\n| summarize Connections = count(), FirstSeen = min(Timestamp) by DomainName, DeviceName, InitiatingProcessFileName, ThreatType",
    "Beacon timing (intervals to one destination)": "DeviceNetworkEvents\n| where RemoteUrl == \"sync.cloudmetrics-api.test\"\n| order by Timestamp asc\n| extend Delta = datetime_diff('second', Timestamp, prev(Timestamp))\n| summarize Connections = count(), AvgInterval = avg(Delta), StdDev = stdev(Delta) by DeviceName",
    "Sysmon via the Event table (parser)": "Sysmon\n| where EventID == 10 and TargetImage endswith \"lsass.exe\"\n| project TimeGenerated, Computer, SourceImage, GrantedAccess, CallTrace",
    "Watchlist: high-value assets": "_GetWatchlist('HighValueAssets')",
    "Zeek: long DNS names": "Zeek_Dns_CL\n| extend FirstLabel = tostring(split(query, '.')[0])\n| where strlen(FirstLabel) >= 40\n| summarize Queries = count() by id_orig_h, id_resp_h, Domain = strcat_array(array_slice(split(query, '.'), -2, -1), '.')",
    "Suricata alerts by signature": "Suricata_CL\n| where event_type == \"alert\"\n| summarize Alerts = count() by alert_signature, alert_severity\n| order by Alerts desc",
    "Tables in this workspace": ".show tables",
}


def engine() -> Engine:
    global _engine
    if _engine is None:
        _engine = Engine(Store())
    return _engine


# ----------------------------------------------------------------------------- webhooks
@app.post("/webhook/{source}")
async def webhook(source: str, request: Request):
    payload = await request.json()
    with _lock:
        case_id = engine().handle(source if source in ("splunk", "wazuh", "sentinel") else "generic", payload)
    return {"case_id": case_id}


# ----------------------------------------------------------------------------- pages
@app.get("/", response_class=HTMLResponse)
def cases_page(request: Request):
    return templates.TemplateResponse(request, "cases.html", {"cases": engine().store.cases()})


@app.get("/cases/{case_id}", response_class=HTMLResponse)
def case_page(request: Request, case_id: int):
    c = engine().store.case(case_id)
    if not c:
        return HTMLResponse("No such case", status_code=404)
    return templates.TemplateResponse(request, "case.html", {"c": c})


@app.post("/approvals/{approval_id}")
def approval(approval_id: int, decision: str = Form(...)):
    with _lock:
        case_id = engine().decide(approval_id, decision == "approve")
    return RedirectResponse(f"/cases/{case_id}" if case_id else "/", status_code=303)


@app.post("/cases/{case_id}/close")
def close(case_id: int, disposition: str = Form(...), note: str = Form("")):
    st = engine().store
    st.update_case(case_id, status="Closed", disposition=disposition)
    st.log(case_id, "analyst", "close", f"Closed as {disposition}" + (f": {note}" if note else ""))
    return RedirectResponse(f"/cases/{case_id}", status_code=303)


@app.post("/cases/{case_id}/note")
def note(case_id: int, text: str = Form(...)):
    engine().store.log(case_id, "analyst", "note", text)
    return RedirectResponse(f"/cases/{case_id}", status_code=303)


@app.post("/cases/{case_id}/ai-summary")
def ai_summary(case_id: int):
    st = engine().store
    try:
        from ai.assistant import summarize_case
        text = summarize_case(st.case(case_id))
        st.update_case(case_id, summary=text)
        st.log(case_id, "ai", "ai", "AI summary generated - verify it against the evidence before using it")
    except Exception as e:  # noqa: BLE001 - AI backend is optional
        st.log(case_id, "ai", "error", f"AI summary failed: {type(e).__name__}: {str(e)[:200]} (start it: lab up ai)")
    return RedirectResponse(f"/cases/{case_id}", status_code=303)


@app.post("/cases/{case_id}/assign")
def assign(case_id: int, assignee: str = Form(...)):
    st = engine().store
    st.update_case(case_id, assignee=assignee, status="In progress")
    st.log(case_id, "analyst", "assign", f"Assigned to {assignee}")
    return RedirectResponse(f"/cases/{case_id}", status_code=303)


@app.get("/playbooks", response_class=HTMLResponse)
def playbooks_page(request: Request):
    pbs = [{"pb": pb, "yaml": (PLAYBOOKS / pb["_file"]).read_text(encoding="utf-8")} for pb in load_playbooks()]
    return templates.TemplateResponse(request, "playbooks.html", {"pbs": pbs})


@app.get("/kql", response_class=HTMLResponse)
def kql_page(request: Request):
    return templates.TemplateResponse(request, "kql.html", {"samples": SAMPLE_KQL})


@app.get("/simulate", response_class=HTMLResponse)
def simulate_page(request: Request):
    return templates.TemplateResponse(request, "simulate.html", {})


# ----------------------------------------------------------------------------- JSON API
@app.get("/api/cases")
def api_cases():
    return engine().store.cases()


@app.get("/api/cases/{case_id}")
def api_case(case_id: int):
    return engine().store.case(case_id) or JSONResponse({"error": "not found"}, status_code=404)


@app.post("/api/kql")
async def api_kql(request: Request):
    from labctl.engines import Kusto, QueryError
    body = await request.json()
    q = (body.get("query") or "").strip()
    try:
        k = Kusto()
        rows = k.mgmt(q) if q.startswith(".") else k.query(q)
    except QueryError as e:
        return {"error": str(e)}
    except Exception as e:  # noqa: BLE001
        return {"error": f"Kusto emulator not reachable ({type(e).__name__}). Start it: lab start sentinel"}
    cols = list(rows[0].keys()) if rows else []
    return {"columns": cols, "rows": [[r.get(c) for c in cols] for r in rows[:2000]], "total": len(rows)}


@app.get("/api/schema")
def api_schema():
    from labctl.engines import Kusto
    try:
        rows = Kusto().mgmt(".show database schema as json")
        db = json.loads(rows[0]["DatabaseSchema"])["Databases"]
        db = next(iter(db.values()))
        tables = {t: [c["Name"] for c in v["OrderedColumns"]] for t, v in db["Tables"].items()}
        funcs = sorted(db.get("Functions", {}))
        return {"tables": dict(sorted(tables.items())), "functions": funcs}
    except Exception as e:  # noqa: BLE001
        return {"tables": {}, "functions": [], "error": str(e)[:200]}


@app.post("/api/ai/{lang}")
async def api_ai(lang: str, request: Request):
    body = await request.json()
    try:
        from ai.assistant import generate_query
        res = generate_query(lang, body.get("question", ""), run=True)
        return res
    except Exception as e:  # noqa: BLE001 - AI backend is optional
        return {"error": f"AI assistant unavailable: {type(e).__name__}: {str(e)[:300]}"}


@app.post("/api/simulate/{what}")
def api_simulate(what: str):
    try:
        if what == "splunk":
            from labctl.alerts import dispatch_splunk_alerts
            return {"result": dispatch_splunk_alerts()}
        if what == "sentinel":
            from labctl.sentinel import run_rules
            return {"result": run_rules(post_to_soar=True, quiet=True)}
        if what == "reset":
            st = engine().store
            st.path.unlink(missing_ok=True)
            global _engine
            _engine = None
            return {"result": "SOAR database cleared"}
    except Exception as e:  # noqa: BLE001
        return {"error": f"{type(e).__name__}: {str(e)[:400]}"}
    return {"error": "unknown simulation"}


@app.get("/favicon.ico", include_in_schema=False)
def favicon():
    from fastapi.responses import Response
    svg = ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16"><rect width="16" height="16" rx="3" '
           'fill="#4ea1ff"/><path d="M4 8h8M8 4v8" stroke="#0f141a" stroke-width="2"/></svg>')
    return Response(svg, media_type="image/svg+xml")


@app.get("/healthz")
def healthz():
    return {"ok": True, "playbooks": [p["name"] for p in engine().playbooks]}


def serve(port: int = 5000) -> None:
    import os
    import socket

    import uvicorn
    host = os.environ.get("SOAR_HOST", "127.0.0.1")  # 0.0.0.0 inside the soar container
    if host == "127.0.0.1":
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                raise SystemExit(f"Port {port} is in use - the SOAR container is probably already running "
                                 f"(http://localhost:{port}). Stop it with `lab down soar` to run it here instead.")
    print(f"SOAR + lab console on http://localhost:{port}   (Ctrl+C to stop)")
    uvicorn.run(app, host=host, port=port, log_level="warning")


_ = (Path, yaml)
