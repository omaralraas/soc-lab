"""Fire the Splunk alerts (generated from Sigma) once, so their webhook actions reach the SOAR."""
from __future__ import annotations

import time
from urllib.parse import quote

from .engines import Splunk


def dispatch_splunk_alerts(prefix: str = "SOC Lab - ", wait: int = 180) -> dict:
    sp = Splunk()
    sp.rest("POST", "/servicesNS/nobody/soclab/apps/local/soclab/_reload")
    data = sp.rest("GET", "/servicesNS/nobody/soclab/saved/searches", params={"count": 0})
    names = [e["name"] for e in data.get("entry", []) if e["name"].startswith(prefix)]
    sids = {}
    for n in names:
        r = sp.rest("POST", f"/servicesNS/admin/soclab/saved/searches/{quote(n, safe='')}/dispatch",
                    data={"trigger_actions": "1", "dispatch.earliest_time": "0", "dispatch.latest_time": "now"})
        sids[n] = r.get("sid")
    results = {}
    t0 = time.time()
    pending = dict(sids)
    while pending and time.time() - t0 < wait:
        for n, sid in list(pending.items()):
            job = sp.rest("GET", f"/services/search/jobs/{sid}")["entry"][0]["content"]
            if job.get("isDone"):
                results[n.replace(prefix, "")] = int(job.get("resultCount", 0))
                del pending[n]
        time.sleep(2)
    fired = {k: v for k, v in results.items() if v}
    print(f"Ran {len(results)} Splunk alerts; {len(fired)} found events and fired their webhook to the SOAR.")
    return {"ran": len(results), "fired": fired}
