"""Network sensors: Zeek and Suricata run on the generated pcap and the lab detections fire.

Marked `network` (needs Docker). Uses the pcap from the session scenario fixture, so it does
not touch data/out.
"""
import json
import shutil
import subprocess

import pytest

from labctl import DETECTIONS, STACKS
from labctl.network import SURICATA_IMAGE, ZEEK_IMAGE

pytestmark = pytest.mark.network


@pytest.fixture(scope="module")
def sensor_out(scenario_dir, tmp_path_factory):
    net = tmp_path_factory.mktemp("net")
    shutil.copy(scenario_dir / "network" / "lab.pcap", net / "lab.pcap")
    (net / "zeek").mkdir()
    (net / "suricata").mkdir()
    subprocess.run(["docker", "run", "--rm", "-v", f"{net}:/data", "-v", f"{STACKS / 'network' / 'zeek'}:/cfg:ro",
                    "-v", f"{DETECTIONS / 'zeek'}:/det:ro", "-w", "/data/zeek", ZEEK_IMAGE, "zeek", "-C", "-r",
                    "/data/lab.pcap", "/cfg/local.zeek", "LogAscii::use_json=T"], check=True)
    shutil.copy(DETECTIONS / "suricata" / "lab.rules", net / "lab.rules")
    subprocess.run(["docker", "run", "--rm", "-v", f"{net}:/data", SURICATA_IMAGE, "-r", "/data/lab.pcap", "-S",
                    "/data/lab.rules", "-l", "/data/suricata", "-k", "none", "--runmode", "single"], check=True,
                   capture_output=True)
    return net


def _jsonl(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def test_zeek_custom_notices(sensor_out):
    notes = {n["note"] for n in _jsonl(sensor_out / "zeek" / "notice.log")}
    assert {"DNSTunnel::Long_Label_Burst", "HTTPDownload::No_User_Agent"} <= notes


def test_zeek_hashes_the_implant(sensor_out):
    from labctl import samples
    want = samples.manifest()["msteamsupd.exe"]["sha256"]
    assert any(f.get("sha256") == want for f in _jsonl(sensor_out / "zeek" / "files.log"))


def test_zeek_sees_the_c2_beacon(sensor_out):
    http = [h for h in _jsonl(sensor_out / "zeek" / "http.log") if h.get("host") == "sync.cloudmetrics-api.test"]
    assert len(http) > 800 and all("MSIE 8.0" in h.get("user_agent", "") for h in http)


def test_every_lab_suricata_rule_fires(sensor_out):
    sids = {a["alert"]["signature_id"] for a in _jsonl(sensor_out / "suricata" / "eve.json")
            if a.get("event_type") == "alert"}
    lab_sids = {int(line.split("sid:")[1].split(";")[0]) for line in (DETECTIONS / "suricata" / "lab.rules").read_text().splitlines()
                if line.startswith("alert")}
    assert lab_sids <= sids, f"rules that never fired: {sorted(lab_sids - sids)}"


def test_no_stream_anomalies(sensor_out):
    stats = [a for a in _jsonl(sensor_out / "suricata" / "eve.json")
             if a.get("event_type") == "alert" and "STREAM" in a["alert"]["signature"]]
    assert not stats
