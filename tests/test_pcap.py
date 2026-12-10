"""The generated pcap is a valid capture: headers, checksums, sane TCP."""
import struct


def _packets(path, limit=None):
    with open(path, "rb") as f:
        magic, _vmaj, _vmin, _tz, _sig, _snap, linktype = struct.unpack("<IHHiIII", f.read(24))
        assert magic == 0xA1B2C3D4 and linktype == 1
        n = 0
        while True:
            hdr = f.read(16)
            if len(hdr) < 16 or (limit and n >= limit):
                return
            ts, us, incl, orig = struct.unpack("<IIII", hdr)
            yield ts + us / 1e6, f.read(incl)
            n += 1


def _csum(data):
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return s


def test_pcap_is_time_ordered_with_valid_checksums(scenario_dir):
    last = 0.0
    count = 0
    for ts, frame in _packets(scenario_dir / "network" / "lab.pcap", limit=20000):
        assert ts >= last
        last = ts
        assert frame[12:14] == b"\x08\x00"  # IPv4
        ip = frame[14:34]
        assert _csum(ip) == 0xFFFF, "bad IPv4 header checksum"
        proto, src, dst = ip[9], ip[12:16], ip[16:20]
        l4 = frame[34:]
        pseudo = src + dst + struct.pack("!BBH", 0, proto, len(l4))
        assert _csum(pseudo + l4) == 0xFFFF, "bad TCP/UDP checksum"
        count += 1
    assert count == 20000


def test_c2_beacon_is_in_the_pcap(scenario_dir):
    data = (scenario_dir / "network" / "lab.pcap").read_bytes()
    assert data.count(b"POST /api/v2/telemetry HTTP/1.1") > 800
    assert b"Host: sync.cloudmetrics-api.test" in data
    # stager and implant travel gzip-compressed (so host AV ignores the pcap); no plaintext cradle
    assert b"Net.WebClient" not in data
