"""Turn generator Flows into a classic libpcap file (Ethernet / IPv4 / TCP+UDP).

Pure stdlib. Checksums and TCP sequence numbers are correct, so Zeek and Suricata
reassemble the streams exactly like a real capture from a SPAN port.
"""
from __future__ import annotations

import random
import struct
from pathlib import Path

from .builder import Flow
from .model import GATEWAY_MAC, HOSTS

MSS = 1460
_MAC = {h.ip: h.mac for h in HOSTS}
_TTL = {h.ip: (128 if h.os == "windows" else 64) for h in HOSTS}


def _mac(ip: str) -> bytes:
    return bytes.fromhex(_MAC.get(ip, GATEWAY_MAC).replace(":", ""))


def _ip(ip: str) -> bytes:
    return bytes(int(x) for x in ip.split("."))


def _csum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


class PcapWriter:
    def __init__(self, seed: int = 7):
        self.rng = random.Random(seed)
        self.packets: list[tuple[float, int, bytes]] = []
        self._ipid: dict[str, int] = {}
        self._n = 0

    def _ipv4(self, src: str, dst: str, proto: int, payload: bytes) -> bytes:
        ipid = self._ipid.get(src, self.rng.randint(1, 60000))
        self._ipid[src] = (ipid + 1) & 0xFFFF
        ttl = _TTL.get(src, 52)
        hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), ipid, 0x4000, ttl, proto, 0, _ip(src), _ip(dst))
        hdr = hdr[:10] + struct.pack("!H", _csum(hdr)) + hdr[12:]
        return hdr + payload

    def _frame(self, src: str, dst: str, ip_packet: bytes) -> bytes:
        return _mac(dst) + _mac(src) + b"\x08\x00" + ip_packet

    def _emit(self, ts: float, src: str, dst: str, proto: int, l4: bytes) -> None:
        self._n += 1
        self.packets.append((ts, self._n, self._frame(src, dst, self._ipv4(src, dst, proto, l4))))

    def _tcp(self, ts, src, dst, sport, dport, seq, ack, flags, payload=b"", syn_opt=False):
        opts = struct.pack("!BBH", 2, 4, MSS) if syn_opt else b""
        off = (20 + len(opts)) // 4
        hdr = struct.pack("!HHIIBBHHH", sport, dport, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, off << 4, flags, 64240, 0, 0) + opts
        pseudo = _ip(src) + _ip(dst) + struct.pack("!BBH", 0, 6, len(hdr) + len(payload))
        c = _csum(pseudo + hdr + payload)
        hdr = hdr[:16] + struct.pack("!H", c) + hdr[18:]
        self._emit(ts, src, dst, 6, hdr + payload)

    def _udp(self, ts, src, dst, sport, dport, payload):
        hdr = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0)
        pseudo = _ip(src) + _ip(dst) + struct.pack("!BBH", 0, 17, 8 + len(payload))
        c = _csum(pseudo + hdr + payload) or 0xFFFF
        self._emit(ts, src, dst, 17, hdr[:6] + struct.pack("!H", c) + payload)

    def add_flow(self, f: Flow) -> None:
        t = f.ts.timestamp()
        if f.proto == "udp":
            for direction, payload, delay in f.segments:
                t += delay
                if direction == "c":
                    self._udp(t, f.src, f.dst, f.sport, f.dport, payload)
                else:
                    self._udp(t, f.dst, f.src, f.dport, f.sport, payload)
            return
        c_seq, s_seq = self.rng.getrandbits(32), self.rng.getrandbits(32)
        rtt = f.rtt
        self._tcp(t, f.src, f.dst, f.sport, f.dport, c_seq, 0, 0x02, syn_opt=True)
        if f.syn_only:
            return
        t += rtt
        self._tcp(t, f.dst, f.src, f.dport, f.sport, s_seq, c_seq + 1, 0x12, syn_opt=True)
        t += 0.0002
        c_seq += 1
        s_seq += 1
        self._tcp(t, f.src, f.dst, f.sport, f.dport, c_seq, s_seq, 0x10)
        for direction, payload, delay in f.segments:
            t += delay
            fwd = direction == "c"
            a, b = (f.src, f.dst) if fwd else (f.dst, f.src)
            ap, bp = (f.sport, f.dport) if fwd else (f.dport, f.sport)
            chunks = [payload[i:i + MSS] for i in range(0, len(payload), MSS)] or [b""]
            for i, ch in enumerate(chunks):
                last = i == len(chunks) - 1
                if fwd:
                    self._tcp(t, a, b, ap, bp, c_seq, s_seq, 0x18 if last else 0x10, ch)
                    c_seq += len(ch)
                else:
                    self._tcp(t, a, b, ap, bp, s_seq, c_seq, 0x18 if last else 0x10, ch)
                    s_seq += len(ch)
                t += 0.00012
                if i % 10 == 9 or last:  # receiver ACKs every ~10 segments
                    if fwd:
                        self._tcp(t + rtt / 2, b, a, bp, ap, s_seq, c_seq, 0x10)
                    else:
                        self._tcp(t + rtt / 2, b, a, bp, ap, c_seq, s_seq, 0x10)
                if i % 40 == 39 and not last:  # ~58 KB in flight: wait one RTT for the window to open
                    t += rtt
            t += rtt / 2
        if f.close:
            t += 0.001
            self._tcp(t, f.dst, f.src, f.dport, f.sport, s_seq, c_seq, 0x11)
            s_seq += 1
            t += rtt / 2
            self._tcp(t, f.src, f.dst, f.sport, f.dport, c_seq, s_seq, 0x11)
            c_seq += 1
            t += rtt / 2
            self._tcp(t, f.dst, f.src, f.dport, f.sport, s_seq, c_seq, 0x10)

    def write(self, path: Path) -> int:
        self.packets.sort(key=lambda p: (p[0], p[1]))
        with open(path, "wb") as fh:
            fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
            for ts, _, data in self.packets:
                sec = int(ts)
                usec = int(round((ts - sec) * 1_000_000))
                if usec >= 1_000_000:
                    sec, usec = sec + 1, usec - 1_000_000
                fh.write(struct.pack("<IIII", sec, usec, len(data), len(data)))
                fh.write(data)
        return len(self.packets)


def write_pcap(flows: list[Flow], path: Path) -> int:
    w = PcapWriter()
    for f in flows:
        w.add_flow(f)
    path.parent.mkdir(parents=True, exist_ok=True)
    return w.write(path)
