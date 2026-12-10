"""Byte-level builders for DNS messages and TLS hellos (stdlib only)."""
from __future__ import annotations

import ipaddress
import struct

QTYPES = {"A": 1, "NS": 2, "CNAME": 5, "PTR": 12, "MX": 15, "TXT": 16, "AAAA": 28, "SRV": 33}


def encode_name(name: str) -> bytes:
    out = b""
    for label in name.rstrip(".").split("."):
        raw = label.encode()
        out += bytes([len(raw)]) + raw
    return out + b"\x00"


def dns_query(qid: int, qname: str, qtype: str = "A") -> bytes:
    header = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    return header + encode_name(qname) + struct.pack("!HH", QTYPES[qtype], 1)


def dns_response(qid: int, qname: str, qtype: str, answers: list[str], rcode: int = 0, ttl: int = 300,
                 txt: str | None = None) -> bytes:
    rrs = b""
    count = 0
    if rcode == 0:
        if qtype == "TXT":
            value = (txt or "ok").encode()[:255]
            rdata = bytes([len(value)]) + value
            rrs += struct.pack("!HHHIH", 0xC00C, 16, 1, ttl, len(rdata)) + rdata
            count = 1
        else:
            for a in answers:
                try:
                    ip = ipaddress.ip_address(a)
                except ValueError:
                    continue
                t = 1 if ip.version == 4 else 28
                rrs += struct.pack("!HHHIH", 0xC00C, t, 1, ttl, len(ip.packed)) + ip.packed
                count += 1
    flags = 0x8180 | (rcode & 0xF)
    header = struct.pack("!HHHHHH", qid, flags, 1, count, 0, 0)
    return header + encode_name(qname) + struct.pack("!HH", QTYPES[qtype], 1) + rrs


def _ext(etype: int, data: bytes) -> bytes:
    return struct.pack("!HH", etype, len(data)) + data


def tls_client_hello(sni: str, random32: bytes, session_id: bytes) -> bytes:
    host = sni.encode()
    sni_ext = _ext(0x0000, struct.pack("!HBH", len(host) + 3, 0, len(host)) + host)
    groups = _ext(0x000A, struct.pack("!H", 6) + struct.pack("!HHH", 0x001D, 0x0017, 0x0018))
    ecpf = _ext(0x000B, b"\x01\x00")
    sigalgs = _ext(0x000D, struct.pack("!H", 8) + struct.pack("!HHHH", 0x0403, 0x0804, 0x0401, 0x0201))
    alpn_list = b"\x02h2\x08http/1.1"
    alpn = _ext(0x0010, struct.pack("!H", len(alpn_list)) + alpn_list)
    exts = sni_ext + groups + ecpf + sigalgs + alpn + _ext(0xFF01, b"\x00")
    ciphers = [0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8, 0xC013, 0xC014, 0x009C, 0x009D, 0x002F, 0x0035]
    body = (b"\x03\x03" + random32 + bytes([len(session_id)]) + session_id
            + struct.pack("!H", len(ciphers) * 2) + b"".join(struct.pack("!H", c) for c in ciphers)
            + b"\x01\x00" + struct.pack("!H", len(exts)) + exts)
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def tls_server_hello(random32: bytes, session_id: bytes, cipher: int = 0xC02F) -> bytes:
    exts = _ext(0xFF01, b"\x00") + _ext(0x0010, struct.pack("!H", 3) + b"\x02h2")
    body = (b"\x03\x03" + random32 + bytes([len(session_id)]) + session_id + struct.pack("!H", cipher) + b"\x00"
            + struct.pack("!H", len(exts)) + exts)
    hs = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + struct.pack("!H", len(hs)) + hs
