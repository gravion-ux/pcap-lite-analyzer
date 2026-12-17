#!/usr/bin/env python3
"""Generate sample.pcap for pcap_lite: normal HTTP, an FTP login, a port-scan
burst, and DNS tunneling-like queries. Stdlib only, packets built by hand.

Author: Priyanshu Kumar Thakur
License: MIT
"""
from __future__ import annotations

import base64
import struct
from pathlib import Path

__author__ = "Priyanshu Kumar Thakur"

CLIENT = "192.168.1.50"
WEB = "93.184.216.34"
FTP_SRV = "192.168.1.10"
DNS_SRV = "8.8.8.8"
SCAN_TARGET = "192.168.1.20"
ATTACKER = "192.168.1.99"


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def _ip_bytes(ip: str) -> bytes:
    return bytes(int(part) for part in ip.split("."))


def ethernet(payload: bytes, ethertype: int = 0x0800) -> bytes:
    return (bytes.fromhex("aabbccddeeff") + bytes.fromhex("112233445566")
            + struct.pack("!H", ethertype) + payload)


def ipv4(src: str, dst: str, proto: int, payload: bytes, ident: int = 1) -> bytes:
    total_len = 20 + len(payload)
    header = struct.pack("!BBHHHBBH", 0x45, 0, total_len, ident, 0x4000,
                         64, proto, 0) + _ip_bytes(src) + _ip_bytes(dst)
    csum = _checksum(header)
    header = header[:10] + struct.pack("!H", csum) + header[12:]
    return header + payload


def tcp(src: str, dst: str, sport: int, dport: int, payload: bytes = b"",
        flags: int = 0x18, seq: int = 1000) -> bytes:  # PSH+ACK default
    offset_flags = (5 << 12) | flags
    header = struct.pack("!HHIIHHHH", sport, dport, seq, 0, offset_flags,
                         65535, 0, 0)
    pseudo = _ip_bytes(src) + _ip_bytes(dst) + struct.pack(
        "!BBH", 0, 6, len(header) + len(payload))
    csum = _checksum(pseudo + header + payload)
    header = header[:16] + struct.pack("!H", csum) + header[18:]
    return ethernet(ipv4(src, dst, 6, header + payload))


def udp(src: str, dst: str, sport: int, dport: int, payload: bytes) -> bytes:
    header = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0)
    pseudo = _ip_bytes(src) + _ip_bytes(dst) + struct.pack(
        "!BBH", 0, 17, len(header) + len(payload))
    csum = _checksum(pseudo + header + payload) or 0xFFFF
    header = header[:6] + struct.pack("!H", csum)
    return ethernet(ipv4(src, dst, 17, header + payload))


def dns_query(qname: str, qtype: int = 1, txid: int = 0x1234) -> bytes:
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)  # RD set
    body = b"".join(bytes([len(label)]) + label.encode()
                    for label in qname.split(".")) + b"\x00"
    return header + body + struct.pack("!HH", qtype, 1)


def build_sample_frames() -> list[tuple[float, bytes]]:
    """Return (timestamp, frame) pairs. Base time is fixed for reproducibility."""
    frames: list[tuple[float, bytes]] = []
    t = 1_700_000_000.0

    def add(frame: bytes, dt: float = 0.1) -> None:
        nonlocal t
        t += dt
        frames.append((t, frame))

    # 1) Normal HTTP request (with Basic auth - a cleartext-credential finding)
    creds = base64.b64encode(b"alice:correct-horse-battery").decode()
    add(tcp(CLIENT, WEB, 49152, 80,
            f"GET /index.html HTTP/1.1\r\nHost: example.com\r\n"
            f"Authorization: Basic {creds}\r\n\r\n".encode()))
    add(tcp(WEB, CLIENT, 80, 49152,
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"))

    # 2) Normal DNS lookup (should NOT be flagged)
    add(udp(CLIENT, DNS_SRV, 53000, 53, dns_query("example.com", 1, 0x1001)))
    add(udp(CLIENT, DNS_SRV, 53000, 53, dns_query("www.example.com", 1, 0x1002)))

    # 3) FTP login in cleartext
    add(tcp(CLIENT, FTP_SRV, 49200, 21, b"USER bob\r\n"))
    add(tcp(CLIENT, FTP_SRV, 49200, 21, b"PASS hunter2-secret\r\n"))

    # 4) Port-scan burst: SYN probes to 30 ports in ~3 seconds
    for i, port in enumerate(range(20, 50)):
        add(tcp(ATTACKER, SCAN_TARGET, 40000 + i, port, b"", flags=0x02),
            dt=0.1)

    # 5) DNS tunneling-like queries: long high-entropy labels, TXT type
    chunks = [
        "aGVsbG8td29ybGQtdGhpcy1pcw", "c2VjcmV0LWRhdGEtYmVpbmc",
        "ZXhmaWx0cmF0ZWQtdmlhLWRucw", "dHVubmVsLWNoYW5uZWwtMDAx",
        "cGF5bG9hZC1jaHVuay1udW1iZXI", "c2V2ZW4tdGhpcy1pcy1hLXRlc3Q",
        "ZWlnaHQtdHVubmVsLWRhdGEteHh4", "bmluZS1tb3JlLWJ5dGVzLWhlcmU",
    ]
    for i, chunk in enumerate(chunks):
        add(udp(ATTACKER, DNS_SRV, 53100, 53,
                dns_query(f"{chunk}.tunnel.example.net", 16, 0x2000 + i)),
            dt=0.2)
    return frames


def write_pcap(path: str | Path, frames: list[tuple[float, bytes]]) -> Path:
    out = Path(path)
    with out.open("wb") as fh:
        # Classic pcap global header: LE magic, v2.4, snaplen 65535, Ethernet
        fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for ts, frame in frames:
            sec, frac = int(ts), int(round((ts - int(ts)) * 1_000_000))
            fh.write(struct.pack("<IIII", sec, frac, len(frame), len(frame)))
            fh.write(frame)
    return out


def main() -> int:
    frames = build_sample_frames()
    out = write_pcap(Path(__file__).with_name("sample.pcap"), frames)
    print(f"wrote {out} ({len(frames)} packets)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
