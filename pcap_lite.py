#!/usr/bin/env python3
"""pcap_lite - raw packet analyzer (offline, stdlib only).

Parses classic pcap files by hand (struct, no third-party libraries):
Ethernet / IPv4 / TCP / UDP / DNS, then runs three detections:

  1. Port scan        - one source touching many destination ports in a window
  2. DNS tunneling    - long / high-entropy labels, many TXT/NULL queries
  3. Cleartext creds  - HTTP Basic auth, FTP USER/PASS, Telnet-style logins
                        (passwords are always redacted in output)

Author: Priyanshu Kumar Thakur
License: MIT
"""
from __future__ import annotations

import argparse
import base64
import json
import math
import re
import struct
import sys
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from pathlib import Path

__author__ = "Priyanshu Kumar Thakur"
__version__ = "1.0.0"

# --------------------------------------------------------------------------
# Data model
# --------------------------------------------------------------------------

@dataclass
class DnsInfo:
    txid: int
    is_response: bool
    qname: str
    qtype: int
    qtype_name: str
    labels: list = field(default_factory=list)


@dataclass
class Packet:
    index: int
    ts: float
    length: int
    eth_src: str = ""
    eth_dst: str = ""
    ethertype: int = 0
    ip_src: str = ""
    ip_dst: str = ""
    ip_proto: int = -1
    proto_name: str = ""
    src_port: int = -1
    dst_port: int = -1
    tcp_flags: str = ""
    payload: bytes = b""
    dns: DnsInfo | None = None

    def summary(self) -> dict:
        d = {
            "index": self.index, "ts": round(self.ts, 6), "length": self.length,
            "eth_src": self.eth_src, "eth_dst": self.eth_dst,
            "ip_src": self.ip_src, "ip_dst": self.ip_dst,
            "proto": self.proto_name,
            "src_port": self.src_port if self.src_port >= 0 else None,
            "dst_port": self.dst_port if self.dst_port >= 0 else None,
            "tcp_flags": self.tcp_flags or None,
            "payload_len": len(self.payload),
        }
        if self.dns:
            d["dns"] = {"qname": self.dns.qname, "qtype": self.dns.qtype_name,
                        "is_response": self.dns.is_response}
        return d


@dataclass
class Finding:
    kind: str
    severity: str
    src: str
    dst: str
    detail: str
    evidence: dict = field(default_factory=dict)


# --------------------------------------------------------------------------
# Low-level parsers (raw bytes)
# --------------------------------------------------------------------------

def _mac(raw: bytes) -> str:
    return ":".join(f"{b:02x}" for b in raw)


def _ip(raw: bytes) -> str:
    return ".".join(str(b) for b in raw)


DNS_QTYPES = {1: "A", 2: "NS", 5: "CNAME", 10: "NULL", 15: "MX",
              16: "TXT", 28: "AAAA", 33: "SRV", 65: "HTTPS"}


def parse_dns(data: bytes) -> DnsInfo | None:
    """Parse a DNS message header + first question. Returns None if invalid."""
    if len(data) < 12:
        return None
    txid, flags, qdcount = struct.unpack_from("!HHH", data, 0)
    if qdcount < 1:
        return None
    labels, pos = [], 12
    while pos < len(data):
        ln = data[pos]
        if ln == 0:
            pos += 1
            break
        if ln & 0xC0 == 0xC0:  # compression pointer (unexpected in question)
            pos += 2
            break
        if ln > 63 or pos + 1 + ln > len(data):
            return None
        try:
            labels.append(data[pos + 1:pos + 1 + ln].decode("ascii"))
        except UnicodeDecodeError:
            labels.append(data[pos + 1:pos + 1 + ln].decode("latin-1"))
        pos += 1 + ln
    if pos + 4 > len(data) or not labels:
        return None
    qtype, _qclass = struct.unpack_from("!HH", data, pos)
    return DnsInfo(txid=txid, is_response=bool(flags & 0x8000),
                   qname=".".join(labels), qtype=qtype,
                   qtype_name=DNS_QTYPES.get(qtype, str(qtype)), labels=labels)


TCP_FLAG_BITS = [(0x01, "F"), (0x02, "S"), (0x04, "R"), (0x08, "P"),
                 (0x10, "A"), (0x20, "U"), (0x40, "E"), (0x80, "C")]


def parse_packet(index: int, ts: float, frame: bytes, linktype: int = 1) -> Packet:
    pkt = Packet(index=index, ts=ts, length=len(frame))
    data = frame
    if linktype == 1:  # Ethernet
        if len(data) < 14:
            return pkt
        pkt.eth_dst, pkt.eth_src = _mac(data[0:6]), _mac(data[6:12])
        pkt.ethertype = struct.unpack_from("!H", data, 12)[0]
        off = 14
        if pkt.ethertype == 0x8100 and len(data) >= 18:  # 802.1Q VLAN tag
            pkt.ethertype = struct.unpack_from("!H", data, 16)[0]
            off = 18
        if pkt.ethertype != 0x0800:  # not IPv4
            pkt.proto_name = f"ethertype-0x{pkt.ethertype:04x}"
            return pkt
        data = data[off:]
    elif linktype in (12, 101):  # raw IP
        pass
    else:
        pkt.proto_name = f"linktype-{linktype}"
        return pkt

    # IPv4
    if len(data) < 20 or data[0] >> 4 != 4:
        return pkt
    ihl = (data[0] & 0x0F) * 4
    if ihl < 20 or len(data) < ihl:
        return pkt
    total_len = struct.unpack_from("!H", data, 2)[0]
    pkt.ip_proto = data[9]
    pkt.ip_src, pkt.ip_dst = _ip(data[12:16]), _ip(data[16:20])
    body = data[ihl:total_len] if 0 < total_len <= len(data) else data[ihl:]

    if pkt.ip_proto == 6 and len(body) >= 20:  # TCP
        pkt.proto_name = "TCP"
        pkt.src_port, pkt.dst_port = struct.unpack_from("!HH", body, 0)
        data_off = (body[12] >> 4) * 4
        flags = body[13]
        pkt.tcp_flags = "".join(c for bit, c in TCP_FLAG_BITS if flags & bit)
        pkt.payload = body[data_off:] if 20 <= data_off <= len(body) else b""
    elif pkt.ip_proto == 17 and len(body) >= 8:  # UDP
        pkt.proto_name = "UDP"
        pkt.src_port, pkt.dst_port, udp_len = struct.unpack_from("!HHH", body, 0)
        pkt.payload = body[8:udp_len] if 8 <= udp_len <= len(body) else body[8:]
        if 53 in (pkt.src_port, pkt.dst_port):
            pkt.dns = parse_dns(pkt.payload)
    elif pkt.ip_proto == 1:
        pkt.proto_name = "ICMP"
        pkt.payload = body
    else:
        pkt.proto_name = f"IP-{pkt.ip_proto}"
        pkt.payload = body
    # DNS over TCP (2-byte length prefix) - best effort
    if pkt.proto_name == "TCP" and 53 in (pkt.src_port, pkt.dst_port) and len(pkt.payload) > 14:
        pkt.dns = parse_dns(pkt.payload[2:])
    return pkt


# --------------------------------------------------------------------------
# Classic pcap reader
# --------------------------------------------------------------------------

PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000),   # little-endian, microsecond
    b"\xa1\xb2\xc3\xd4": (">", 1_000_000),   # big-endian, microsecond
    b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000),  # little-endian, nanosecond
    b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),  # big-endian, nanosecond
}


def read_pcap(path: str | Path) -> list[Packet]:
    raw = Path(path).read_bytes()
    if len(raw) < 24:
        raise ValueError("file too short to be a pcap")
    magic = raw[:4]
    if magic not in PCAP_MAGICS:
        raise ValueError(f"not a classic pcap file (magic {magic.hex()}); "
                         "pcapng is not supported")
    endian, frac_div = PCAP_MAGICS[magic]
    _maj, _min, _tz, _sig, _snap, linktype = struct.unpack_from(endian + "HHIIII", raw, 4)
    packets, pos, idx = [], 24, 0
    rec = struct.Struct(endian + "IIII")
    while pos + 16 <= len(raw):
        ts_sec, ts_frac, incl_len, _orig_len = rec.unpack_from(raw, pos)
        pos += 16
        if pos + incl_len > len(raw):
            break  # truncated final record
        frame = raw[pos:pos + incl_len]
        pos += incl_len
        packets.append(parse_packet(idx, ts_sec + ts_frac / frac_div, frame, linktype))
        idx += 1
    return packets


# --------------------------------------------------------------------------
# Detection 1: port scan
# --------------------------------------------------------------------------

def detect_port_scans(packets, window: float = 60.0, threshold: int = 15) -> list[Finding]:
    """One source -> >= threshold distinct destination ports within `window`s."""
    by_pair: dict[tuple, list] = defaultdict(list)
    for p in packets:
        if p.proto_name in ("TCP", "UDP") and p.ip_src and p.dst_port >= 0:
            # Count connection attempts / probes, not replies with data.
            if p.proto_name == "TCP" and p.payload:
                continue
            by_pair[(p.ip_src, p.ip_dst)].append(p)
    findings = []
    for (src, dst), pkts in sorted(by_pair.items()):
        pkts.sort(key=lambda p: p.ts)
        best: list = []
        for i, p in enumerate(pkts):  # sliding window
            ports = {q.dst_port for q in pkts[i:] if q.ts - p.ts <= window}
            if len(ports) > len(best):
                best = sorted(ports)
        if len(best) >= threshold:
            findings.append(Finding(
                kind="port-scan", severity="high", src=src, dst=dst,
                detail=(f"{src} probed {len(best)} distinct ports on {dst} "
                        f"within {window:.0f}s (threshold {threshold})"),
                evidence={"distinct_ports": len(best), "ports": best[:64],
                          "window_seconds": window, "probe_packets": len(pkts)}))
    return findings


# --------------------------------------------------------------------------
# Detection 2: DNS tunneling heuristic
# --------------------------------------------------------------------------

def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s.lower())
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def dns_query_score(dns: DnsInfo) -> tuple[int, list[str]]:
    """Score one query: long labels, high entropy, TXT/NULL type."""
    score, reasons = 0, []
    longest = max((len(l) for l in dns.labels), default=0)
    if longest >= 30:
        score += 2
        reasons.append(f"long label ({longest} chars)")
    elif longest >= 20:
        score += 1
        reasons.append(f"unusually long label ({longest} chars)")
    joined = "".join(dns.labels[:-2]) if len(dns.labels) > 2 else "".join(dns.labels)
    ent = shannon_entropy(joined)
    if len(joined) >= 20 and ent >= 3.5:
        score += 2
        reasons.append(f"high-entropy subdomain (H={ent:.2f})")
    if dns.qtype_name in ("TXT", "NULL"):
        score += 1
        reasons.append(f"{dns.qtype_name} query")
    if len(dns.qname) >= 100:
        score += 1
        reasons.append(f"very long qname ({len(dns.qname)} chars)")
    return score, reasons


def detect_dns_tunneling(packets, min_suspicious: int = 5) -> list[Finding]:
    by_pair: dict[tuple, list] = defaultdict(list)
    for p in packets:
        if p.dns and not p.dns.is_response:
            by_pair[(p.ip_src, p.ip_dst)].append(p)
    findings = []
    for (src, dst), pkts in sorted(by_pair.items()):
        suspicious, txt_null, examples, reasons = [], 0, [], Counter()
        for p in pkts:
            if p.dns.qtype_name in ("TXT", "NULL"):
                txt_null += 1
            score, why = dns_query_score(p.dns)
            if score >= 3:
                suspicious.append(p)
                reasons.update(why)
                if len(examples) < 3:
                    examples.append(p.dns.qname)
        many_txt = txt_null >= 5 and txt_null >= 0.5 * len(pkts)
        if len(suspicious) >= min_suspicious or (many_txt and len(suspicious) >= 3):
            findings.append(Finding(
                kind="dns-tunneling", severity="high", src=src, dst=dst,
                detail=(f"{src} sent {len(suspicious)} tunneling-like DNS queries "
                        f"to {dst} ({txt_null} TXT/NULL of {len(pkts)} total)"),
                evidence={"suspicious_queries": len(suspicious),
                          "total_queries": len(pkts), "txt_null_queries": txt_null,
                          "reasons": dict(reasons), "examples": examples}))
    return findings


# --------------------------------------------------------------------------
# Detection 3: cleartext credentials (passwords redacted)
# --------------------------------------------------------------------------

REDACTED = "***REDACTED***"
_BASIC_RE = re.compile(r"Authorization:\s*Basic\s+([A-Za-z0-9+/=]{4,})", re.I)
_FTP_USER_RE = re.compile(r"^USER\s+(\S+)", re.I | re.M)
_FTP_PASS_RE = re.compile(r"^PASS\s+(\S+)", re.I | re.M)
_TELNET_RE = re.compile(r"(login|username|password)\s*[:>]\s*(\S+)", re.I)


def _redact_basic(token: str) -> str:
    try:
        decoded = base64.b64decode(token + "=" * (-len(token) % 4)).decode("utf-8", "replace")
        user = decoded.split(":", 1)[0]
        return f"user={user!r} password={REDACTED}"
    except Exception:
        return f"user=<undecodable> password={REDACTED}"


def detect_cleartext_credentials(packets) -> list[Finding]:
    findings = []
    for p in packets:
        if p.proto_name != "TCP" or not p.payload:
            continue
        text = p.payload.decode("latin-1", "replace")
        m = _BASIC_RE.search(text)
        if m:
            findings.append(Finding(
                kind="cleartext-credentials", severity="high",
                src=p.ip_src, dst=p.ip_dst,
                detail=f"HTTP Basic auth in cleartext on packet #{p.index}: {_redact_basic(m.group(1))}",
                evidence={"protocol": "HTTP", "packet_index": p.index,
                          "dst_port": p.dst_port, "credential": _redact_basic(m.group(1))}))
        # FTP: commands normally on port 21, but match the verbs anywhere.
        mu, mp = _FTP_USER_RE.search(text), _FTP_PASS_RE.search(text)
        if mu and (p.dst_port == 21 or mp):
            findings.append(Finding(
                kind="cleartext-credentials", severity="high",
                src=p.ip_src, dst=p.ip_dst,
                detail=f"FTP login in cleartext on packet #{p.index}: user={mu.group(1)!r}",
                evidence={"protocol": "FTP", "packet_index": p.index,
                          "dst_port": p.dst_port, "username": mu.group(1)}))
        if mp and (p.dst_port == 21 or mu):
            findings.append(Finding(
                kind="cleartext-credentials", severity="critical",
                src=p.ip_src, dst=p.ip_dst,
                detail=f"FTP password in cleartext on packet #{p.index}: password={REDACTED}",
                evidence={"protocol": "FTP", "packet_index": p.index,
                          "dst_port": p.dst_port, "password": REDACTED}))
        # Telnet-ish: interactive login/password prompts on port 23.
        if 23 in (p.src_port, p.dst_port):
            mt = _TELNET_RE.search(text)
            if mt:
                label = mt.group(1).lower()
                shown = REDACTED if label == "password" else mt.group(2)
                findings.append(Finding(
                    kind="cleartext-credentials", severity="high",
                    src=p.ip_src, dst=p.ip_dst,
                    detail=(f"Telnet {label} in cleartext on packet #{p.index}: {shown}"),
                    evidence={"protocol": "Telnet", "packet_index": p.index,
                              "field": label, "value": shown}))
    return findings


# --------------------------------------------------------------------------
# Analysis + reporting
# --------------------------------------------------------------------------

def analyze(packets, scan_window=60.0, scan_threshold=15) -> dict:
    findings = (detect_port_scans(packets, scan_window, scan_threshold)
                + detect_dns_tunneling(packets)
                + detect_cleartext_credentials(packets))
    proto_counts = Counter(p.proto_name or "unknown" for p in packets)
    talkers = Counter(p.ip_src for p in packets if p.ip_src)
    return {
        "tool": "pcap_lite", "version": __version__, "author": __author__,
        "packet_count": len(packets),
        "protocols": dict(sorted(proto_counts.items())),
        "top_talkers": [{"ip": ip, "packets": n} for ip, n in talkers.most_common(5)],
        "findings": [asdict(f) for f in findings],
        "packets": [p.summary() for p in packets],
    }


def render_text(report: dict, source: str) -> str:
    lines = [f"pcap_lite {report['version']} - {source}",
             f"packets: {report['packet_count']}  protocols: "
             + ", ".join(f"{k}={v}" for k, v in report["protocols"].items())]
    if report["top_talkers"]:
        lines.append("top talkers: " + ", ".join(
            f"{t['ip']} ({t['packets']})" for t in report["top_talkers"]))
    lines.append("")
    if not report["findings"]:
        lines.append("No findings.")
    else:
        lines.append(f"FINDINGS ({len(report['findings'])}):")
        for f in report["findings"]:
            lines.append(f"  [{f['severity'].upper()}] {f['kind']}: {f['detail']}")
            for k, v in f["evidence"].items():
                lines.append(f"      {k}: {v}")
    return "\n".join(lines)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="pcap_lite.py",
        description="Raw packet analyzer: parse a classic pcap and detect "
                    "port scans, DNS tunneling and cleartext credentials.")
    ap.add_argument("pcap", help="path to a classic .pcap file")
    ap.add_argument("--json", action="store_true", help="emit JSON instead of text")
    ap.add_argument("--scan-window", type=float, default=60.0,
                    help="port-scan window in seconds (default 60)")
    ap.add_argument("--scan-threshold", type=int, default=15,
                    help="distinct ports in window to flag a scan (default 15)")
    args = ap.parse_args(argv)
    try:
        packets = read_pcap(args.pcap)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    report = analyze(packets, args.scan_window, args.scan_threshold)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(render_text(report, args.pcap))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
