#!/usr/bin/env python3
"""Unit tests for pcap_lite. Packets are generated in-memory.

Author: Priyanshu Kumar Thakur
License: MIT
"""
import base64
import tempfile
import unittest
from pathlib import Path

import make_sample_pcap as sample
import pcap_lite as pl


def parse(frame: bytes, ts: float = 0.0, index: int = 0) -> pl.Packet:
    return pl.parse_packet(index, ts, frame, linktype=1)


class TestParsing(unittest.TestCase):
    def test_tcp_http_packet(self):
        frame = sample.tcp("10.0.0.1", "10.0.0.2", 12345, 80,
                           b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        p = parse(frame)
        self.assertEqual((p.ip_src, p.ip_dst), ("10.0.0.1", "10.0.0.2"))
        self.assertEqual((p.proto_name, p.src_port, p.dst_port), ("TCP", 12345, 80))
        self.assertIn(b"GET /", p.payload)
        self.assertEqual(p.eth_src, "11:22:33:44:55:66")

    def test_udp_dns_query(self):
        frame = sample.udp("10.0.0.1", "8.8.8.8", 53000, 53,
                           sample.dns_query("www.example.com", 1))
        p = parse(frame)
        self.assertEqual(p.proto_name, "UDP")
        self.assertIsNotNone(p.dns)
        self.assertEqual(p.dns.qname, "www.example.com")
        self.assertEqual(p.dns.qtype_name, "A")
        self.assertFalse(p.dns.is_response)

    def test_dns_txt_and_invalid(self):
        p = parse(sample.udp("10.0.0.1", "8.8.8.8", 53000, 53,
                             sample.dns_query("data.example.net", 16)))
        self.assertEqual(p.dns.qtype_name, "TXT")
        self.assertIsNone(pl.parse_dns(b"\x00\x01short"))
        self.assertIsNone(pl.parse_dns(b""))

    def test_non_ipv4_and_truncated(self):
        arp = sample.ethernet(b"\x00" * 28, ethertype=0x0806)
        p = parse(arp)
        self.assertEqual(p.proto_name, "ethertype-0x0806")
        self.assertEqual(parse(b"\x00\x01\x02").proto_name, "")


class TestPcapRoundTrip(unittest.TestCase):
    def test_write_and_read_pcap(self):
        frames = sample.build_sample_frames()
        with tempfile.TemporaryDirectory() as td:
            path = sample.write_pcap(Path(td) / "s.pcap", frames)
            packets = pl.read_pcap(path)
        self.assertEqual(len(packets), len(frames))
        self.assertTrue(all(p.ip_src for p in packets))

    def test_rejects_non_pcap(self):
        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "bad.pcap"
            bad.write_bytes(b"not a pcap file at all......")
            with self.assertRaises(ValueError):
                pl.read_pcap(bad)


class TestDetections(unittest.TestCase):
    def test_port_scan_detected_and_benign_not(self):
        scan = [parse(sample.tcp("10.0.0.9", "10.0.0.2", 40000 + i, 20 + i,
                                 b"", flags=0x02), ts=float(i) * 0.1, index=i)
                for i in range(30)]
        findings = pl.detect_port_scans(scan)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].evidence["distinct_ports"], 30)
        benign = [parse(sample.tcp("10.0.0.1", "10.0.0.2", 50000, 80,
                                   b"GET / HTTP/1.0\r\n\r\n"), ts=0.0)]
        self.assertEqual(pl.detect_port_scans(benign), [])

    def test_dns_tunneling_detected_and_benign_not(self):
        frames = sample.build_sample_frames()
        packets = [parse(f, ts=t, index=i) for i, (t, f) in enumerate(frames)]
        findings = pl.detect_dns_tunneling(packets)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].src, sample.ATTACKER)
        self.assertGreaterEqual(findings[0].evidence["txt_null_queries"], 5)
        benign = [parse(sample.udp("10.0.0.1", "8.8.8.8", 53000, 53,
                                   sample.dns_query(f"www{i}.example.com", 1)),
                        ts=float(i), index=i) for i in range(10)]
        self.assertEqual(pl.detect_dns_tunneling(benign), [])

    def test_entropy(self):
        self.assertEqual(pl.shannon_entropy(""), 0.0)
        self.assertEqual(pl.shannon_entropy("aaaa"), 0.0)
        self.assertGreater(pl.shannon_entropy("aGVsbG8td29ybGQ"), 3.0)

    def test_cleartext_credentials_redacted(self):
        creds = base64.b64encode(b"alice:s3cr3t-value").decode()
        packets = [
            parse(sample.tcp("10.0.0.1", "10.0.0.2", 1234, 80,
                             f"GET / HTTP/1.1\r\nAuthorization: Basic {creds}\r\n\r\n".encode()),
                  index=0),
            parse(sample.tcp("10.0.0.1", "10.0.0.3", 1235, 21, b"USER bob\r\n"), index=1),
            parse(sample.tcp("10.0.0.1", "10.0.0.3", 1235, 21, b"PASS hunter2\r\n"), index=2),
            parse(sample.tcp("10.0.0.4", "10.0.0.1", 23, 1236, b"password: telnetpw\r\n"), index=3),
        ]
        findings = pl.detect_cleartext_credentials(packets)
        blob = repr([f.detail for f in findings]) + repr([f.evidence for f in findings])
        self.assertGreaterEqual(len(findings), 4)
        for secret in ("s3cr3t-value", "hunter2", "telnetpw"):
            self.assertNotIn(secret, blob)
        self.assertIn(pl.REDACTED, blob)
        self.assertIn("alice", blob)  # username may be shown, password never

    def test_sample_end_to_end_all_three_detections(self):
        frames = sample.build_sample_frames()
        packets = [parse(f, ts=t, index=i) for i, (t, f) in enumerate(frames)]
        report = pl.analyze(packets)
        kinds = {f["kind"] for f in report["findings"]}
        self.assertEqual(kinds, {"port-scan", "dns-tunneling",
                                 "cleartext-credentials"})
        self.assertEqual(report["packet_count"], len(frames))


if __name__ == "__main__":
    unittest.main()
