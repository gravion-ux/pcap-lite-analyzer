# pcap_lite — Raw Packet Analyzer

**Raw pcap analysis in pure Python — parse Ethernet/IP/TCP/UDP/DNS by hand and detect port scans, DNS tunneling and cleartext credentials.**

Offline, stdlib-only Python tool that parses classic pcap files by hand
(`struct`, no third-party packet libraries) — Ethernet, IPv4, TCP, UDP and
DNS — and flags three classic network-attack patterns.

**Author:** Priyanshu Kumar Thakur · **License:** MIT

> For authorized lab / defensive use: analyze captures from networks you own
> or have permission to inspect.

## Attack background

### 1. Recon / port scanning
Before exploiting anything, an attacker maps what is listening. A scanner
sends connection probes (often bare TCP SYNs) to many destination ports on a
target in a short burst and infers open/closed/filtered from the replies.
Normal clients talk to a handful of service ports; one source touching
dozens of distinct ports on one host within a minute is a strong recon
signal. `pcap_lite` groups payload-less TCP/UDP probes by source→destination
and flags ≥15 distinct destination ports inside a sliding 60-second window
(both tunable via CLI flags).

### 2. DNS exfiltration / tunneling
DNS is rarely blocked outbound, so malware encodes stolen data into query
labels (`<encoded-chunk>.tunnel.example.net`) and uses TXT/NULL records for
the larger replies a tunnel needs. The fingerprints: unusually long labels,
high-entropy (encoded-looking) subdomains, very long qnames, and an
abnormal share of TXT/NULL queries. `pcap_lite` scores each query on label
length, Shannon entropy of the subdomain, qname length and record type, and
flags a source sending many high-scoring queries to one resolver.

### 3. Cleartext protocols
HTTP Basic auth is only base64 — anyone on the path can decode it. FTP sends
`USER`/`PASS` in plain text, and Telnet echoes interactive logins
unencrypted. On any shared or tapped network these hand credentials to a
passive listener. `pcap_lite` scans TCP payloads for HTTP `Authorization:
Basic`, FTP `USER`/`PASS` and Telnet-style login/password prompts.
**Passwords are always redacted in output** — only the username, protocol,
packet index and port are reported.

## Usage

```bash
# generate the bundled sample capture (normal HTTP, FTP login,
# a 30-port scan burst, DNS tunneling-like TXT queries)
python3 make_sample_pcap.py

# analyze it (text report)
python3 pcap_lite.py sample.pcap

# machine-readable report (findings + per-packet summaries)
python3 pcap_lite.py sample.pcap --json

# tune the port-scan detection
python3 pcap_lite.py capture.pcap --scan-window 30 --scan-threshold 10
```

Requires Python 3.10+. No dependencies. Classic pcap only (little/big
endian, micro/nanosecond); pcapng is rejected with a clear error. Ethernet
(incl. 802.1Q VLAN) and raw-IP link types are supported.

## Sample output

```text
$ python3 pcap_lite.py sample.pcap
pcap_lite 1.0.0 - sample.pcap
packets: 44  protocols: TCP=34, UDP=10
top talkers: 192.168.1.99 (38), 192.168.1.50 (5), 93.184.216.34 (1)

FINDINGS (5):
  [HIGH] port-scan: 192.168.1.99 probed 30 distinct ports on 192.168.1.20 within 60s (threshold 15)
      distinct_ports: 30
      ports: [20, 21, 22, ..., 49]
      window_seconds: 60.0
      probe_packets: 30
  [HIGH] dns-tunneling: 192.168.1.99 sent 8 tunneling-like DNS queries to 8.8.8.8 (8 TXT/NULL of 8 total)
      suspicious_queries: 8
      txt_null_queries: 8
      examples: ['aGVsbG8td29ybGQtdGhpcy1pcw.tunnel.example.net', ...]
  [HIGH] cleartext-credentials: HTTP Basic auth in cleartext on packet #0: user='alice' password=***REDACTED***
  [HIGH] cleartext-credentials: FTP login in cleartext on packet #4: user='bob'
  [CRITICAL] cleartext-credentials: FTP password in cleartext on packet #5: password=***REDACTED***
```

## Files

| File | Purpose |
|---|---|
| `pcap_lite.py` | Parser + detections + CLI (`--json`, `--scan-window`, `--scan-threshold`) |
| `make_sample_pcap.py` | Hand-builds `sample.pcap` (checksums included) |
| `sample.pcap` | Generated sample capture, 44 packets |
| `test_pcap_lite.py` | `unittest` suite, packets generated in-memory |

## Tests

```bash
python3 -m unittest test_pcap_lite -v
```

11 tests: TCP/UDP/DNS parsing, non-IPv4 and truncated frames, pcap
write/read round-trip, non-pcap rejection, each detection firing on attack
traffic and staying silent on benign traffic, entropy scoring, credential
redaction, and an end-to-end run over the sample.

## Limitations

- IPv4 only; no fragment reassembly, TCP stream reassembly, or TLS inspection.
- DNS parsing covers the question section (incl. DNS-over-TCP length prefix).
- Heuristics, not signatures: slow scans and low-and-slow exfiltration under
  the thresholds will not fire — tune the flags for your environment.

## Who is this for

Network security analysts and students who want to understand packets at byte level and triage captures without heavy tooling.

**Keywords:** pcap analyzer, packet analysis, DNS tunneling detection, port scan detection, cleartext credentials, network forensics, Wireshark alternative.

Built by Priyanshu Kumar Thakur — https://gravion-ux.github.io/portfolio/
