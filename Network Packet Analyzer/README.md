# Network Packet Analyzer & SOC Anomaly Detection System

A pure-Python, zero-dependency network packet capture, deep protocol dissection, and cybersecurity anomaly detection framework. Features a real-time Security Operations Center (SOC) web dashboard, a rich command-line interface, Wireshark-compatible PCAP read/write capabilities, and synthetic cyberattack simulation.

---

## Architecture Overview

```
+-------------------------------------------------------------------------------+
|                           NETWORK PACKET ANALYZER                             |
+-------------------------------------------------------------------------------+
|                                                                               |
|   1. INGESTION LAYER                                                          |
|      +------------------------+  +--------------------+  +----------------+   |
|      |  Live Sniffer (Raw     |  | Pure-Python PCAP   |  | Synthetic      |   |
|      |  Sockets / SIO_RCVALL) |  | Reader / Writer    |  | Attack & Stream|   |
|      +-----------+------------+  +---------+----------+  +-------+--------+   |
|                  |                         |                     |            |
|                  +-------------------------+---------------------+            |
|                                            |                                  |
|   2. DEEP PROTOCOL DISSECTORS              v                                  |
|      +--------------------------------------------------------------------+   |
|      | Ethernet II | IPv4 & IPv6 | TCP (Handshakes) | UDP | DNS | ICMP    |   |
|      +-------------------------------------+------------------------------+   |
|                                            |                                  |
|   3. ANOMALY & THREAT DETECTION ENGINE     v                                  |
|      +--------------------------------------------------------------------+   |
|      | - TCP SYN Flood Detection (Sliding Window & Ratio Analysis)        |   |
|      | - Port Scanning Reconnaissance (Horizontal & Vertical Probes)      |   |
|      | - DNS Tunneling & Exfiltration (Shannon Entropy & Length Analysis) |   |
|      | - UDP Flooding & Amplification (Bursts & Volumetric Spikes)        |   |
|      | - TCP Anomalies (XMAS Scans, NULL Scans, Invalid SYN+FIN, LAND)    |   |
|      +-------------------------------------+------------------------------+   |
|                                            |                                  |
|   4. PRESENTATION & FORENSICS              v                                  |
|      +-------------------------------------+------------------------------+   |
|      |  Real-Time Web SOC Dashboard        |  Interactive CLI Inspector   |   |
|      |  - Live Packet Table & Search       |  - Colorized Live Stream     |   |
|      |  - Threat Alerts Feed & Mitigations |  - Forensics JSON Reporting  |   |
|      |  - Hex Dump & ASCII Inspector       |  - Automated Test Suites     |   |
|      +-------------------------------------+------------------------------+   |
+-------------------------------------------------------------------------------+
```

---

## Key Capabilities

### 1. Packet Capture & Ingestion
- **Live Raw Socket Sniffing**: Uses Python's native socket library (`AF_INET, SOCK_RAW, IPPROTO_IP`) with Windows `SIO_RCVALL` promiscuous mode support and Linux `AF_PACKET` compatibility.
- **Pure Python PCAP Reader & Writer**: Reads and writes standard libpcap `.pcap` files compatible with Wireshark and `tcpdump`. Supports both big-endian and little-endian captures without third-party C libraries.
- **Realistic Synthetic Traffic Generator**: Assembles RFC-compliant binary packets with calculated checksums (IPv4 one's complement, TCP pseudo-header checksum, UDP, ICMP) for normal web sessions, DNS queries, and attack scenarios.

### 2. Deep Protocol Dissection & Understanding
- **Ethernet II**: MAC address resolution, 802.1Q VLAN encapsulation tag parsing, EtherType dispatch (IPv4 `0x0800`, IPv6 `0x86DD`, ARP `0x0806`).
- **IPv4 & IPv6**: Header length, DSCP/ECN, Total Length, Identification, Fragmentation flags (DF, MF), TTL, Protocol mapping, Checksum verification, Source/Destination IPs.
- **TCP (Transmission Control Protocol)**:
  - Source and Destination ports with automatic service name mapping (HTTP 80, HTTPS 443, SSH 22, FTP 21, DNS 53, MySQL 3306, etc.).
  - Sequence and Acknowledgment numbers.
  - Complete TCP flags: **SYN, ACK, FIN, RST, PSH, URG, ECE, CWR, NS**.
  - Window size, Data offset, Urgent pointer, and Options.
  - Handshake and session teardown tracking.
- **UDP (User Datagram Protocol)**:
  - Source and Destination ports with service recognition (DNS 53, DHCP 67/68, NTP 123, SNMP 161, Syslog 514, etc.).
  - Length and Checksum fields.
- **DNS (Domain Name System)**:
  - Transaction ID and flags: QR (Query/Response), Opcode, Authoritative Answer (AA), Truncated (TC), Recursion Desired (RD), Recursion Available (RA), Response Code (RCODE: No Error, NXDOMAIN, Server Failure, etc.).
  - Full DNS Pointer Compression Decompression algorithm (`0xC000` pointers).
  - Question parsing: QNAME, QTYPE (A, AAAA, CNAME, MX, TXT, PTR, NS, SOA, ANY), QCLASS.
  - Resource Record parsing: NAME, TYPE, CLASS, TTL, RDLENGTH, RDATA decoding.
- **ICMP & ARP**: Echo Request/Reply (ping), type/code mapping, identifier, sequence number, and ARP hardware/IP translation.

### 3. Cybersecurity Anomaly & Threat Detection Engine
The stateful detection engine processes every packet through sliding time windows to detect malicious patterns:
- **TCP SYN Flood Attack**: Detects rapid bursts of unacknowledged TCP SYN packets targeting a specific host and port without completing 3-way handshakes. Emits **CRITICAL** severity alerts with recommended mitigations (e.g., SYN cookies, firewall rate limiting).
- **Port Scanning Reconnaissance**: Identifies single IP addresses rapidly probing multiple distinct destination ports (horizontal scan) or sweeping targets within a configurable time window.
- **DNS Tunneling & Covert Data Exfiltration**:
  - Calculates mathematical **Shannon Entropy**: \(H(X) = -\sum p(x)\log_2 p(x)\) on DNS query subdomains. Natural language domains have entropy \(< 3.2\); base64/hex encoded data exfiltration yields entropy \(> 3.6\).
  - Evaluates subdomain length, query volume, and TXT record abuse to flag command-and-control (C2) channels.
- **UDP Flood Attacks**: Flags abnormal packet rate spikes directed at services or random high ports.
- **Malformed & Evasion TCP Flags**:
  - **XMAS Scan**: Packets with `FIN + PSH + URG` flags active simultaneously.
  - **NULL Scan**: Packets with zero TCP control flags.
  - **SYN+FIN Combination**: Contradictory flag state used to bypass legacy stateless packet filters.
- **LAND Attack**: Ingress packets where Source IP/Port matches Destination IP/Port.

---

## Project Structure

```
y:\pro/
├── main.py                          # Unified CLI and web server launcher
├── generate_sample_pcaps.py         # Utility generating realistic sample PCAP files
├── README.md                        # Documentation and architecture guide
│
├── network_analyzer/
│   ├── __init__.py                  # Package exports and version metadata
│   ├── models.py                    # Dataclasses: ParsedPacket, Headers, Alerts, Stats
│   ├── cli.py                       # Rich command line interface with colored output
│   │
│   ├── dissectors/                  # Protocol dissection modules
│   │   ├── __init__.py
│   │   ├── ethernet.py              # Ethernet II and 802.1Q VLAN dissector
│   │   ├── ip.py                    # IPv4 and IPv6 header dissector
│   │   ├── tcp.py                   # TCP flags, options, and service dissector
│   │   ├── udp.py                   # UDP datagram dissector
│   │   ├── dns.py                   # DNS query, response, pointer decompression
│   │   ├── icmp.py                  # ICMP echo request/reply dissector
│   │   ├── arp.py                   # ARP request/reply dissector
│   │   └── packet_parser.py         # Root parser orchestrator
│   │
│   ├── capture/                     # Packet capture and I/O
│   │   ├── __init__.py
│   │   ├── pcap_handler.py          # Pure Python PCAP reader and writer
│   │   ├── sniffer.py               # Windows SIO_RCVALL & Linux raw sniffer
│   │   └── generator.py             # RFC-compliant packet assembler & attack generator
│   │
│   ├── detector/                    # Cybersecurity threat detection
│   │   ├── __init__.py
│   │   ├── rules.py                 # Shannon entropy, SYN flood, Port scan, DNS tunnel
│   │   └── engine.py                # Stateful sliding-window correlation engine
│   │
│   └── web/                         # Real-time Web SOC Dashboard
│       ├── __init__.py
│       ├── server.py                # Built-in lightweight HTTP REST API server
│       └── static/
│           ├── index.html           # Modern SOC dashboard interface
│           ├── style.css            # Dark cybersecurity theme
│           └── app.js               # Live updates, charts, filters, modal inspector
│
├── samples/                         # Pre-generated sample PCAP files
│   ├── normal_traffic.pcap          # Normal web browsing (DNS + Handshake + HTTP)
│   ├── syn_flood_attack.pcap        # High-rate spoofed SYN flood
│   ├── port_scan_attack.pcap        # Multi-port reconnaissance sweep
│   ├── dns_tunneling_attack.pcap    # High-entropy covert data exfiltration
│   └── combined_soc_scenario.pcap   # Multi-vector blended cyberattack scenario
│
└── tests/                           # Complete test suite
    ├── __init__.py
    ├── test_dissectors.py           # Unit tests for Ethernet, IP, TCP, UDP, DNS, ICMP
    ├── test_pcap.py                 # Unit tests for PCAP reader/writer roundtrip
    ├── test_anomaly_detection.py    # Unit tests for detection heuristics
    └── test_web.py                  # Unit tests for dashboard state & API logic
```

---

## Quick Start Guide

### 1. Launch the Real-Time SOC Web Dashboard

Start the web server:
```bash
python main.py --web --port 8088
```
Then open your browser to:
```
http://127.0.0.1:8088/
```

**Dashboard Features:**
- **Live KPI Metrics**: Real-time packet throughput (pps), data rate (bps), and threat status.
- **Traffic Simulator Bar**: One-click injection of Normal Sessions, SYN Floods, Port Scans, DNS Tunneling, and UDP Floods.
- **Protocol Filter Bar**: Filter by `ALL`, `TCP`, `UDP`, `DNS`, `ICMP`, `ARP`, or `Threats Only`.
- **Search Bar**: Instant full-text search across IPs, ports, and packet contents.
- **Security Alerts Feed**: View detected attacks, severity badges, forensic evidence, and specific mitigation guidelines.
- **Deep Packet Inspector Modal**: Click any packet to open a hierarchical layer tree (Frame -> Ethernet -> IP -> TCP/UDP -> DNS) and a Wireshark-style Hex + ASCII dump.

---

### 2. Analyze a PCAP Capture File

Analyze an existing `.pcap` capture file from Wireshark or `tcpdump`:
```bash
python main.py --pcap samples/combined_soc_scenario.pcap
```

To display **only packets that triggered security alerts**:
```bash
python main.py --pcap samples/combined_soc_scenario.pcap --anomalies-only
```

To generate a full JSON forensics report:
```bash
python main.py --pcap samples/combined_soc_scenario.pcap --report forensic_report.json
```

---

### 3. Run Live Packet Sniffing

To capture live network traffic using native raw sockets:
```bash
# Note: On Windows, run PowerShell or Command Prompt as Administrator for raw sockets
python main.py --live
```

You can specify a network interface IP and save captured packets directly to a new PCAP file:
```bash
python main.py --live --interface 192.168.1.105 --save-pcap live_session.pcap
```

---

### 4. Simulate Attack Scenarios in the Terminal

Generate and analyze attack scenarios directly from the CLI:
```bash
# Simulate a TCP SYN Flood
python main.py --simulate syn_flood

# Simulate a Horizontal Port Scan
python main.py --simulate port_scan

# Simulate DNS Tunneling & Covert Exfiltration
python main.py --simulate dns_tunnel

# Simulate a Normal Web Session
python main.py --simulate normal

# Simulate all scenarios combined
python main.py --simulate all
```

---

### 5. Run the Automated Test Suite

Verify all 17 unit tests covering dissectors, PCAP I/O, anomaly heuristics, and dashboard logic:
```bash
python -m unittest discover tests
```

---

## Command-Line Arguments Reference

| Option | Argument | Description |
|---|---|---|
| `--pcap` | `<filepath>` | Read and analyze an existing `.pcap` capture file. |
| `--live` | _flag_ | Start live raw socket sniffer. |
| `--interface` | `<ip>` | Specific interface IP address for live capture. |
| `--simulate` | `normal` \| `syn_flood` \| `port_scan` \| `dns_tunnel` \| `udp_flood` \| `all` | Simulate synthetic benign or cyberattack network streams. |
| `--web` | _flag_ | Launch the interactive SOC Web Dashboard. |
| `--port` | `<int>` | Port for the Web SOC Dashboard (default: `8088`). |
| `--host` | `<ip>` | Host binding for Web SOC Dashboard (default: `127.0.0.1`). |
| `--filter` | `TCP` \| `UDP` \| `DNS` \| `ICMP` \| `ARP` | Display only packets matching the given protocol. |
| `--anomalies-only`| _flag_ | Only display packets that trigger security alerts. |
| `--save-pcap` | `<filepath>` | Export analyzed or generated packets to a standard `.pcap` file. |
| `--report` | `<filepath>` | Export full JSON forensic incident report. |

---

## Threat Detection Rule Details

### 1. SYN Flood Detection
- **Mechanism**: Monitors TCP connection initiation requests (SYN=1, ACK=0, RST=0). Tracks unacknowledged requests per destination IP within a sliding 5-second window.
- **Threshold**: Triggers when \(\ge 25\) unacknowledged SYNs are observed within 5.0 seconds.
- **Forensic Artifacts**: Count of attacking IPs, targeted service port, and sample packet identifiers.

### 2. Port Scanning Reconnaissance
- **Mechanism**: Tracks unique destination ports contacted by a single source IP inside a 10-second sliding window.
- **Threshold**: Triggers when a source queries \(\ge 7\) distinct ports.
- **Forensic Artifacts**: Sorted list of probed ports, total attempts, targeted host.

### 3. DNS Tunneling & Exfiltration
- **Mechanism**: Inspects query subdomain names for length (\(\ge 24\) characters) and calculates Shannon Entropy.
- **Threshold**: Flags queries with Shannon entropy \(\ge 3.6\) and repeated high-entropy queries to a common root domain.
- **Forensic Artifacts**: Suspicious query string, calculated entropy score, subdomain length, and query counts.

### 4. Protocol Flag Anomalies
- **XMAS Scan**: Flags packets with `FIN + PSH + URG` set simultaneously (Nmap `-sX`).
- **NULL Scan**: Flags TCP packets with zero control flags (Nmap `-sN`).
- **SYN+FIN Scan**: Flags illegal contradictory TCP state.
- **LAND Attack**: Flags packets where `src_ip == dst_ip` and `src_port == dst_port`.

---

## License

MIT License. Designed for cybersecurity education, incident response training, and network protocol analysis.
