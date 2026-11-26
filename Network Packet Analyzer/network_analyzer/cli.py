"""
Command Line Interface (CLI) for Network Packet Analyzer.
Supports live sniffing, PCAP analysis, simulation, and report generation.
"""

import sys
import os
import time
import argparse
import json
from typing import Optional

from .models import ParsedPacket, AnomalyAlert, ProtocolType
from .detector.engine import AnomalyDetectionEngine
from .capture.pcap_handler import PCAPReader, PCAPWriter
from .capture.sniffer import LiveSniffer
from .capture.generator import TrafficGenerator
from .dissectors.packet_parser import parse_packet
from .web.server import DashboardServer

# ANSI Terminal Colors
CYAN = "\033[96m"
BLUE = "\033[94m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
RED = "\033[91m"
MAGENTA = "\033[95m"
BOLD = "\033[1m"
DIM = "\033[2m"
RESET = "\033[0m"


def print_banner():
    banner = f"""
{CYAN}{BOLD}======================================================================
  _   _      _                      _      _____           _        _   
 | \\ | | ___| |___      _____  _ __| | __ |  ___|_ _ _ __ | |_  ___| |_ 
 |  \\| |/ _ \\ __\\ \\ /\\ / / _ \\| '__| |/ / | |_ / _` | '_ \\| __|/ _ \\ __|
 | |\\  |  __/ |_ \\ V  V / (_) | |  |   <  |  _| (_| | | | | |_|  __/ |_ 
 |_| \\_|\\___|\\__| \\_/\\_/ \\___/|_|  |_|\\_\\ |_|  \\__,_|_| |_|\\__|\\___|\\__|
                                      Analyzer & Anomaly Detection SOC
======================================================================{RESET}
"""
    print(banner)


def format_proto_colored(proto: str) -> str:
    color = {
        "TCP": BLUE,
        "UDP": MAGENTA,
        "DNS": CYAN,
        "ICMP": YELLOW,
        "ARP": YELLOW,
        "IPv4": GREEN
    }.get(proto, RESET)
    return f"{color}{BOLD}[{proto:<4}]{RESET}"


def print_packet_line(pkt: ParsedPacket):
    time_str = time.strftime("%H:%M:%S", time.localtime(pkt.timestamp)) + f".{int((pkt.timestamp % 1) * 1000):03d}"
    proto_str = format_proto_colored(pkt.highest_protocol.value)
    src = f"{pkt.src_endpoint:<21}"
    dst = f"{pkt.dst_endpoint:<21}"
    warn = f"{RED}{BOLD}!ALERT! {RESET}" if pkt.is_anomaly else "       "

    print(f"{DIM}#{pkt.packet_id:<4}{RESET} {time_str} {proto_str} {src} -> {dst} {warn}{pkt.summary[:60]}")


def print_alert_card(alert: AnomalyAlert):
    border_color = RED if alert.severity.value in ("CRITICAL", "HIGH") else YELLOW
    print(f"\n{border_color}{BOLD}┌──────────────────────────────────────────────────────────────────┐")
    print(f"│ [THREAT DETECTED] {alert.alert_type:<46} │")
    print(f"├──────────────────────────────────────────────────────────────────┤{RESET}")
    print(f"  {BOLD}ID:{RESET}          {alert.alert_id}")
    print(f"  {BOLD}Severity:{RESET}    {alert.severity.value}")
    print(f"  {BOLD}Attacker:{RESET}    {alert.source_ip}")
    print(f"  {BOLD}Target:{RESET}      {alert.target_ip}")
    print(f"  {BOLD}Description:{RESET} {alert.description}")
    print(f"  {BOLD}Mitigation:{RESET}  {GREEN}{alert.mitigation}{RESET}")
    print(f"{border_color}{BOLD}└──────────────────────────────────────────────────────────────────┘{RESET}\n")


def run_cli():
    parser = argparse.ArgumentParser(
        description="Network Packet Analyzer & Cybersecurity Anomaly Detection System"
    )
    parser.add_argument("--pcap", type=str, help="Analyze an existing .pcap file")
    parser.add_argument("--live", action="store_true", help="Start live raw socket packet sniffer")
    parser.add_argument("--interface", type=str, default=None, help="Interface IP address for live capture")
    parser.add_argument("--simulate", type=str, choices=["normal", "syn_flood", "port_scan", "dns_tunnel", "udp_flood", "all"], help="Simulate attack or benign traffic")
    parser.add_argument("--web", action="store_true", help="Launch the Web SOC Dashboard")
    parser.add_argument("--port", type=int, default=8088, help="Port for the Web SOC Dashboard (default: 8088)")
    parser.add_argument("--host", type=str, default="127.0.0.1", help="Host address for Web SOC Dashboard")
    parser.add_argument("--filter", type=str, default=None, help="Filter by protocol (TCP, UDP, DNS, ICMP, ARP)")
    parser.add_argument("--anomalies-only", action="store_true", help="Only display packets that trigger security alerts")
    parser.add_argument("--save-pcap", type=str, default=None, help="Save captured or simulated packets to .pcap file")
    parser.add_argument("--report", type=str, default=None, help="Generate JSON security and forensics report")

    args = parser.parse_args()

    print_banner()

    engine = AnomalyDetectionEngine(alert_callback=print_alert_card)
    pcap_writer = PCAPWriter(args.save_pcap) if args.save_pcap else None
    if pcap_writer:
        pcap_writer.open()

    all_packets = []

    # Case 1: Web Dashboard Mode
    if args.web:
        print(f"{GREEN}[+] Initializing SOC Web Dashboard at http://{args.host}:{args.port}/{RESET}")
        sniffer = LiveSniffer(interface_ip=args.interface) if args.live else None
        server = DashboardServer(engine=engine, sniffer=sniffer, host=args.host, port=args.port)
        server.start()

        # Pre-populate with normal session if empty
        server.simulate_traffic("normal")

        print(f"{CYAN}[+] SOC Dashboard running! Open http://{args.host}:{args.port}/ in your browser.{RESET}")
        print(f"{DIM}[*] Press Ctrl+C to terminate the server.{RESET}")
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            print("\nShutting down SOC Web Dashboard...")
            server.stop()
            sys.exit(0)

    # Case 2: PCAP File Analysis
    if args.pcap:
        if not os.path.isfile(args.pcap):
            print(f"{RED}[!] Error: File '{args.pcap}' not found.{RESET}")
            sys.exit(1)

        print(f"{CYAN}[+] Reading and analyzing PCAP file: {args.pcap}{RESET}\n")
        with PCAPReader(args.pcap) as reader:
            for pkt in reader.read_packets():
                engine.process_packet(pkt)
                all_packets.append(pkt)

                if args.filter and pkt.highest_protocol.value.upper() != args.filter.upper():
                    continue
                if args.anomalies_only and not pkt.is_anomaly:
                    continue

                print_packet_line(pkt)
                if pcap_writer:
                    pcap_writer.write_packet(pkt.raw_bytes, pkt.timestamp)

    # Case 3: Simulation Mode
    elif args.simulate:
        sim_type = args.simulate
        print(f"{CYAN}[+] Running network traffic simulation: {sim_type.upper()}{RESET}\n")

        raw_packets = []
        if sim_type in ("normal", "all"):
            print(f"{GREEN}[*] Generating normal web session (DNS -> TCP 3-way Handshake -> HTTP GET -> Teardown)...{RESET}")
            raw_packets.extend(TrafficGenerator.generate_normal_web_session())
        if sim_type in ("syn_flood", "all"):
            print(f"{YELLOW}[*] Generating TCP SYN Flood attack (spoofed IPs, high rate)...{RESET}")
            raw_packets.extend(TrafficGenerator.generate_syn_flood(count=50))
        if sim_type in ("port_scan", "all"):
            print(f"{YELLOW}[*] Generating Horizontal Port Scan reconnaissance...{RESET}")
            raw_packets.extend(TrafficGenerator.generate_port_scan())
        if sim_type in ("dns_tunnel", "all"):
            print(f"{YELLOW}[*] Generating DNS Tunneling / Covert Data Exfiltration queries...{RESET}")
            raw_packets.extend(TrafficGenerator.generate_dns_tunneling(count=20))
        if sim_type in ("udp_flood", "all"):
            print(f"{YELLOW}[*] Generating UDP Flood attack...{RESET}")
            raw_packets.extend(TrafficGenerator.generate_udp_flood(count=45))

        for idx, (raw_bytes, ts) in enumerate(raw_packets, 1):
            pkt = parse_packet(raw_bytes, packet_id=idx, timestamp=ts, link_type=1)
            engine.process_packet(pkt)
            all_packets.append(pkt)

            if args.filter and pkt.highest_protocol.value.upper() != args.filter.upper():
                continue
            if args.anomalies_only and not pkt.is_anomaly:
                continue

            print_packet_line(pkt)
            if pcap_writer:
                pcap_writer.write_packet(pkt.raw_bytes, pkt.timestamp)

    # Case 4: Live Sniffing
    elif args.live:
        print(f"{GREEN}[+] Starting live packet capture on interface {args.interface or 'default'}...{RESET}")
        print(f"{DIM}[*] Press Ctrl+C to stop capture.{RESET}\n")

        def on_packet(pkt: ParsedPacket):
            engine.process_packet(pkt)
            all_packets.append(pkt)
            if args.filter and pkt.highest_protocol.value.upper() != args.filter.upper():
                return
            if args.anomalies_only and not pkt.is_anomaly:
                return
            print_packet_line(pkt)
            if pcap_writer:
                pcap_writer.write_packet(pkt.raw_bytes, pkt.timestamp)

        sniffer = LiveSniffer(interface_ip=args.interface, packet_callback=on_packet)
        sniffer.start()

        try:
            while sniffer.is_running():
                time.sleep(0.5)
        except KeyboardInterrupt:
            print(f"\n{YELLOW}[*] Stopping live capture...{RESET}")
            sniffer.stop()

    else:
        # Default fallback: show help and run interactive demo
        print(f"{YELLOW}No mode specified. Launching Web SOC Dashboard by default...{RESET}")
        print(f"{DIM}Tip: Run 'python main.py --help' to see all capture and analysis options.{RESET}\n")
        server = DashboardServer(engine=engine, host=args.host, port=args.port)
        server.start()
        server.simulate_traffic("normal")
        server.simulate_traffic("syn_flood")
        print(f"{GREEN}[+] SOC Dashboard running at http://{args.host}:{args.port}/{RESET}")
        print(f"{DIM}[*] Press Ctrl+C to exit.{RESET}")
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            server.stop()
            sys.exit(0)

    # Print Summary Statistics
    stats = engine.get_statistics()
    print(f"\n{CYAN}{BOLD}==================== CAPTURE & FORENSIC SUMMARY ===================={RESET}")
    print(f"  {BOLD}Total Packets Analyzed:{RESET}  {stats['total_packets']}")
    print(f"  {BOLD}Total Volume:{RESET}            {stats['total_bytes'] / 1024:.2f} KB")
    print(f"  {BOLD}Anomalies Detected:{RESET}      {RED if stats['total_anomalies'] > 0 else GREEN}{stats['total_anomalies']}{RESET}")
    print(f"  {BOLD}Protocol Breakdown:{RESET}")
    for p, c in stats['protocols'].items():
        if c > 0:
            print(f"    - {p:<8}: {c}")

    if pcap_writer:
        pcap_writer.close()
        print(f"\n{GREEN}[+] Captured traffic saved to: {args.save_pcap}{RESET}")

    if args.report:
        report_data = {
            "statistics": stats,
            "alerts": engine.get_alerts(),
            "analyzed_at": time.strftime("%Y-%m-%d %H:%M:%S")
        }
        with open(args.report, "w") as rf:
            json.dump(report_data, rf, indent=2)
        print(f"{GREEN}[+] JSON Forensic Report written to: {args.report}{RESET}")


if __name__ == "__main__":
    run_cli()
