"""
Generate realistic sample PCAP files for testing, demonstration, and offline inspection.
Output files are saved in the samples/ directory.
"""

import os
from network_analyzer.capture.pcap_handler import PCAPWriter
from network_analyzer.capture.generator import TrafficGenerator


def generate_all_samples():
    output_dir = os.path.join(os.path.dirname(__file__), "samples")
    os.makedirs(output_dir, exist_ok=True)

    # 1. Normal Traffic PCAP
    normal_pcap = os.path.join(output_dir, "normal_traffic.pcap")
    print(f"Generating {normal_pcap}...")
    with PCAPWriter(normal_pcap) as writer:
        for raw, ts in TrafficGenerator.generate_normal_web_session():
            writer.write_packet(raw, ts)

    # 2. SYN Flood Attack PCAP
    syn_pcap = os.path.join(output_dir, "syn_flood_attack.pcap")
    print(f"Generating {syn_pcap}...")
    with PCAPWriter(syn_pcap) as writer:
        for raw, ts in TrafficGenerator.generate_syn_flood(count=60):
            writer.write_packet(raw, ts)

    # 3. Port Scan Attack PCAP
    scan_pcap = os.path.join(output_dir, "port_scan_attack.pcap")
    print(f"Generating {scan_pcap}...")
    with PCAPWriter(scan_pcap) as writer:
        for raw, ts in TrafficGenerator.generate_port_scan():
            writer.write_packet(raw, ts)

    # 4. DNS Tunneling Attack PCAP
    dns_pcap = os.path.join(output_dir, "dns_tunneling_attack.pcap")
    print(f"Generating {dns_pcap}...")
    with PCAPWriter(dns_pcap) as writer:
        for raw, ts in TrafficGenerator.generate_dns_tunneling(count=30):
            writer.write_packet(raw, ts)

    # 5. Combined Security Scenario PCAP
    combined_pcap = os.path.join(output_dir, "combined_soc_scenario.pcap")
    print(f"Generating {combined_pcap}...")
    with PCAPWriter(combined_pcap) as writer:
        for raw, ts in TrafficGenerator.generate_normal_web_session():
            writer.write_packet(raw, ts)
        for raw, ts in TrafficGenerator.generate_port_scan():
            writer.write_packet(raw, ts)
        for raw, ts in TrafficGenerator.generate_syn_flood(count=40):
            writer.write_packet(raw, ts)
        for raw, ts in TrafficGenerator.generate_dns_tunneling(count=20):
            writer.write_packet(raw, ts)

    print(f"[+] All sample PCAP files generated successfully in '{output_dir}'.")


if __name__ == "__main__":
    generate_all_samples()
