"""
Unit tests for cybersecurity anomaly detection engine & heuristics.
"""

import unittest
import time
from network_analyzer.detector.rules import (
    calculate_shannon_entropy,
    SYNFloodRule,
    PortScanRule,
    DNSTunnelingRule,
    UDPFloodRule,
    TCPAnomalyRule,
    LandAttackRule
)
from network_analyzer.detector.engine import AnomalyDetectionEngine
from network_analyzer.capture.generator import PacketBuilder, TrafficGenerator
from network_analyzer.dissectors.packet_parser import parse_packet


class TestAnomalyDetection(unittest.TestCase):

    def test_shannon_entropy(self):
        # Regular English domain names have lower entropy
        regular_entropy = calculate_shannon_entropy("google")
        self.assertLess(regular_entropy, 3.0)

        # Hex / base32 encoded data has high entropy
        random_hex = "4a7b9c1d8e0f22416b9e28f3a1d04c8b"
        high_entropy = calculate_shannon_entropy(random_hex)
        self.assertGreater(high_entropy, 3.5)

    def test_syn_flood_detection(self):
        engine = AnomalyDetectionEngine(syn_flood_threshold=15)
        raw_list = TrafficGenerator.generate_syn_flood(target_ip="192.168.1.50", target_port=80, count=25)

        alerts = []
        for idx, (raw_bytes, ts) in enumerate(raw_list, 1):
            pkt = parse_packet(raw_bytes, packet_id=idx, timestamp=ts, link_type=1)
            new_alerts = engine.process_packet(pkt)
            alerts.extend(new_alerts)

        self.assertGreater(len(alerts), 0)
        syn_alerts = [a for a in alerts if "SYN Flood" in a.alert_type]
        self.assertGreater(len(syn_alerts), 0)
        self.assertEqual(syn_alerts[0].severity.value, "CRITICAL")
        self.assertIn("192.168.1.50:80", syn_alerts[0].target_ip)

    def test_port_scan_detection(self):
        engine = AnomalyDetectionEngine(port_scan_threshold=5)
        raw_list = TrafficGenerator.generate_port_scan(
            attacker_ip="192.168.1.250",
            target_ip="192.168.1.10",
            scan_ports=[21, 22, 23, 25, 80, 443, 3389, 8080]
        )

        alerts = []
        for idx, (raw_bytes, ts) in enumerate(raw_list, 1):
            pkt = parse_packet(raw_bytes, packet_id=idx, timestamp=ts, link_type=1)
            new_alerts = engine.process_packet(pkt)
            alerts.extend(new_alerts)

        self.assertGreater(len(alerts), 0)
        scan_alerts = [a for a in alerts if "Port Scan" in a.alert_type]
        self.assertGreater(len(scan_alerts), 0)
        self.assertEqual(scan_alerts[0].source_ip, "192.168.1.250")
        self.assertEqual(scan_alerts[0].target_ip, "192.168.1.10")

    def test_dns_tunneling_detection(self):
        engine = AnomalyDetectionEngine(dns_entropy_threshold=3.5)
        raw_list = TrafficGenerator.generate_dns_tunneling(
            infected_ip="192.168.1.101",
            root_domain="exfil.evil-corp.com",
            count=15
        )

        alerts = []
        for idx, (raw_bytes, ts) in enumerate(raw_list, 1):
            pkt = parse_packet(raw_bytes, packet_id=idx, timestamp=ts, link_type=1)
            new_alerts = engine.process_packet(pkt)
            alerts.extend(new_alerts)

        self.assertGreater(len(alerts), 0)
        tunnel_alerts = [a for a in alerts if "DNS Tunneling" in a.alert_type]
        self.assertGreater(len(tunnel_alerts), 0)
        self.assertEqual(tunnel_alerts[0].severity.value, "CRITICAL")
        self.assertEqual(tunnel_alerts[0].source_ip, "192.168.1.101")

    def test_tcp_xmas_and_null_scans(self):
        rule = TCPAnomalyRule()

        # 1. XMAS scan packet (FIN + PSH + URG)
        xmas_tcp = PacketBuilder.build_tcp(
            "10.0.0.5", "10.0.0.1", 45000, 80, seq=1, ack=0,
            flags={"fin": True, "psh": True, "urg": True}
        )
        xmas_ip = PacketBuilder.build_ipv4("10.0.0.5", "10.0.0.1", 6, xmas_tcp)
        xmas_eth = PacketBuilder.build_ethernet("00:11:22:33:44:55", "aa:bb:cc:dd:ee:ff", 0x0800, xmas_ip)
        parsed_xmas = parse_packet(xmas_eth, packet_id=1)

        xmas_alert = rule.evaluate(parsed_xmas)
        self.assertIsNotNone(xmas_alert)
        self.assertIn("XMAS", xmas_alert.alert_type)

        # 2. NULL scan packet (no flags)
        null_tcp = PacketBuilder.build_tcp(
            "10.0.0.5", "10.0.0.1", 45000, 80, seq=1, ack=0,
            flags={}
        )
        null_ip = PacketBuilder.build_ipv4("10.0.0.5", "10.0.0.1", 6, null_tcp)
        null_eth = PacketBuilder.build_ethernet("00:11:22:33:44:55", "aa:bb:cc:dd:ee:ff", 0x0800, null_ip)
        parsed_null = parse_packet(null_eth, packet_id=2)

        null_alert = rule.evaluate(parsed_null)
        self.assertIsNotNone(null_alert)
        self.assertIn("NULL", null_alert.alert_type)

    def test_land_attack_detection(self):
        rule = LandAttackRule()
        # Same src & dst IP, same src & dst port
        tcp = PacketBuilder.build_tcp("192.168.1.1", "192.168.1.1", 80, 80, seq=1, ack=0, flags={"syn": True})
        ip = PacketBuilder.build_ipv4("192.168.1.1", "192.168.1.1", 6, tcp)
        eth = PacketBuilder.build_ethernet("00:11:22:33:44:55", "00:11:22:33:44:55", 0x0800, ip)
        parsed = parse_packet(eth, packet_id=1)

        alert = rule.evaluate(parsed)
        self.assertIsNotNone(alert)
        self.assertIn("LAND", alert.alert_type)


if __name__ == "__main__":
    unittest.main()
