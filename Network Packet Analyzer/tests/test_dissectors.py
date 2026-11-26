"""
Unit tests for protocol dissectors (Ethernet, IPv4, IPv6, TCP, UDP, DNS, ICMP, ARP).
"""

import unittest
from network_analyzer.dissectors.ethernet import dissect_ethernet
from network_analyzer.dissectors.ip import dissect_ipv4, dissect_ipv6
from network_analyzer.dissectors.tcp import dissect_tcp
from network_analyzer.dissectors.udp import dissect_udp
from network_analyzer.dissectors.dns import dissect_dns, decode_dns_name
from network_analyzer.dissectors.icmp import dissect_icmp
from network_analyzer.dissectors.arp import dissect_arp
from network_analyzer.dissectors.packet_parser import parse_packet
from network_analyzer.capture.generator import PacketBuilder


class TestProtocolDissectors(unittest.TestCase):

    def test_ethernet_dissection(self):
        src_mac = "00:11:22:33:44:55"
        dst_mac = "aa:bb:cc:dd:ee:ff"
        payload = b"TESTPAYLOAD"
        raw_eth = PacketBuilder.build_ethernet(src_mac, dst_mac, 0x0800, payload)

        header, extracted_payload = dissect_ethernet(raw_eth)
        self.assertIsNotNone(header)
        self.assertEqual(header.src_mac.lower(), src_mac.lower())
        self.assertEqual(header.dst_mac.lower(), dst_mac.lower())
        self.assertEqual(header.ethertype, 0x0800)
        self.assertEqual(header.ethertype_name, "IPv4")
        self.assertEqual(extracted_payload, payload)

    def test_ipv4_dissection(self):
        src_ip = "192.168.1.100"
        dst_ip = "10.0.0.1"
        payload = b"UDP_OR_TCP_BYTES"
        raw_ip = PacketBuilder.build_ipv4(src_ip, dst_ip, 6, payload, ttl=128)

        header, extracted_payload = dissect_ipv4(raw_ip)
        self.assertIsNotNone(header)
        self.assertEqual(header.version, 4)
        self.assertEqual(header.src_ip, src_ip)
        self.assertEqual(header.dst_ip, dst_ip)
        self.assertEqual(header.protocol, 6)
        self.assertEqual(header.protocol_name, "TCP")
        self.assertEqual(header.ttl, 128)
        self.assertEqual(extracted_payload, payload)

    def test_tcp_dissection(self):
        src_ip = "192.168.1.50"
        dst_ip = "93.184.216.34"
        payload = b"GET / HTTP/1.1\r\n"
        raw_tcp = PacketBuilder.build_tcp(
            src_ip, dst_ip, 54321, 80, seq=1000, ack=2000,
            flags={"syn": True, "ack": True}, payload=payload, window_size=65535
        )

        header, extracted_payload = dissect_tcp(raw_tcp)
        self.assertIsNotNone(header)
        self.assertEqual(header.src_port, 54321)
        self.assertEqual(header.dst_port, 80)
        self.assertEqual(header.service_name, "HTTP")
        self.assertEqual(header.seq_number, 1000)
        self.assertEqual(header.ack_number, 2000)
        self.assertTrue(header.flags.syn)
        self.assertTrue(header.flags.ack)
        self.assertFalse(header.flags.fin)
        self.assertEqual(header.flags.summary(), "ACK,SYN")
        self.assertEqual(header.window_size, 65535)
        self.assertEqual(extracted_payload, payload)

    def test_udp_dissection(self):
        payload = b"DNS_DATAGRAM_TEST"
        raw_udp = PacketBuilder.build_udp("192.168.1.1", "8.8.8.8", 61234, 53, payload)

        header, extracted_payload = dissect_udp(raw_udp)
        self.assertIsNotNone(header)
        self.assertEqual(header.src_port, 61234)
        self.assertEqual(header.dst_port, 53)
        self.assertEqual(header.service_name, "DNS")
        self.assertEqual(header.length, 8 + len(payload))
        self.assertEqual(extracted_payload, payload)

    def test_dns_dissection(self):
        # Build DNS query for google.com
        raw_dns_q = PacketBuilder.build_dns_query("google.com", qtype=1, tid=0x1234)
        dns_header = dissect_dns(raw_dns_q)

        self.assertIsNotNone(dns_header)
        self.assertEqual(dns_header.transaction_id, 0x1234)
        self.assertFalse(dns_header.is_response)
        self.assertEqual(dns_header.question_count, 1)
        self.assertEqual(dns_header.questions[0].name, "google.com")
        self.assertEqual(dns_header.questions[0].qtype_name, "A")

        # Build DNS response
        raw_dns_r = PacketBuilder.build_dns_response("google.com", "142.250.190.46", tid=0x1234)
        dns_resp = dissect_dns(raw_dns_r)

        self.assertIsNotNone(dns_resp)
        self.assertTrue(dns_resp.is_response)
        self.assertEqual(dns_resp.response_code_name, "No Error")
        self.assertEqual(len(dns_resp.answers), 1)
        self.assertEqual(dns_resp.answers[0].name, "google.com")
        self.assertEqual(dns_resp.answers[0].data, "142.250.190.46")

    def test_icmp_dissection(self):
        raw_icmp = PacketBuilder.build_icmp_echo(echo_type=8, code=0, ident=42, seq=7, payload=b"HELLO")
        icmp_header, payload = dissect_icmp(raw_icmp)

        self.assertIsNotNone(icmp_header)
        self.assertEqual(icmp_header.type_code, 8)
        self.assertEqual(icmp_header.type_name, "Echo Request")
        self.assertEqual(icmp_header.identifier, 42)
        self.assertEqual(icmp_header.sequence_number, 7)
        self.assertEqual(payload, b"HELLO")

    def test_full_packet_parser(self):
        # Test full end-to-end Ethernet + IP + UDP + DNS packet
        dns_bytes = PacketBuilder.build_dns_query("example.com", qtype=1, tid=0xABCD)
        udp_bytes = PacketBuilder.build_udp("192.168.1.15", "8.8.8.8", 50123, 53, dns_bytes)
        ip_bytes = PacketBuilder.build_ipv4("192.168.1.15", "8.8.8.8", 17, udp_bytes)
        eth_bytes = PacketBuilder.build_ethernet("00:11:22:33:44:55", "ff:ff:ff:ff:ff:ff", 0x0800, ip_bytes)

        parsed = parse_packet(eth_bytes, packet_id=1, timestamp=1700000000.0)
        self.assertEqual(parsed.packet_id, 1)
        self.assertEqual(parsed.highest_protocol.value, "DNS")
        self.assertIsNotNone(parsed.ethernet)
        self.assertIsNotNone(parsed.ip)
        self.assertIsNotNone(parsed.udp)
        self.assertIsNotNone(parsed.dns)
        self.assertEqual(parsed.src_endpoint, "192.168.1.15:50123")
        self.assertEqual(parsed.dst_endpoint, "8.8.8.8:53")
        self.assertIn("example.com", parsed.summary)


if __name__ == "__main__":
    unittest.main()
