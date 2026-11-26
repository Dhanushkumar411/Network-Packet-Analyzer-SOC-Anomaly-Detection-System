"""
Unit tests for PCAP reading and writing capabilities.
"""

import unittest
import os
import tempfile
import time
from network_analyzer.capture.pcap_handler import PCAPReader, PCAPWriter
from network_analyzer.capture.generator import PacketBuilder, TrafficGenerator
from network_analyzer.dissectors.packet_parser import parse_packet


class TestPCAPHandler(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.pcap_path = os.path.join(self.temp_dir.name, "test_capture.pcap")

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_pcap_write_and_read_roundtrip(self):
        # Generate 10 sample packets
        packets_to_write = []
        for i in range(10):
            payload = f"Message #{i}".encode("utf-8")
            udp = PacketBuilder.build_udp("10.0.0.1", "10.0.0.2", 1000 + i, 2000 + i, payload)
            ip = PacketBuilder.build_ipv4("10.0.0.1", "10.0.0.2", 17, udp)
            eth = PacketBuilder.build_ethernet("00:aa:bb:cc:dd:ee", "11:22:33:44:55:66", 0x0800, ip)
            packets_to_write.append(eth)

        # Write to PCAP
        base_time = 1700000000.0
        with PCAPWriter(self.pcap_path) as writer:
            for idx, raw_bytes in enumerate(packets_to_write):
                writer.write_packet(raw_bytes, timestamp=base_time + idx * 0.1)

        self.assertTrue(os.path.exists(self.pcap_path))
        self.assertGreater(os.path.getsize(self.pcap_path), 24)

        # Read back from PCAP
        read_packets = []
        with PCAPReader(self.pcap_path) as reader:
            for pkt in reader.read_packets():
                read_packets.append(pkt)

        self.assertEqual(len(read_packets), 10)
        self.assertEqual(read_packets[0].highest_protocol.value, "UDP")
        self.assertEqual(read_packets[0].ip.src_ip, "10.0.0.1")
        self.assertEqual(read_packets[0].ip.dst_ip, "10.0.0.2")
        self.assertEqual(read_packets[0].udp.src_port, 1000)
        self.assertEqual(read_packets[0].udp.dst_port, 2000)
        self.assertAlmostEqual(read_packets[0].timestamp, base_time, places=2)
        self.assertAlmostEqual(read_packets[9].timestamp, base_time + 0.9, places=2)


if __name__ == "__main__":
    unittest.main()
