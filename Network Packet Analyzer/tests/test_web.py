"""
Unit tests for DashboardServer state management, buffering, and API logic.
"""

import unittest
from network_analyzer.detector.engine import AnomalyDetectionEngine
from network_analyzer.web.server import DashboardServer


class TestDashboardServer(unittest.TestCase):

    def setUp(self):
        self.engine = AnomalyDetectionEngine()
        self.server = DashboardServer(engine=self.engine, max_packet_history=100)

    def test_simulation_and_packet_retrieval(self):
        # 1. Simulate normal web traffic
        count = self.server.simulate_traffic("normal")
        self.assertGreater(count, 0)
        self.assertEqual(len(self.server.packet_history), count)

        # 2. Get packets via API query helper
        res = self.server.get_packets(limit=10, protocol="ALL")
        self.assertEqual(res["total"], count)
        self.assertEqual(len(res["packets"]), min(count, 10))

        # 3. Protocol filtering
        tcp_res = self.server.get_packets(protocol="TCP")
        for p in tcp_res["packets"]:
            self.assertEqual(p["protocol"], "TCP")

        # 4. Detail inspection
        first_id = self.server.packet_history[0].packet_id
        detail = self.server.get_packet_detail(first_id)
        self.assertIsNotNone(detail)
        self.assertIn("layers", detail)
        self.assertIn("hex_dump", detail)

    def test_attack_simulation_and_alert_generation(self):
        self.server.simulate_traffic("syn_flood")
        stats = self.engine.get_statistics()
        self.assertGreater(stats["total_anomalies"], 0)

        alerts = self.engine.get_alerts()
        self.assertGreater(len(alerts), 0)
        self.assertIn("SYN Flood", alerts[0]["alert_type"])

    def test_clear_buffer(self):
        self.server.simulate_traffic("normal")
        self.server.clear_packets()
        self.assertEqual(len(self.server.packet_history), 0)
        self.assertEqual(self.engine.get_statistics()["total_packets"], 0)


if __name__ == "__main__":
    unittest.main()
