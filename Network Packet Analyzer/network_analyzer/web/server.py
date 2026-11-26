"""
Embedded HTTP server providing REST API and static assets for the SOC Dashboard.
Pure Python http.server, zero external web frameworks required.
"""

import http.server
import socketserver
import json
import urllib.parse
import os
import threading
import time
from typing import Optional, List, Dict, Any
from ..models import ParsedPacket
from ..detector.engine import AnomalyDetectionEngine
from ..capture.generator import TrafficGenerator
from ..capture.sniffer import LiveSniffer
from ..dissectors.packet_parser import parse_packet


class DashboardServer:
    """Manages dashboard state, packet buffering, and HTTP daemon."""

    def __init__(
        self,
        engine: AnomalyDetectionEngine,
        sniffer: Optional[LiveSniffer] = None,
        max_packet_history: int = 2000,
        host: str = "127.0.0.1",
        port: int = 8088
    ):
        self.engine = engine
        self.sniffer = sniffer
        self.max_packet_history = max_packet_history
        self.host = host
        self.port = port
        self.packet_history: List[ParsedPacket] = []
        self._lock = threading.Lock()
        self.httpd: Optional[socketserver.TCPServer] = None
        self._server_thread: Optional[threading.Thread] = None

    def add_packet(self, packet: ParsedPacket):
        """Evaluate packet in detection engine and store in history ring buffer."""
        # Process packet through anomaly engine
        self.engine.process_packet(packet)

        with self._lock:
            self.packet_history.append(packet)
            if len(self.packet_history) > self.max_packet_history:
                self.packet_history.pop(0)

    def get_packets(
        self,
        limit: int = 50,
        offset: int = 0,
        protocol: str = "ALL",
        search: str = "",
        anomaly_only: bool = False
    ) -> Dict[str, Any]:
        with self._lock:
            filtered = self.packet_history

            if protocol and protocol != "ALL":
                filtered = [p for p in filtered if p.highest_protocol.value.upper() == protocol.upper()]

            if anomaly_only:
                filtered = [p for p in filtered if p.is_anomaly]

            if search:
                s_lower = search.lower()
                filtered = [
                    p for p in filtered if (
                        s_lower in p.src_endpoint.lower() or
                        s_lower in p.dst_endpoint.lower() or
                        s_lower in p.summary.lower()
                    )
                ]

            total_filtered = len(filtered)
            # Latest first
            reversed_pkts = list(reversed(filtered))
            sliced = reversed_pkts[offset:offset + limit]

            return {
                "total": total_filtered,
                "offset": offset,
                "limit": limit,
                "packets": [p.to_dict(include_raw=False) for p in sliced]
            }

    def get_packet_detail(self, packet_id: int) -> Optional[Dict[str, Any]]:
        with self._lock:
            for p in reversed(self.packet_history):
                if p.packet_id == packet_id:
                    return p.to_dict(include_raw=True)
            return None

    def clear_packets(self):
        with self._lock:
            self.packet_history.clear()
        self.engine.reset()

    def simulate_traffic(self, attack_type: str) -> int:
        """Inject synthetic traffic directly into analyzer buffer."""
        raw_list = []
        if attack_type == "normal":
            raw_list = TrafficGenerator.generate_normal_web_session()
        elif attack_type == "syn_flood":
            raw_list = TrafficGenerator.generate_syn_flood(count=45)
        elif attack_type == "port_scan":
            raw_list = TrafficGenerator.generate_port_scan()
        elif attack_type == "dns_tunnel":
            raw_list = TrafficGenerator.generate_dns_tunneling(count=15)
        elif attack_type == "udp_flood":
            raw_list = TrafficGenerator.generate_udp_flood(count=40)

        for raw_bytes, ts in raw_list:
            pkt_id = len(self.packet_history) + 1
            parsed = parse_packet(raw_bytes, packet_id=pkt_id, timestamp=ts, link_type=1)
            self.add_packet(parsed)

        return len(raw_list)

    def start(self):
        """Start HTTP server in background thread."""
        static_dir = os.path.join(os.path.dirname(__file__), "static")
        handler = _create_request_handler(self, static_dir)

        # Allow address reuse
        socketserver.TCPServer.allow_reuse_address = True
        self.httpd = socketserver.TCPServer((self.host, self.port), handler)

        self._server_thread = threading.Thread(
            target=self.httpd.serve_forever, daemon=True, name="SOCWebServer"
        )
        self._server_thread.start()

    def stop(self):
        if self.httpd:
            self.httpd.shutdown()
            self.httpd.server_close()
            self.httpd = None


def _create_request_handler(server_manager: DashboardServer, static_dir: str):
    class RequestHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            # Suppress default console spam
            pass

        def _send_json(self, data: Any, status: int = 200):
            response = json.dumps(data).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(response)))
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            self.wfile.write(response)

        def _send_file(self, filepath: str, content_type: str):
            if not os.path.isfile(filepath):
                self.send_error(404, "File Not Found")
                return
            with open(filepath, "rb") as f:
                content = f.read()
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(content)))
            self.end_headers()
            self.wfile.write(content)

        def do_GET(self):
            parsed_url = urllib.parse.urlparse(self.path)
            path = parsed_url.path
            query = urllib.parse.parse_qs(parsed_url.query)

            # Static Web Assets
            if path in ("/", "/index.html"):
                self._send_file(os.path.join(static_dir, "index.html"), "text/html; charset=utf-8")
                return
            elif path == "/style.css":
                self._send_file(os.path.join(static_dir, "style.css"), "text/css; charset=utf-8")
                return
            elif path == "/app.js":
                self._send_file(os.path.join(static_dir, "app.js"), "application/javascript; charset=utf-8")
                return

            # API Endpoints
            if path == "/api/stats":
                stats = server_manager.engine.get_statistics()
                stats["history_count"] = len(server_manager.packet_history)
                stats["is_sniffing"] = server_manager.sniffer.is_running() if server_manager.sniffer else False
                self._send_json(stats)
                return

            elif path == "/api/packets":
                limit = int(query.get("limit", [50])[0])
                offset = int(query.get("offset", [0])[0])
                proto = query.get("protocol", ["ALL"])[0]
                search = query.get("search", [""])[0]
                anomaly_only = query.get("anomaly_only", ["false"])[0].lower() == "true"
                res = server_manager.get_packets(limit, offset, proto, search, anomaly_only)
                self._send_json(res)
                return

            elif path.startswith("/api/packet/"):
                pkt_id_str = path.split("/")[-1]
                try:
                    pkt_id = int(pkt_id_str)
                    pkt = server_manager.get_packet_detail(pkt_id)
                    if pkt:
                        self._send_json(pkt)
                    else:
                        self._send_json({"error": "Packet not found"}, status=404)
                except ValueError:
                    self._send_json({"error": "Invalid packet ID"}, status=400)
                return

            elif path == "/api/alerts":
                limit_param = query.get("limit", [None])[0]
                limit = int(limit_param) if limit_param else None
                alerts = server_manager.engine.get_alerts(limit=limit)
                self._send_json({"alerts": alerts, "total": len(alerts)})
                return

            self.send_error(404, "Endpoint Not Found")

        def do_POST(self):
            parsed_url = urllib.parse.urlparse(self.path)
            path = parsed_url.path

            content_length = int(self.headers.get("Content-Length", 0))
            body_bytes = self.rfile.read(content_length) if content_length > 0 else b"{}"
            try:
                data = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
            except Exception:
                data = {}

            if path == "/api/simulate":
                attack_type = data.get("type", "normal")
                count = server_manager.simulate_traffic(attack_type)
                self._send_json({"status": "success", "type": attack_type, "packets_generated": count})
                return

            elif path == "/api/clear":
                server_manager.clear_packets()
                self._send_json({"status": "cleared"})
                return

            elif path == "/api/sniffer/start":
                if server_manager.sniffer:
                    server_manager.sniffer.start()
                    self._send_json({"status": "started", "error": server_manager.sniffer.last_error})
                else:
                    self._send_json({"status": "error", "message": "No sniffer configured"}, status=400)
                return

            elif path == "/api/sniffer/stop":
                if server_manager.sniffer:
                    server_manager.sniffer.stop()
                    self._send_json({"status": "stopped"})
                else:
                    self._send_json({"status": "error", "message": "No sniffer configured"}, status=400)
                return

            self.send_error(404, "Endpoint Not Found")

    return RequestHandler


def start_web_server(
    engine: AnomalyDetectionEngine,
    sniffer: Optional[LiveSniffer] = None,
    host: str = "127.0.0.1",
    port: int = 8088
) -> DashboardServer:
    server = DashboardServer(engine=engine, sniffer=sniffer, host=host, port=port)
    server.start()
    return server
