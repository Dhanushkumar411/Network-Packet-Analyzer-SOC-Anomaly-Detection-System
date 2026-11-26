"""
Live network packet sniffer using native raw sockets.
Optimized for Windows with SIO_RCVALL support and fallback mechanisms.
"""

import socket
import threading
import time
import sys
from typing import Callable, Optional
from ..models import ParsedPacket
from ..dissectors.packet_parser import parse_packet


class LiveSniffer:
    """
    Live packet capturing engine using native raw sockets.
    Runs asynchronously on a background worker thread.
    """

    def __init__(
        self,
        interface_ip: Optional[str] = None,
        packet_callback: Optional[Callable[[ParsedPacket], None]] = None,
        buffer_size: int = 65535
    ):
        self.interface_ip = interface_ip or self._get_default_ip()
        self.packet_callback = packet_callback
        self.buffer_size = buffer_size
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._socket: Optional[socket.socket] = None
        self.packet_count = 0
        self.last_error: Optional[str] = None

    @staticmethod
    def _get_default_ip() -> str:
        """Find local host IPv4 address."""
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
            s.close()
            return ip
        except Exception:
            return "127.0.0.1"

    def is_running(self) -> bool:
        return self._running

    def start(self):
        """Start capturing packets on a background thread."""
        if self._running:
            return

        self._running = True
        self.packet_count = 0
        self.last_error = None

        self._thread = threading.Thread(target=self._capture_loop, daemon=True, name="PacketSnifferThread")
        self._thread.start()

    def _capture_loop(self):
        """Main packet reception loop."""
        try:
            # On Windows, raw sockets must bind to an AF_INET interface and enable SIO_RCVALL
            if sys.platform == "win32":
                self._socket = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
                self._socket.bind((self.interface_ip, 0))
                self._socket.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)

                # Enable promiscuous mode via SIO_RCVALL
                try:
                    # RCVALL_ON = 1
                    self._socket.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
                except Exception as e:
                    # SIO_RCVALL requires Admin privileges on Windows
                    self.last_error = f"Notice: SIO_RCVALL promiscuous mode requires Administrator privileges: {e}"
            else:
                # On Linux / macOS
                self._socket = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))

            self._socket.settimeout(0.5)

            while self._running:
                try:
                    raw_data, _ = self._socket.recvfrom(self.buffer_size)
                    self.packet_count += 1
                    timestamp = time.time()

                    # Link type: on Windows SOCK_RAW gives IP packets (link_type=12/101),
                    # on Linux AF_PACKET gives Ethernet frames (link_type=1)
                    link_type = 1 if sys.platform != "win32" else 12
                    parsed = parse_packet(raw_data, packet_id=self.packet_count, timestamp=timestamp, link_type=link_type)

                    if self.packet_callback:
                        self.packet_callback(parsed)

                except socket.timeout:
                    continue
                except OSError as e:
                    if self._running:
                        self.last_error = f"Socket receive error: {e}"
                    break

        except PermissionError as pe:
            self.last_error = (
                f"Permission Denied: Raw socket capture requires Administrator privileges.\n"
                f"Run PowerShell as Administrator or use Synthetic Capture / PCAP playback mode.\nDetails: {pe}"
            )
            self._running = False
        except Exception as ex:
            self.last_error = f"Capture initialization error: {ex}"
            self._running = False
        finally:
            self._cleanup_socket()

    def _cleanup_socket(self):
        """Disable promiscuous mode and close socket."""
        if self._socket:
            try:
                if sys.platform == "win32":
                    self._socket.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
            except Exception:
                pass
            try:
                self._socket.close()
            except Exception:
                pass
            self._socket = None

    def stop(self):
        """Gracefully stop capturing."""
        self._running = False
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=1.0)
        self._cleanup_socket()
