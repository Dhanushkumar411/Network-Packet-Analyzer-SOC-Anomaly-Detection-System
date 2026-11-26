"""
Capture package for live packet sniffing, PCAP file I/O, and synthetic traffic generation.
"""

from .pcap_handler import PCAPReader, PCAPWriter
from .sniffer import LiveSniffer
from .generator import TrafficGenerator
