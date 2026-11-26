"""
UDP (User Datagram Protocol) packet dissector.
"""

import struct
from typing import Tuple, Optional
from ..models import UDPHeader

WELL_KNOWN_UDP_SERVICES = {
    53: "DNS",
    67: "DHCP-Server",
    68: "DHCP-Client",
    69: "TFTP",
    123: "NTP",
    137: "NetBIOS-NS",
    138: "NetBIOS-DGM",
    161: "SNMP",
    162: "SNMP-Trap",
    500: "ISAKMP/IKE",
    514: "Syslog",
    520: "RIP",
    1194: "OpenVPN",
    1900: "SSDP",
    5353: "mDNS",
    5355: "LLMNR"
}


def resolve_udp_service(src_port: int, dst_port: int) -> Optional[str]:
    """Find recognizable service from ports, prioritizing destination then source."""
    if dst_port in WELL_KNOWN_UDP_SERVICES:
        return WELL_KNOWN_UDP_SERVICES[dst_port]
    if src_port in WELL_KNOWN_UDP_SERVICES:
        return WELL_KNOWN_UDP_SERVICES[src_port]
    return None


def dissect_udp(data: bytes) -> Tuple[Optional[UDPHeader], bytes]:
    """
    Dissect UDP header (fixed 8 bytes).
    Returns (UDPHeader, payload).
    """
    if len(data) < 8:
        return None, data

    src_port, dst_port, length, checksum = struct.unpack("!HHHH", data[:8])
    payload = data[8:]

    # Truncate payload to length - 8 if length is specified and valid
    if length >= 8 and len(data) >= length:
        payload = data[8:length]

    service = resolve_udp_service(src_port, dst_port)
    header = UDPHeader(
        src_port=src_port,
        dst_port=dst_port,
        length=length,
        checksum=checksum,
        service_name=service
    )
    return header, payload
