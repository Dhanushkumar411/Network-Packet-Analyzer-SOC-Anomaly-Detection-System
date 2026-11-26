"""
ARP (Address Resolution Protocol) packet dissector.
"""

import struct
import socket
from typing import Tuple, Optional
from ..models import ARPHeader
from .ethernet import mac_to_str

ARP_OPCODES = {
    1: "ARP Request (Who has?)",
    2: "ARP Reply (Is at)",
    3: "RARP Request",
    4: "RARP Reply"
}


def dissect_arp(data: bytes) -> Tuple[Optional[ARPHeader], bytes]:
    """
    Dissect ARP header (minimum 28 bytes for IPv4 over Ethernet).
    Returns (ARPHeader, payload).
    """
    if len(data) < 28:
        return None, data

    htype, ptype, hlen, plen, opcode = struct.unpack("!HHBBH", data[:8])

    if hlen == 6 and plen == 4:
        sha, spa, tha, tpa = struct.unpack("!6s4s6s4s", data[8:28])
        sender_mac = mac_to_str(sha)
        sender_ip = socket.inet_ntoa(spa)
        target_mac = mac_to_str(tha)
        target_ip = socket.inet_ntoa(tpa)
    else:
        sender_mac = "Unknown"
        sender_ip = "Unknown"
        target_mac = "Unknown"
        target_ip = "Unknown"

    opcode_name = ARP_OPCODES.get(opcode, f"Opcode-{opcode}")
    header = ARPHeader(
        hardware_type=htype,
        protocol_type=ptype,
        hardware_size=hlen,
        protocol_size=plen,
        opcode=opcode,
        opcode_name=opcode_name,
        sender_mac=sender_mac,
        sender_ip=sender_ip,
        target_mac=target_mac,
        target_ip=target_ip
    )
    return header, data[28:]
