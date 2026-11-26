"""
Ethernet frame dissector (Ethernet II and IEEE 802.3).
"""

import struct
from typing import Tuple, Optional
from ..models import EthernetHeader

ETHERTYPES = {
    0x0800: "IPv4",
    0x0806: "ARP",
    0x86DD: "IPv6",
    0x8100: "802.1Q VLAN",
    0x88CC: "LLDP",
    0x8847: "MPLS"
}


def mac_to_str(mac_bytes: bytes) -> str:
    """Format 6 bytes into colon-separated hex MAC address."""
    return ":".join(f"{b:02x}" for b in mac_bytes)


def dissect_ethernet(data: bytes) -> Tuple[Optional[EthernetHeader], bytes]:
    """
    Dissect Ethernet II frame header (14 bytes).
    Returns (EthernetHeader, payload).
    """
    if len(data) < 14:
        return None, data

    dst_mac_raw, src_mac_raw, ethertype = struct.unpack("!6s6sH", data[:14])
    payload = data[14:]

    # Handle 802.1Q VLAN tagging (EtherType 0x8100 adds 4 bytes)
    if ethertype == 0x8100 and len(payload) >= 4:
        vlan_tci, inner_ethertype = struct.unpack("!HH", payload[:4])
        ethertype = inner_ethertype
        payload = payload[4:]

    ethertype_name = ETHERTYPES.get(ethertype, f"Unknown (0x{ethertype:04x})")

    header = EthernetHeader(
        src_mac=mac_to_str(src_mac_raw),
        dst_mac=mac_to_str(dst_mac_raw),
        ethertype=ethertype,
        ethertype_name=ethertype_name
    )
    return header, payload
