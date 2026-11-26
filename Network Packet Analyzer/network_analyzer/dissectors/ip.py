"""
IPv4 and IPv6 packet dissectors.
"""

import struct
import socket
from typing import Tuple, Optional
from ..models import IPv4Header, IPv6Header

IP_PROTOCOLS = {
    1: "ICMP",
    2: "IGMP",
    6: "TCP",
    17: "UDP",
    41: "IPv6 encapsulation",
    47: "GRE",
    50: "ESP",
    51: "AH",
    58: "ICMPv6",
    89: "OSPF"
}


def dissect_ipv4(data: bytes) -> Tuple[Optional[IPv4Header], bytes]:
    """
    Dissect IPv4 header (minimum 20 bytes).
    Returns (IPv4Header, payload).
    """
    if len(data) < 20:
        return None, data

    # First 20 bytes standard IPv4 header
    v_ihl, dscp_ecn, total_length, identification, flags_frag, ttl, protocol, checksum, src_raw, dst_raw = struct.unpack(
        "!BBHHHBBH4s4s", data[:20]
    )

    version = (v_ihl >> 4) & 0x0F
    ihl = v_ihl & 0x0F
    header_length = ihl * 4

    if version != 4 or header_length < 20 or len(data) < header_length:
        return None, data

    dscp = (dscp_ecn >> 2) & 0x3F
    ecn = dscp_ecn & 0x03

    reserved_flag = bool((flags_frag >> 15) & 1)
    df_flag = bool((flags_frag >> 14) & 1)
    mf_flag = bool((flags_frag >> 13) & 1)
    fragment_offset = (flags_frag & 0x1FFF) * 8

    flags_dict = {
        "reserved": reserved_flag,
        "dont_fragment": df_flag,
        "more_fragments": mf_flag
    }

    src_ip = socket.inet_ntoa(src_raw)
    dst_ip = socket.inet_ntoa(dst_raw)
    protocol_name = IP_PROTOCOLS.get(protocol, f"Unknown ({protocol})")

    options = data[20:header_length] if header_length > 20 else b""
    payload = data[header_length:]

    # Truncate payload to total_length if specified and valid
    if total_length > header_length and len(data) >= total_length:
        payload = data[header_length:total_length]

    header = IPv4Header(
        version=version,
        ihl=ihl,
        header_length=header_length,
        dscp=dscp,
        ecn=ecn,
        total_length=total_length,
        identification=identification,
        flags=flags_dict,
        fragment_offset=fragment_offset,
        ttl=ttl,
        protocol=protocol,
        protocol_name=protocol_name,
        checksum=checksum,
        src_ip=src_ip,
        dst_ip=dst_ip,
        options=options
    )
    return header, payload


def dissect_ipv6(data: bytes) -> Tuple[Optional[IPv6Header], bytes]:
    """
    Dissect IPv6 header (fixed 40 bytes).
    Returns (IPv6Header, payload).
    """
    if len(data) < 40:
        return None, data

    first_word, payload_length, next_header, hop_limit, src_raw, dst_raw = struct.unpack(
        "!IHBB16s16s", data[:40]
    )

    version = (first_word >> 28) & 0x0F
    if version != 6:
        return None, data

    traffic_class = (first_word >> 20) & 0xFF
    flow_label = first_word & 0xFFFFF

    src_ip = socket.inet_ntop(socket.AF_INET6, src_raw)
    dst_ip = socket.inet_ntop(socket.AF_INET6, dst_raw)
    next_header_name = IP_PROTOCOLS.get(next_header, f"Unknown ({next_header})")

    payload = data[40:]
    header = IPv6Header(
        version=version,
        traffic_class=traffic_class,
        flow_label=flow_label,
        payload_length=payload_length,
        next_header=next_header,
        next_header_name=next_header_name,
        hop_limit=hop_limit,
        src_ip=src_ip,
        dst_ip=dst_ip
    )
    return header, payload
