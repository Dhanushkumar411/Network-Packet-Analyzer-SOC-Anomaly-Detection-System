"""
ICMP (Internet Control Message Protocol) packet dissector.
"""

import struct
from typing import Tuple, Optional
from ..models import ICMPHeader

ICMP_TYPES = {
    0: "Echo Reply",
    3: "Destination Unreachable",
    4: "Source Quench",
    5: "Redirect",
    8: "Echo Request",
    9: "Router Advertisement",
    10: "Router Solicitation",
    11: "Time Exceeded (TTL expired)",
    12: "Parameter Problem",
    13: "Timestamp Request",
    14: "Timestamp Reply"
}


def dissect_icmp(data: bytes) -> Tuple[Optional[ICMPHeader], bytes]:
    """
    Dissect ICMP header (minimum 8 bytes).
    Returns (ICMPHeader, payload).
    """
    if len(data) < 8:
        return None, data

    type_code, code, checksum = struct.unpack("!BBH", data[:4])
    type_name = ICMP_TYPES.get(type_code, f"Type-{type_code}")

    identifier = None
    sequence = None

    # Echo Request / Echo Reply contain ID and Sequence in bytes 4..8
    if type_code in (0, 8, 13, 14):
        identifier, sequence = struct.unpack("!HH", data[4:8])

    payload = data[8:]
    header = ICMPHeader(
        type_code=type_code,
        code=code,
        type_name=type_name,
        checksum=checksum,
        identifier=identifier,
        sequence_number=sequence
    )
    return header, payload
