"""
TCP (Transmission Control Protocol) packet dissector.
"""

import struct
from typing import Tuple, Optional
from ..models import TCPHeader, TCPFlags

WELL_KNOWN_TCP_SERVICES = {
    20: "FTP-Data",
    21: "FTP-Control",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    465: "SMTPS",
    587: "SMTP-Submission",
    993: "IMAPS",
    995: "POP3S",
    1433: "MSSQL",
    1521: "Oracle",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    6379: "Redis",
    8080: "HTTP-Proxy",
    8443: "HTTPS-Alt",
    9000: "SonarQube/Portainer",
    27017: "MongoDB"
}


def resolve_tcp_service(src_port: int, dst_port: int) -> Optional[str]:
    """Find recognizable service from ports, prioritizing destination then source."""
    if dst_port in WELL_KNOWN_TCP_SERVICES:
        return WELL_KNOWN_TCP_SERVICES[dst_port]
    if src_port in WELL_KNOWN_TCP_SERVICES:
        return WELL_KNOWN_TCP_SERVICES[src_port]
    return None


def dissect_tcp(data: bytes) -> Tuple[Optional[TCPHeader], bytes]:
    """
    Dissect TCP header (minimum 20 bytes).
    Returns (TCPHeader, payload).
    """
    if len(data) < 20:
        return None, data

    src_port, dst_port, seq, ack, offset_reserved_flags, window_size, checksum, urgent_ptr = struct.unpack(
        "!HHIIHHHH", data[:20]
    )

    data_offset = (offset_reserved_flags >> 12) & 0x0F
    header_length = data_offset * 4

    if header_length < 20 or len(data) < header_length:
        return None, data

    flags = TCPFlags(
        ns=bool((offset_reserved_flags >> 8) & 1),
        cwr=bool((offset_reserved_flags >> 7) & 1),
        ece=bool((offset_reserved_flags >> 6) & 1),
        urg=bool((offset_reserved_flags >> 5) & 1),
        ack=bool((offset_reserved_flags >> 4) & 1),
        psh=bool((offset_reserved_flags >> 3) & 1),
        rst=bool((offset_reserved_flags >> 2) & 1),
        syn=bool((offset_reserved_flags >> 1) & 1),
        fin=bool(offset_reserved_flags & 1)
    )

    options = data[20:header_length] if header_length > 20 else b""
    payload = data[header_length:]
    service = resolve_tcp_service(src_port, dst_port)

    header = TCPHeader(
        src_port=src_port,
        dst_port=dst_port,
        seq_number=seq,
        ack_number=ack,
        data_offset=data_offset,
        header_length=header_length,
        flags=flags,
        window_size=window_size,
        checksum=checksum,
        urgent_pointer=urgent_ptr,
        service_name=service,
        options=options
    )
    return header, payload
