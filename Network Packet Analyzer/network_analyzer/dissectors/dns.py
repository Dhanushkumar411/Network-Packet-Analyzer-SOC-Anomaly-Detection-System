"""
DNS (Domain Name System) protocol dissector.
Handles message headers, question records, resource records, and pointer compression.
"""

import struct
import socket
from typing import Tuple, Optional, List, Any
from ..models import DNSHeader, DNSQuestion, DNSResourceRecord

DNS_OPCODES = {
    0: "Standard Query",
    1: "Inverse Query",
    2: "Server Status",
    4: "Notify",
    5: "Update"
}

DNS_RCODES = {
    0: "No Error",
    1: "Format Error",
    2: "Server Failure",
    3: "Non-Existent Domain (NXDOMAIN)",
    4: "Not Implemented",
    5: "Query Refused"
}

DNS_TYPES = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    255: "ANY"
}

DNS_CLASSES = {
    1: "IN (Internet)",
    3: "CH (Chaos)",
    4: "HS (Hesiod)",
    255: "ANY"
}


def decode_dns_name(data: bytes, offset: int, max_depth: int = 20) -> Tuple[str, int]:
    """
    Parse a DNS domain name from bytes with compression pointer support.
    Returns (decoded_name, next_offset_after_original_token).
    """
    labels = []
    curr = offset
    original_next_offset = None
    depth = 0

    while depth < max_depth:
        depth += 1
        if curr >= len(data):
            break

        length = data[curr]
        if length == 0:
            # End of name
            curr += 1
            if original_next_offset is None:
                original_next_offset = curr
            break

        # Check for DNS compression pointer (top two bits 11xxxxxx)
        if (length & 0xC0) == 0xC0:
            if curr + 1 >= len(data):
                break
            pointer_offset = ((length & 0x3F) << 8) | data[curr + 1]
            if original_next_offset is None:
                original_next_offset = curr + 2
            curr = pointer_offset
            continue

        curr += 1
        if curr + length > len(data):
            break

        label = data[curr:curr + length].decode("utf-8", errors="replace")
        labels.append(label)
        curr += length

    if original_next_offset is None:
        original_next_offset = curr

    domain = ".".join(labels)
    return domain, original_next_offset


def dissect_dns(data: bytes) -> Optional[DNSHeader]:
    """
    Dissect DNS message bytes into DNSHeader object.
    """
    if len(data) < 12:
        return None

    tid, flags_raw, qdcount, ancount, nscount, arcount = struct.unpack("!HHHHHH", data[:12])

    qr = bool((flags_raw >> 15) & 1)
    opcode = (flags_raw >> 11) & 0x0F
    aa = bool((flags_raw >> 10) & 1)
    tc = bool((flags_raw >> 9) & 1)
    rd = bool((flags_raw >> 8) & 1)
    ra = bool((flags_raw >> 7) & 1)
    rcode = flags_raw & 0x0F

    offset = 12

    # Parse Questions
    questions: List[DNSQuestion] = []
    for _ in range(qdcount):
        if offset >= len(data):
            break
        name, offset = decode_dns_name(data, offset)
        if offset + 4 > len(data):
            break
        qtype, qclass = struct.unpack("!HH", data[offset:offset + 4])
        offset += 4
        questions.append(DNSQuestion(
            name=name,
            qtype=qtype,
            qtype_name=DNS_TYPES.get(qtype, f"TYPE{qtype}"),
            qclass=qclass,
            qclass_name=DNS_CLASSES.get(qclass, f"CLASS{qclass}")
        ))

    def parse_resource_records(count: int) -> List[DNSResourceRecord]:
        nonlocal offset
        records = []
        for _ in range(count):
            if offset >= len(data):
                break
            name, offset = decode_dns_name(data, offset)
            if offset + 10 > len(data):
                break
            rtype, rclass, ttl, rdlength = struct.unpack("!HHIH", data[offset:offset + 10])
            offset += 10
            rdata_bytes = data[offset:offset + rdlength]
            offset += rdlength

            rtype_name = DNS_TYPES.get(rtype, f"TYPE{rtype}")
            parsed_data: Any = rdata_bytes

            # Parse common record types
            if rtype == 1 and len(rdata_bytes) == 4:  # A (IPv4)
                parsed_data = socket.inet_ntoa(rdata_bytes)
            elif rtype == 28 and len(rdata_bytes) == 16:  # AAAA (IPv6)
                parsed_data = socket.inet_ntop(socket.AF_INET6, rdata_bytes)
            elif rtype in (2, 5, 12):  # NS, CNAME, PTR
                target_name, _ = decode_dns_name(data, offset - rdlength)
                parsed_data = target_name
            elif rtype == 15 and len(rdata_bytes) >= 2:  # MX
                pref = struct.unpack("!H", rdata_bytes[:2])[0]
                mx_name, _ = decode_dns_name(data, offset - rdlength + 2)
                parsed_data = f"{pref} {mx_name}"
            elif rtype == 16:  # TXT
                # Character strings preceded by length byte
                txt_parts = []
                t_idx = 0
                while t_idx < len(rdata_bytes):
                    t_len = rdata_bytes[t_idx]
                    t_idx += 1
                    txt_parts.append(rdata_bytes[t_idx:t_idx + t_len].decode("utf-8", errors="replace"))
                    t_idx += t_len
                parsed_data = " ".join(txt_parts) if txt_parts else rdata_bytes.decode("utf-8", errors="replace")

            records.append(DNSResourceRecord(
                name=name,
                rtype=rtype,
                rtype_name=rtype_name,
                rclass=rclass,
                ttl=ttl,
                data_length=rdlength,
                data=parsed_data
            ))
        return records

    answers = parse_resource_records(ancount)
    authorities = parse_resource_records(nscount)
    additionals = parse_resource_records(arcount)

    return DNSHeader(
        transaction_id=tid,
        is_response=qr,
        opcode=opcode,
        opcode_name=DNS_OPCODES.get(opcode, f"OPCODE-{opcode}"),
        authoritative=aa,
        truncated=tc,
        recursion_desired=rd,
        recursion_available=ra,
        response_code=rcode,
        response_code_name=DNS_RCODES.get(rcode, f"RCODE-{rcode}"),
        question_count=qdcount,
        answer_count=ancount,
        authority_count=nscount,
        additional_count=arcount,
        questions=questions,
        answers=answers,
        authorities=authorities,
        additionals=additionals
    )
