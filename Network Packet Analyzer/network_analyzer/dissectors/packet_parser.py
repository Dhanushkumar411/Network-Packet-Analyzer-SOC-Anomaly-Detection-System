"""
Unified packet parser that coordinates all layer dissectors.
"""

import time
from typing import Optional
from ..models import (
    ParsedPacket, ProtocolType, EthernetHeader, IPv4Header, IPv6Header,
    TCPHeader, UDPHeader, DNSHeader, ICMPHeader, ARPHeader
)
from .ethernet import dissect_ethernet
from .ip import dissect_ipv4, dissect_ipv6
from .tcp import dissect_tcp
from .udp import dissect_udp
from .dns import dissect_dns
from .icmp import dissect_icmp
from .arp import dissect_arp


def parse_packet(
    data: bytes,
    packet_id: int = 1,
    timestamp: Optional[float] = None,
    link_type: int = 1  # 1 = DLT_EN10MB (Ethernet), 101/12 = Raw IP
) -> ParsedPacket:
    """
    Parse raw packet bytes into a fully populated ParsedPacket object.
    Supports Ethernet frames or direct Raw IP datagrams.
    """
    if timestamp is None:
        timestamp = time.time()

    raw_len = len(data)
    curr_data = data

    eth_header: Optional[EthernetHeader] = None
    ip_header: Optional[IPv4Header] = None
    ipv6_header: Optional[IPv6Header] = None
    arp_header: Optional[ARPHeader] = None
    tcp_header: Optional[TCPHeader] = None
    udp_header: Optional[UDPPacket] = None
    dns_header: Optional[DNSHeader] = None
    icmp_header: Optional[ICMPHeader] = None
    highest_proto = ProtocolType.UNKNOWN

    # 1. Determine if packet starts with Ethernet frame or directly with IP
    is_ethernet = (link_type == 1)
    if is_ethernet and len(curr_data) >= 14:
        # Check if first byte looks like IPv4 version 4 (0x45) when link_type might be raw IP
        version_check = (curr_data[0] >> 4) & 0x0F
        if version_check == 4 and len(curr_data) >= 20 and (curr_data[0] & 0x0F) >= 5:
            # Check if total length matches or if it's an Ethernet frame
            eth_candidate, _ = dissect_ethernet(curr_data)
            if eth_candidate and eth_candidate.ethertype in (0x0800, 0x86DD, 0x0806):
                eth_header = eth_candidate
                curr_data = curr_data[14:]
            else:
                # Direct IP packet
                eth_header = None
        else:
            eth_header, curr_data = dissect_ethernet(curr_data)
            if eth_header:
                highest_proto = ProtocolType.ETHERNET

    # 2. Check for ARP
    if eth_header and eth_header.ethertype == 0x0806:
        arp_header, curr_data = dissect_arp(curr_data)
        highest_proto = ProtocolType.ARP

    # 3. Check for IPv4 or IPv6
    is_ipv4 = (eth_header and eth_header.ethertype == 0x0800) or (eth_header is None and len(curr_data) >= 20 and ((curr_data[0] >> 4) == 4))
    is_ipv6 = (eth_header and eth_header.ethertype == 0x86DD) or (eth_header is None and len(curr_data) >= 40 and ((curr_data[0] >> 4) == 6))

    next_proto_num = None
    if is_ipv4:
        ip_header, curr_data = dissect_ipv4(curr_data)
        if ip_header:
            highest_proto = ProtocolType.IPV4
            next_proto_num = ip_header.protocol

    elif is_ipv6:
        ipv6_header, curr_data = dissect_ipv6(curr_data)
        if ipv6_header:
            highest_proto = ProtocolType.IPV6
            next_proto_num = ipv6_header.next_header

    # 4. Transport Layer Dissection (TCP, UDP, ICMP)
    if next_proto_num == 6:  # TCP
        tcp_header, curr_data = dissect_tcp(curr_data)
        if tcp_header:
            highest_proto = ProtocolType.TCP
            # Check if this might be DNS over TCP (port 53)
            if (tcp_header.src_port == 53 or tcp_header.dst_port == 53) and len(curr_data) >= 14:
                # DNS over TCP prefixes message with 2-byte length
                tcp_dns_len = (curr_data[0] << 8) | curr_data[1]
                if tcp_dns_len <= len(curr_data) - 2:
                    dns_cand = dissect_dns(curr_data[2:2 + tcp_dns_len])
                    if dns_cand:
                        dns_header = dns_cand
                        highest_proto = ProtocolType.DNS

    elif next_proto_num == 17:  # UDP
        udp_header, curr_data = dissect_udp(curr_data)
        if udp_header:
            highest_proto = ProtocolType.UDP
            # Check if this is DNS over UDP (port 53 or mDNS 5353)
            if (udp_header.src_port in (53, 5353) or udp_header.dst_port in (53, 5353)) and len(curr_data) >= 12:
                dns_cand = dissect_dns(curr_data)
                if dns_cand:
                    dns_header = dns_cand
                    highest_proto = ProtocolType.DNS

    elif next_proto_num in (1, 58):  # ICMP or ICMPv6
        icmp_header, curr_data = dissect_icmp(curr_data)
        if icmp_header:
            highest_proto = ProtocolType.ICMP

    # 5. Build Human Readable Summary
    summary = _build_summary(
        highest_proto, eth_header, ip_header, ipv6_header, arp_header,
        tcp_header, udp_header, dns_header, icmp_header, len(curr_data)
    )

    return ParsedPacket(
        packet_id=packet_id,
        timestamp=timestamp,
        raw_length=raw_len,
        captured_length=len(data),
        raw_bytes=data,
        ethernet=eth_header,
        ip=ip_header,
        ipv6=ipv6_header,
        arp=arp_header,
        tcp=tcp_header,
        udp=udp_header,
        dns=dns_header,
        icmp=icmp_header,
        payload=curr_data,
        highest_protocol=highest_proto,
        summary=summary
    )


def _build_summary(
    proto: ProtocolType, eth, ip, ipv6, arp, tcp, udp, dns, icmp, payload_len: int
) -> str:
    src_ip = ip.src_ip if ip else (ipv6.src_ip if ipv6 else "")
    dst_ip = ip.dst_ip if ip else (ipv6.dst_ip if ipv6 else "")

    if proto == ProtocolType.DNS and dns:
        if dns.is_response:
            ans_desc = ""
            if dns.answers:
                first_ans = dns.answers[0]
                ans_desc = f" -> {first_ans.data}"
            return f"DNS Response [{dns.id}] {dns.response_code_name}{ans_desc}"
        else:
            q_desc = dns.questions[0].name if dns.questions else "Unknown"
            q_type = dns.questions[0].qtype_name if dns.questions else ""
            return f"DNS Query [{dns.id}] {q_type} {q_desc}"

    if proto == ProtocolType.TCP and tcp:
        flags_str = tcp.flags.summary()
        svc = f" [{tcp.service_name}]" if tcp.service_name else ""
        return f"TCP {src_ip}:{tcp.src_port} -> {dst_ip}:{tcp.dst_port}{svc} [{flags_str}] Seq={tcp.seq_number} Ack={tcp.ack_number} Win={tcp.window_size} Len={payload_len}"

    if proto == ProtocolType.UDP and udp:
        svc = f" [{udp.service_name}]" if udp.service_name else ""
        return f"UDP {src_ip}:{udp.src_port} -> {dst_ip}:{udp.dst_port}{svc} Len={udp.length}"

    if proto == ProtocolType.ICMP and icmp:
        seq_str = f" seq={icmp.sequence_number}" if icmp.sequence_number is not None else ""
        return f"ICMP {src_ip} -> {dst_ip}: {icmp.type_name} (code={icmp.code}){seq_str}"

    if proto == ProtocolType.ARP and arp:
        if arp.opcode == 1:
            return f"ARP Who has {arp.target_ip}? Tell {arp.sender_ip}"
        return f"ARP {arp.sender_ip} is at {arp.sender_mac}"

    if ip:
        return f"IPv4 {ip.src_ip} -> {ip.dst_ip} Protocol={ip.protocol_name} Len={ip.total_length}"

    if ipv6:
        return f"IPv6 {ipv6.src_ip} -> {ipv6.dst_ip} NextHeader={ipv6.next_header_name} Len={ipv6.payload_length}"

    if eth:
        return f"Ethernet {eth.src_mac} -> {eth.dst_mac} Type={eth.ethertype_name}"

    return "Raw Packet"
