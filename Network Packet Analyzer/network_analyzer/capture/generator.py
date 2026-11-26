"""
Realistic synthetic traffic and cyberattack packet generator.
Produces 100% compliant Ethernet, IPv4, TCP, UDP, DNS, and ICMP raw packet frames.
Calculates RFC-compliant checksums.
"""

import struct
import socket
import random
import time
from typing import List, Tuple, Dict, Any, Optional


def compute_checksum(data: bytes) -> int:
    """Compute internet 16-bit one's complement checksum."""
    if len(data) % 2 == 1:
        data += b"\x00"
    s = sum(struct.unpack(f"!{len(data)//2}H", data))
    s = (s >> 16) + (s & 0xFFFF)
    s += (s >> 16)
    return ~s & 0xFFFF


class PacketBuilder:
    """Helper to assemble layer 2, 3, and 4 raw bytes."""

    @staticmethod
    def mac_to_bytes(mac: str) -> bytes:
        return bytes.fromhex(mac.replace(":", "").replace("-", ""))

    @staticmethod
    def ip_to_bytes(ip: str) -> bytes:
        return socket.inet_aton(ip)

    @classmethod
    def build_ethernet(cls, src_mac: str, dst_mac: str, ethertype: int, payload: bytes) -> bytes:
        """Build 14-byte Ethernet II header."""
        return cls.mac_to_bytes(dst_mac) + cls.mac_to_bytes(src_mac) + struct.pack("!H", ethertype) + payload

    @classmethod
    def build_ipv4(
        cls,
        src_ip: str,
        dst_ip: str,
        protocol: int,
        payload: bytes,
        ttl: int = 64,
        ident: Optional[int] = None,
        flags_df: bool = True
    ) -> bytes:
        """Build standard 20-byte IPv4 header with calculated checksum."""
        v_ihl = (4 << 4) | 5
        dscp_ecn = 0
        total_len = 20 + len(payload)
        identification = ident if ident is not None else random.randint(1000, 65000)
        flags_frag = 0x4000 if flags_df else 0  # DF bit set

        # Checksum placeholder
        hdr_without_cs = struct.pack(
            "!BBHHHBBH4s4s",
            v_ihl, dscp_ecn, total_len, identification, flags_frag,
            ttl, protocol, 0, cls.ip_to_bytes(src_ip), cls.ip_to_bytes(dst_ip)
        )
        checksum = compute_checksum(hdr_without_cs)
        header = struct.pack(
            "!BBHHHBBH4s4s",
            v_ihl, dscp_ecn, total_len, identification, flags_frag,
            ttl, protocol, checksum, cls.ip_to_bytes(src_ip), cls.ip_to_bytes(dst_ip)
        )
        return header + payload

    @classmethod
    def build_tcp(
        cls,
        src_ip: str,
        dst_ip: str,
        src_port: int,
        dst_port: int,
        seq: int,
        ack: int,
        flags: Dict[str, bool],
        payload: bytes = b"",
        window_size: int = 64240
    ) -> bytes:
        """Build TCP header with pseudo-header checksum calculation."""
        data_offset = 5  # 5 * 4 = 20 bytes
        flag_val = 0
        if flags.get("urg"): flag_val |= (1 << 5)
        if flags.get("ack"): flag_val |= (1 << 4)
        if flags.get("psh"): flag_val |= (1 << 3)
        if flags.get("rst"): flag_val |= (1 << 2)
        if flags.get("syn"): flag_val |= (1 << 1)
        if flags.get("fin"): flag_val |= 1

        offset_flags = (data_offset << 12) | flag_val

        # Pseudo-header for TCP checksum: src_ip(4), dst_ip(4), reserved(1), proto(1), tcp_len(2)
        tcp_len = 20 + len(payload)
        pseudo_hdr = cls.ip_to_bytes(src_ip) + cls.ip_to_bytes(dst_ip) + struct.pack("!BBH", 0, 6, tcp_len)

        tcp_no_cs = struct.pack(
            "!HHIIHHHH",
            src_port, dst_port, seq, ack, offset_flags, window_size, 0, 0
        )
        checksum = compute_checksum(pseudo_hdr + tcp_no_cs + payload)
        header = struct.pack(
            "!HHIIHHHH",
            src_port, dst_port, seq, ack, offset_flags, window_size, checksum, 0
        )
        return header + payload

    @classmethod
    def build_udp(cls, src_ip: str, dst_ip: str, src_port: int, dst_port: int, payload: bytes) -> bytes:
        """Build 8-byte UDP header with calculated checksum."""
        length = 8 + len(payload)
        pseudo_hdr = cls.ip_to_bytes(src_ip) + cls.ip_to_bytes(dst_ip) + struct.pack("!BBH", 0, 17, length)
        udp_no_cs = struct.pack("!HHHH", src_port, dst_port, length, 0)
        checksum = compute_checksum(pseudo_hdr + udp_no_cs + payload)
        header = struct.pack("!HHHH", src_port, dst_port, length, checksum)
        return header + payload

    @classmethod
    def build_dns_query(cls, domain: str, qtype: int = 1, tid: Optional[int] = None) -> bytes:
        """Build standard DNS query payload."""
        transaction_id = tid if tid is not None else random.randint(1, 65535)
        flags = 0x0100  # Standard query, recursion desired
        qdcount = 1
        ancount = 0
        nscount = 0
        arcount = 0

        header = struct.pack("!HHHHHH", transaction_id, flags, qdcount, ancount, nscount, arcount)

        # Encode domain name
        qname_bytes = b""
        for label in domain.strip(".").split("."):
            encoded = label.encode("utf-8")
            qname_bytes += bytes([len(encoded)]) + encoded
        qname_bytes += b"\x00"

        question = qname_bytes + struct.pack("!HH", qtype, 1)  # QTYPE, QCLASS=IN
        return header + question

    @classmethod
    def build_dns_response(
        cls,
        domain: str,
        ip_answer: str,
        tid: int,
        qtype: int = 1,
        ttl: int = 300
    ) -> bytes:
        """Build DNS A-record response payload."""
        flags = 0x8180  # Standard query response, No error
        header = struct.pack("!HHHHHH", tid, flags, 1, 1, 0, 0)

        # Question section
        qname_bytes = b""
        for label in domain.strip(".").split("."):
            encoded = label.encode("utf-8")
            qname_bytes += bytes([len(encoded)]) + encoded
        qname_bytes += b"\x00"
        question = qname_bytes + struct.pack("!HH", qtype, 1)

        # Answer section using compression pointer to question name (0xC00C)
        # Format: Name (2), Type (2), Class (2), TTL (4), RDLength (2), RData (4)
        answer = struct.pack("!HHHIH4s", 0xC00C, qtype, 1, ttl, 4, socket.inet_aton(ip_answer))
        return header + question + answer

    @classmethod
    def build_icmp_echo(cls, echo_type: int = 8, code: int = 0, ident: int = 1, seq: int = 1, payload: bytes = b"PINGPONG") -> bytes:
        """Build ICMP Echo Request (type 8) or Reply (type 0)."""
        hdr_no_cs = struct.pack("!BBHHH", echo_type, code, 0, ident, seq)
        checksum = compute_checksum(hdr_no_cs + payload)
        header = struct.pack("!BBHHH", echo_type, code, checksum, ident, seq)
        return header + payload


class TrafficGenerator:
    """Generates synthetic network streams and cybersecurity attack scenarios."""

    DEFAULT_SRC_MAC = "00:1A:2B:3C:4D:5E"
    DEFAULT_DST_MAC = "00:50:56:C0:00:01"
    ROUTER_MAC = "F8:75:A4:12:34:56"

    @classmethod
    def generate_normal_web_session(
        cls,
        client_ip: str = "192.168.1.105",
        web_server_ip: str = "93.184.216.34",
        dns_server_ip: str = "8.8.8.8"
    ) -> List[Tuple[bytes, float]]:
        """
        Generate full realistic web browsing sequence:
        1. DNS Query for example.com
        2. DNS Response with IP
        3. TCP SYN
        4. TCP SYN/ACK
        5. TCP ACK (Handshake complete)
        6. HTTP GET Request
        7. HTTP 200 OK Response
        8. TCP Teardown (FIN/ACK exchanges)
        """
        packets = []
        t = time.time()
        client_port = random.randint(49152, 65530)
        web_port = 80
        dns_tid = random.randint(1000, 60000)

        # 1. DNS Query
        dns_q = PacketBuilder.build_dns_query("example.com", qtype=1, tid=dns_tid)
        udp_dns_q = PacketBuilder.build_udp(client_ip, dns_server_ip, client_port, 53, dns_q)
        ip_dns_q = PacketBuilder.build_ipv4(client_ip, dns_server_ip, 17, udp_dns_q)
        eth_dns_q = PacketBuilder.build_ethernet(cls.DEFAULT_SRC_MAC, cls.ROUTER_MAC, 0x0800, ip_dns_q)
        packets.append((eth_dns_q, t))

        # 2. DNS Response (25ms later)
        t += 0.025
        dns_r = PacketBuilder.build_dns_response("example.com", web_server_ip, tid=dns_tid)
        udp_dns_r = PacketBuilder.build_udp(dns_server_ip, client_ip, 53, client_port, dns_r)
        ip_dns_r = PacketBuilder.build_ipv4(dns_server_ip, client_ip, 17, udp_dns_r)
        eth_dns_r = PacketBuilder.build_ethernet(cls.ROUTER_MAC, cls.DEFAULT_SRC_MAC, 0x0800, ip_dns_r)
        packets.append((eth_dns_r, t))

        # 3. TCP SYN (Client -> Server)
        t += 0.010
        client_isn = 100000
        tcp_syn = PacketBuilder.build_tcp(client_ip, web_server_ip, client_port, web_port, client_isn, 0, {"syn": True})
        ip_syn = PacketBuilder.build_ipv4(client_ip, web_server_ip, 6, tcp_syn)
        eth_syn = PacketBuilder.build_ethernet(cls.DEFAULT_SRC_MAC, cls.ROUTER_MAC, 0x0800, ip_syn)
        packets.append((eth_syn, t))

        # 4. TCP SYN-ACK (Server -> Client)
        t += 0.030
        server_isn = 500000
        tcp_synack = PacketBuilder.build_tcp(web_server_ip, client_ip, web_port, client_port, server_isn, client_isn + 1, {"syn": True, "ack": True})
        ip_synack = PacketBuilder.build_ipv4(web_server_ip, client_ip, 6, tcp_synack)
        eth_synack = PacketBuilder.build_ethernet(cls.ROUTER_MAC, cls.DEFAULT_SRC_MAC, 0x0800, ip_synack)
        packets.append((eth_synack, t))

        # 5. TCP ACK (Client -> Server)
        t += 0.005
        tcp_ack = PacketBuilder.build_tcp(client_ip, web_server_ip, client_port, web_port, client_isn + 1, server_isn + 1, {"ack": True})
        ip_ack = PacketBuilder.build_ipv4(client_ip, web_server_ip, 6, tcp_ack)
        eth_ack = PacketBuilder.build_ethernet(cls.DEFAULT_SRC_MAC, cls.ROUTER_MAC, 0x0800, ip_ack)
        packets.append((eth_ack, t))

        # 6. HTTP GET Request
        t += 0.005
        http_req = b"GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: Mozilla/5.0\r\nAccept: text/html\r\n\r\n"
        tcp_req = PacketBuilder.build_tcp(client_ip, web_server_ip, client_port, web_port, client_isn + 1, server_isn + 1, {"psh": True, "ack": True}, payload=http_req)
        ip_req = PacketBuilder.build_ipv4(client_ip, web_server_ip, 6, tcp_req)
        eth_req = PacketBuilder.build_ethernet(cls.DEFAULT_SRC_MAC, cls.ROUTER_MAC, 0x0800, ip_req)
        packets.append((eth_req, t))

        # 7. HTTP 200 OK Response
        t += 0.035
        http_resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=UTF-8\r\nContent-Length: 45\r\n\r\n<html><body><h1>Example Domain</h1></body></html>"
        tcp_resp = PacketBuilder.build_tcp(web_server_ip, client_ip, web_port, client_port, server_isn + 1, client_isn + 1 + len(http_req), {"psh": True, "ack": True}, payload=http_resp)
        ip_resp = PacketBuilder.build_ipv4(web_server_ip, client_ip, 6, tcp_resp)
        eth_resp = PacketBuilder.build_ethernet(cls.ROUTER_MAC, cls.DEFAULT_SRC_MAC, 0x0800, ip_resp)
        packets.append((eth_resp, t))

        # 8. TCP FIN / Teardown
        t += 0.020
        tcp_fin = PacketBuilder.build_tcp(client_ip, web_server_ip, client_port, web_port, client_isn + 1 + len(http_req), server_isn + 1 + len(http_resp), {"fin": True, "ack": True})
        ip_fin = PacketBuilder.build_ipv4(client_ip, web_server_ip, 6, tcp_fin)
        eth_fin = PacketBuilder.build_ethernet(cls.DEFAULT_SRC_MAC, cls.ROUTER_MAC, 0x0800, ip_fin)
        packets.append((eth_fin, t))

        return packets

    @classmethod
    def generate_syn_flood(
        cls,
        target_ip: str = "192.168.1.50",
        target_port: int = 80,
        count: int = 60
    ) -> List[Tuple[bytes, float]]:
        """
        Generate a high-rate SYN flood: many spoofed IPs/ports sending SYN without ACK.
        """
        packets = []
        t = time.time()
        for i in range(count):
            spoofed_ip = f"10.{random.randint(1, 254)}.{random.randint(1, 254)}.{random.randint(1, 254)}"
            spoofed_port = random.randint(1024, 65535)
            tcp = PacketBuilder.build_tcp(spoofed_ip, target_ip, spoofed_port, target_port, random.randint(1000, 999999), 0, {"syn": True})
            ip = PacketBuilder.build_ipv4(spoofed_ip, target_ip, 6, tcp)
            eth = PacketBuilder.build_ethernet(cls.DEFAULT_SRC_MAC, cls.ROUTER_MAC, 0x0800, ip)
            packets.append((eth, t))
            t += 0.002  # rapid succession (500 pps)
        return packets

    @classmethod
    def generate_port_scan(
        cls,
        attacker_ip: str = "192.168.1.188",
        target_ip: str = "192.168.1.50",
        scan_ports: Optional[List[int]] = None
    ) -> List[Tuple[bytes, float]]:
        """
        Generate rapid port scanning pattern across common services.
        """
        if scan_ports is None:
            scan_ports = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 1433, 3306, 3389, 5432, 6379, 8080, 8443, 9000]

        packets = []
        t = time.time()
        attacker_port = random.randint(40000, 50000)
        for port in scan_ports:
            tcp = PacketBuilder.build_tcp(attacker_ip, target_ip, attacker_port, port, random.randint(1000, 999999), 0, {"syn": True})
            ip = PacketBuilder.build_ipv4(attacker_ip, target_ip, 6, tcp)
            eth = PacketBuilder.build_ethernet(cls.DEFAULT_SRC_MAC, cls.ROUTER_MAC, 0x0800, ip)
            packets.append((eth, t))
            t += 0.015  # 15ms between ports
        return packets

    @classmethod
    def generate_dns_tunneling(
        cls,
        infected_ip: str = "192.168.1.112",
        dns_server_ip: str = "8.8.8.8",
        root_domain: str = "c2-exfil.shadow-sec.org",
        count: int = 25
    ) -> List[Tuple[bytes, float]]:
        """
        Generate DNS tunneling / data exfiltration scenario:
        High-entropy, long hex/base32 encoded subdomains querying TXT/A records.
        """
        packets = []
        t = time.time()
        hex_chunks = [
            "4a7b9c1d8e0f22416b9e28f3a1d04c8b",
            "7c2f8e910a3d4b5a6c7d8e9f01234567",
            "99e8d7c6b5a41234abcd5678ef012345",
            "fedcba9876543210deadbeefcafebabe",
            "00112233445566778899aabbccddeeff"
        ]

        for i in range(count):
            chunk = random.choice(hex_chunks) + hex(random.randint(1000, 9999))[2:]
            subdomain = f"v1-{chunk[:32]}.{root_domain}"
            dns_q = PacketBuilder.build_dns_query(subdomain, qtype=16)  # TXT query
            src_port = random.randint(50000, 60000)
            udp = PacketBuilder.build_udp(infected_ip, dns_server_ip, src_port, 53, dns_q)
            ip = PacketBuilder.build_ipv4(infected_ip, dns_server_ip, 17, udp)
            eth = PacketBuilder.build_ethernet(cls.DEFAULT_SRC_MAC, cls.ROUTER_MAC, 0x0800, ip)
            packets.append((eth, t))
            t += 0.040
        return packets

    @classmethod
    def generate_udp_flood(
        cls,
        attacker_ip: str = "192.168.1.200",
        target_ip: str = "192.168.1.50",
        target_port: int = 53,
        count: int = 50
    ) -> List[Tuple[bytes, float]]:
        """
        Generate high rate UDP flood targeting a service.
        """
        packets = []
        t = time.time()
        for i in range(count):
            src_port = random.randint(1024, 65535)
            payload = b"X" * random.randint(128, 512)
            udp = PacketBuilder.build_udp(attacker_ip, target_ip, src_port, target_port, payload)
            ip = PacketBuilder.build_ipv4(attacker_ip, target_ip, 17, udp)
            eth = PacketBuilder.build_ethernet(cls.DEFAULT_SRC_MAC, cls.ROUTER_MAC, 0x0800, ip)
            packets.append((eth, t))
            t += 0.003
        return packets
