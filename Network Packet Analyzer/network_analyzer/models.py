"""
Core data models for packet representations, protocol layers, alerts, and statistics.
"""

from dataclasses import dataclass, field
from typing import List, Dict, Optional, Any
from enum import Enum
import time


class ProtocolType(str, Enum):
    ETHERNET = "ETHERNET"
    IPV4 = "IPv4"
    IPV6 = "IPv6"
    ARP = "ARP"
    TCP = "TCP"
    UDP = "UDP"
    DNS = "DNS"
    ICMP = "ICMP"
    UNKNOWN = "UNKNOWN"


class AlertSeverity(str, Enum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


@dataclass
class EthernetHeader:
    src_mac: str
    dst_mac: str
    ethertype: int
    ethertype_name: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "src_mac": self.src_mac,
            "dst_mac": self.dst_mac,
            "ethertype": f"0x{self.ethertype:04x}",
            "ethertype_name": self.ethertype_name
        }


@dataclass
class IPv4Header:
    version: int
    ihl: int  # Internet Header Length in 32-bit words
    header_length: int  # in bytes
    dscp: int
    ecn: int
    total_length: int
    identification: int
    flags: Dict[str, bool]  # reserved, dont_fragment, more_fragments
    fragment_offset: int
    ttl: int
    protocol: int
    protocol_name: str
    checksum: int
    src_ip: str
    dst_ip: str
    options: bytes = b""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "version": self.version,
            "header_length": self.header_length,
            "dscp": self.dscp,
            "ecn": self.ecn,
            "total_length": self.total_length,
            "id": f"0x{self.identification:04x}",
            "flags": self.flags,
            "fragment_offset": self.fragment_offset,
            "ttl": self.ttl,
            "protocol": self.protocol,
            "protocol_name": self.protocol_name,
            "checksum": f"0x{self.checksum:04x}",
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip
        }


@dataclass
class IPv6Header:
    version: int
    traffic_class: int
    flow_label: int
    payload_length: int
    next_header: int
    next_header_name: str
    hop_limit: int
    src_ip: str
    dst_ip: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "version": self.version,
            "traffic_class": self.traffic_class,
            "flow_label": self.flow_label,
            "payload_length": self.payload_length,
            "next_header": self.next_header,
            "next_header_name": self.next_header_name,
            "hop_limit": self.hop_limit,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip
        }


@dataclass
class TCPFlags:
    urg: bool = False
    ack: bool = False
    psh: bool = False
    rst: bool = False
    syn: bool = False
    fin: bool = False
    ece: bool = False
    cwr: bool = False
    ns: bool = False

    def to_dict(self) -> Dict[str, bool]:
        return {
            "URG": self.urg,
            "ACK": self.ack,
            "PSH": self.psh,
            "RST": self.rst,
            "SYN": self.syn,
            "FIN": self.fin,
            "ECE": self.ece,
            "CWR": self.cwr,
            "NS": self.ns
        }

    def summary(self) -> str:
        active = [k for k, v in self.to_dict().items() if v]
        return ",".join(active) if active else "NONE"


@dataclass
class TCPHeader:
    src_port: int
    dst_port: int
    seq_number: int
    ack_number: int
    data_offset: int  # Header length in 32-bit words
    header_length: int  # in bytes
    flags: TCPFlags
    window_size: int
    checksum: int
    urgent_pointer: int
    service_name: Optional[str] = None
    options: bytes = b""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "service": self.service_name or "Unknown",
            "seq_number": self.seq_number,
            "ack_number": self.ack_number,
            "header_length": self.header_length,
            "flags": self.flags.to_dict(),
            "flags_summary": self.flags.summary(),
            "window_size": self.window_size,
            "checksum": f"0x{self.checksum:04x}",
            "urgent_pointer": self.urgent_pointer
        }


@dataclass
class UDPHeader:
    src_port: int
    dst_port: int
    length: int
    checksum: int
    service_name: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "service": self.service_name or "Unknown",
            "length": self.length,
            "checksum": f"0x{self.checksum:04x}"
        }


@dataclass
class DNSQuestion:
    name: str
    qtype: int
    qtype_name: str
    qclass: int
    qclass_name: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "type": self.qtype_name,
            "type_code": self.qtype,
            "class": self.qclass_name
        }


@dataclass
class DNSResourceRecord:
    name: str
    rtype: int
    rtype_name: str
    rclass: int
    ttl: int
    data_length: int
    data: Any  # IP string, domain name, or bytes

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "type": self.rtype_name,
            "type_code": self.rtype,
            "ttl": self.ttl,
            "length": self.data_length,
            "data": str(self.data)
        }


@dataclass
class DNSHeader:
    transaction_id: int
    is_response: bool
    opcode: int
    opcode_name: str
    authoritative: bool
    truncated: bool
    recursion_desired: bool
    recursion_available: bool
    response_code: int
    response_code_name: str
    question_count: int
    answer_count: int
    authority_count: int
    additional_count: int
    questions: List[DNSQuestion] = field(default_factory=list)
    answers: List[DNSResourceRecord] = field(default_factory=list)
    authorities: List[DNSResourceRecord] = field(default_factory=list)
    additionals: List[DNSResourceRecord] = field(default_factory=list)

    @property
    def id(self) -> str:
        return f"0x{self.transaction_id:04x}"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": f"0x{self.transaction_id:04x}",
            "qr": "Response" if self.is_response else "Query",
            "opcode": self.opcode_name,
            "authoritative": self.authoritative,
            "truncated": self.truncated,
            "recursion_desired": self.recursion_desired,
            "recursion_available": self.recursion_available,
            "rcode": self.response_code_name,
            "questions": [q.to_dict() for q in self.questions],
            "answers": [a.to_dict() for a in self.answers],
            "authorities": [a.to_dict() for a in self.authorities],
            "additionals": [a.to_dict() for a in self.additionals]
        }


@dataclass
class ICMPHeader:
    type_code: int
    code: int
    type_name: str
    checksum: int
    identifier: Optional[int] = None
    sequence_number: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "type": self.type_code,
            "type_name": self.type_name,
            "code": self.code,
            "checksum": f"0x{self.checksum:04x}",
            "id": self.identifier,
            "seq": self.sequence_number
        }


@dataclass
class ARPHeader:
    hardware_type: int
    protocol_type: int
    hardware_size: int
    protocol_size: int
    opcode: int
    opcode_name: str
    sender_mac: str
    sender_ip: str
    target_mac: str
    target_ip: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "hardware_type": self.hardware_type,
            "protocol_type": f"0x{self.protocol_type:04x}",
            "opcode": self.opcode_name,
            "sender_mac": self.sender_mac,
            "sender_ip": self.sender_ip,
            "target_mac": self.target_mac,
            "target_ip": self.target_ip
        }


@dataclass
class ParsedPacket:
    packet_id: int
    timestamp: float
    raw_length: int
    captured_length: int
    raw_bytes: bytes

    # Layers
    ethernet: Optional[EthernetHeader] = None
    ip: Optional[IPv4Header] = None
    ipv6: Optional[IPv6Header] = None
    arp: Optional[ARPHeader] = None
    tcp: Optional[TCPHeader] = None
    udp: Optional[UDPHeader] = None
    dns: Optional[DNSHeader] = None
    icmp: Optional[ICMPHeader] = None
    payload: bytes = b""

    # Metadata
    highest_protocol: ProtocolType = ProtocolType.UNKNOWN
    summary: str = ""
    is_anomaly: bool = False
    alert_ids: List[str] = field(default_factory=list)

    @property
    def src_endpoint(self) -> str:
        ip = self.ip.src_ip if self.ip else (self.ipv6.src_ip if self.ipv6 else "")
        if self.tcp:
            return f"{ip}:{self.tcp.src_port}" if ip else f":{self.tcp.src_port}"
        if self.udp:
            return f"{ip}:{self.udp.src_port}" if ip else f":{self.udp.src_port}"
        return ip or (self.ethernet.src_mac if self.ethernet else "Unknown")

    @property
    def dst_endpoint(self) -> str:
        ip = self.ip.dst_ip if self.ip else (self.ipv6.dst_ip if self.ipv6 else "")
        if self.tcp:
            return f"{ip}:{self.tcp.dst_port}" if ip else f":{self.tcp.dst_port}"
        if self.udp:
            return f"{ip}:{self.udp.dst_port}" if ip else f":{self.udp.dst_port}"
        return ip or (self.ethernet.dst_mac if self.ethernet else "Unknown")

    def to_dict(self, include_raw: bool = False) -> Dict[str, Any]:
        d = {
            "id": self.packet_id,
            "timestamp": self.timestamp,
            "time_str": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(self.timestamp)) + f".{int((self.timestamp % 1) * 1000):03d}",
            "length": self.raw_length,
            "protocol": self.highest_protocol.value,
            "source": self.src_endpoint,
            "destination": self.dst_endpoint,
            "summary": self.summary,
            "is_anomaly": self.is_anomaly,
            "alert_ids": self.alert_ids,
            "payload_len": len(self.payload),
            "layers": {}
        }
        if self.ethernet:
            d["layers"]["ethernet"] = self.ethernet.to_dict()
        if self.ip:
            d["layers"]["ip"] = self.ip.to_dict()
        if self.ipv6:
            d["layers"]["ipv6"] = self.ipv6.to_dict()
        if self.arp:
            d["layers"]["arp"] = self.arp.to_dict()
        if self.tcp:
            d["layers"]["tcp"] = self.tcp.to_dict()
        if self.udp:
            d["layers"]["udp"] = self.udp.to_dict()
        if self.dns:
            d["layers"]["dns"] = self.dns.to_dict()
        if self.icmp:
            d["layers"]["icmp"] = self.icmp.to_dict()

        if include_raw:
            d["hex_dump"] = self.to_hex_dump()
            d["payload_hex"] = self.payload.hex()

        return d

    def to_hex_dump(self, max_bytes: int = 512) -> str:
        """Generate classic Wireshark-style hex + ASCII dump."""
        data = self.raw_bytes[:max_bytes]
        lines = []
        for i in range(0, len(data), 16):
            chunk = data[i:i+16]
            hex_part = " ".join(f"{b:02x}" for b in chunk)
            hex_part = f"{hex_part:<48}"
            ascii_part = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
            lines.append(f"{i:04x}   {hex_part}   {ascii_part}")
        if len(self.raw_bytes) > max_bytes:
            lines.append(f"... ({len(self.raw_bytes) - max_bytes} bytes omitted)")
        return "\n".join(lines)


@dataclass
class AnomalyAlert:
    alert_id: str
    timestamp: float
    alert_type: str
    severity: AlertSeverity
    source_ip: str
    target_ip: Optional[str]
    description: str
    mitigation: str
    evidence: Dict[str, Any] = field(default_factory=dict)
    packet_ids: List[int] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "alert_id": self.alert_id,
            "timestamp": self.timestamp,
            "time_str": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(self.timestamp)),
            "alert_type": self.alert_type,
            "severity": self.severity.value,
            "source_ip": self.source_ip,
            "target_ip": self.target_ip or "N/A",
            "description": self.description,
            "mitigation": self.mitigation,
            "evidence": self.evidence,
            "packet_ids": self.packet_ids
        }


@dataclass
class TrafficStatistics:
    total_packets: int = 0
    total_bytes: int = 0
    start_time: float = field(default_factory=time.time)
    protocol_counts: Dict[str, int] = field(default_factory=lambda: {
        "TCP": 0, "UDP": 0, "DNS": 0, "ICMP": 0, "ARP": 0, "IPv4": 0, "IPv6": 0, "Other": 0
    })
    service_counts: Dict[str, int] = field(default_factory=dict)
    ip_talkers: Dict[str, int] = field(default_factory=dict)  # IP -> count
    total_anomalies: int = 0

    def update(self, packet: ParsedPacket):
        self.total_packets += 1
        self.total_bytes += packet.raw_length

        proto = packet.highest_protocol.value
        if proto in self.protocol_counts:
            self.protocol_counts[proto] += 1
        else:
            self.protocol_counts["Other"] += 1

        # Also count underlying IP if present
        if packet.ip:
            self.protocol_counts["IPv4"] += 1
            src = packet.ip.src_ip
            self.ip_talkers[src] = self.ip_talkers.get(src, 0) + 1
        elif packet.ipv6:
            self.protocol_counts["IPv6"] += 1
            src = packet.ipv6.src_ip
            self.ip_talkers[src] = self.ip_talkers.get(src, 0) + 1

        # Track well-known services
        service = None
        if packet.tcp and packet.tcp.service_name:
            service = f"TCP/{packet.tcp.service_name}"
        elif packet.udp and packet.udp.service_name:
            service = f"UDP/{packet.udp.service_name}"
        if service:
            self.service_counts[service] = self.service_counts.get(service, 0) + 1

        if packet.is_anomaly:
            self.total_anomalies += 1

    def to_dict(self) -> Dict[str, Any]:
        duration = max(time.time() - self.start_time, 0.001)
        pps = round(self.total_packets / duration, 2)
        bps = round((self.total_bytes * 8) / duration, 2)
        sorted_talkers = sorted(self.ip_talkers.items(), key=lambda x: x[1], reverse=True)[:10]

        return {
            "total_packets": self.total_packets,
            "total_bytes": self.total_bytes,
            "duration_seconds": round(duration, 2),
            "packets_per_sec": pps,
            "bits_per_sec": bps,
            "total_anomalies": self.total_anomalies,
            "protocols": self.protocol_counts,
            "services": self.service_counts,
            "top_talkers": [{"ip": ip, "count": cnt} for ip, cnt in sorted_talkers]
        }
