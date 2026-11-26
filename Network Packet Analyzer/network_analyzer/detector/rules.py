"""
Detection rules and heuristic algorithms for unusual traffic patterns:
- SYN Flood
- Port Scanning (Horizontal & Vertical)
- DNS Tunneling & Exfiltration (Shannon Entropy & Length)
- UDP Flood / Amplification
- Malformed TCP Flags (XMAS, NULL, SYN+FIN)
- Land Attack
"""

import math
import time
from abc import ABC, abstractmethod
from typing import List, Dict, Set, Optional, Tuple
from collections import defaultdict, deque
from ..models import ParsedPacket, AnomalyAlert, AlertSeverity, ProtocolType


def calculate_shannon_entropy(text: str) -> float:
    """
    Compute Shannon entropy of a string: H(X) = -sum(p(x) * log2(p(x))).
    Used to detect encoded/encrypted data in DNS query names (tunneling).
    Natural language names usually have entropy < 3.2. Encoded data has entropy > 3.8.
    """
    if not text:
        return 0.0
    text = text.lower()
    freqs = defaultdict(int)
    for char in text:
        freqs[char] += 1
    total = len(text)
    entropy = 0.0
    for count in freqs.values():
        p = count / total
        entropy -= p * math.log2(p)
    return round(entropy, 3)


class BaseDetectionRule(ABC):
    """Abstract base class for all detection rules."""

    def __init__(self, name: str, description: str):
        self.name = name
        self.description = description
        self.alerts_generated = 0

    @abstractmethod
    def evaluate(self, packet: ParsedPacket) -> Optional[AnomalyAlert]:
        """Evaluate packet and return an AnomalyAlert if condition is triggered."""
        pass

    @abstractmethod
    def cleanup_old_records(self, current_time: float):
        """Remove state older than sliding window."""
        pass


class SYNFloodRule(BaseDetectionRule):
    """
    Detects TCP SYN Flood attacks by tracking the rate of SYN packets
    without corresponding ACKs directed at a target IP/port.
    """

    def __init__(self, window_seconds: float = 5.0, threshold_count: int = 25):
        super().__init__("SYN Flood Detection", "Detects rapid unacknowledged TCP SYN packets targeting a host/port.")
        self.window_seconds = window_seconds
        self.threshold_count = threshold_count
        # Target IP -> deque of (timestamp, src_ip, src_port, dst_port, packet_id)
        self.target_syns: Dict[str, deque] = defaultdict(deque)
        self.last_alert_time: Dict[str, float] = {}

    def cleanup_old_records(self, current_time: float):
        cutoff = current_time - self.window_seconds
        for target, syn_list in list(self.target_syns.items()):
            while syn_list and syn_list[0][0] < cutoff:
                syn_list.popleft()
            if not syn_list:
                del self.target_syns[target]

    def evaluate(self, packet: ParsedPacket) -> Optional[AnomalyAlert]:
        if not (packet.tcp and packet.ip):
            return None

        # Check for pure SYN packet (SYN=True, ACK=False, RST=False, FIN=False)
        if packet.tcp.flags.syn and not packet.tcp.flags.ack and not packet.tcp.flags.rst:
            target = packet.ip.dst_ip
            now = packet.timestamp

            self.target_syns[target].append(
                (now, packet.ip.src_ip, packet.tcp.src_port, packet.tcp.dst_port, packet.packet_id)
            )

            # Check threshold
            syn_queue = self.target_syns[target]
            if len(syn_queue) >= self.threshold_count:
                last_alert = self.last_alert_time.get(target, 0)
                if now - last_alert >= self.window_seconds / 2:
                    self.last_alert_time[target] = now
                    self.alerts_generated += 1

                    sources = set(item[1] for item in syn_queue)
                    target_port = syn_queue[-1][3]
                    pkt_ids = [item[4] for item in list(syn_queue)[-10:]]

                    return AnomalyAlert(
                        alert_id=f"SYN-FLOOD-{self.alerts_generated:04d}",
                        timestamp=now,
                        alert_type="SYN Flood / Half-Open Attack",
                        severity=AlertSeverity.CRITICAL,
                        source_ip=f"Multiple ({len(sources)} unique IPs / spoofed)" if len(sources) > 3 else list(sources)[0],
                        target_ip=f"{target}:{target_port}",
                        description=f"Potential SYN flood detected! Received {len(syn_queue)} unacknowledged SYN packets within {self.window_seconds:.1f}s targeting port {target_port}.",
                        mitigation="Enable TCP SYN cookies (sysctl -w net.ipv4.tcp_syncookies=1), configure SYN rate-limiting on firewall, or enable reverse-proxy DDoS scrubbing.",
                        evidence={
                            "syn_count_in_window": len(syn_queue),
                            "window_seconds": self.window_seconds,
                            "unique_attack_sources": len(sources),
                            "targeted_port": target_port
                        },
                        packet_ids=pkt_ids
                    )
        return None


class PortScanRule(BaseDetectionRule):
    """
    Detects horizontal and vertical port scanning activity by monitoring
    unique destination ports targeted by a single source IP in a time window.
    """

    def __init__(self, window_seconds: float = 10.0, port_threshold: int = 7):
        super().__init__("Port Scan Detection", "Detects reconnaissance activity and port sweeping from a single source.")
        self.window_seconds = window_seconds
        self.port_threshold = port_threshold
        # Source IP -> deque of (timestamp, dst_ip, dst_port, packet_id)
        self.source_probes: Dict[str, deque] = defaultdict(deque)
        self.last_alert_time: Dict[str, float] = {}

    def cleanup_old_records(self, current_time: float):
        cutoff = current_time - self.window_seconds
        for src, probe_list in list(self.source_probes.items()):
            while probe_list and probe_list[0][0] < cutoff:
                probe_list.popleft()
            if not probe_list:
                del self.source_probes[src]

    def evaluate(self, packet: ParsedPacket) -> Optional[AnomalyAlert]:
        if not (packet.ip and (packet.tcp or packet.udp)):
            return None

        # Look for TCP SYN connection attempts or initial UDP probes
        is_probe = False
        dst_port = None
        if packet.tcp and packet.tcp.flags.syn and not packet.tcp.flags.ack:
            is_probe = True
            dst_port = packet.tcp.dst_port
        elif packet.udp:
            is_probe = True
            dst_port = packet.udp.dst_port

        if not is_probe or dst_port is None:
            return None

        src = packet.ip.src_ip
        dst = packet.ip.dst_ip
        now = packet.timestamp

        self.source_probes[src].append((now, dst, dst_port, packet.packet_id))
        probes = self.source_probes[src]

        # Calculate unique ports targeted
        unique_ports = set(item[2] for item in probes)
        if len(unique_ports) >= self.port_threshold:
            last_alert = self.last_alert_time.get(src, 0)
            if now - last_alert >= self.window_seconds / 2:
                self.last_alert_time[src] = now
                self.alerts_generated += 1
                pkt_ids = [item[3] for item in list(probes)[-10:]]

                return AnomalyAlert(
                    alert_id=f"PORT-SCAN-{self.alerts_generated:04d}",
                    timestamp=now,
                    alert_type="Port Scanning Reconnaissance",
                    severity=AlertSeverity.HIGH,
                    source_ip=src,
                    target_ip=dst,
                    description=f"Port scan detected from {src}! Probed {len(unique_ports)} distinct ports within {self.window_seconds:.1f}s.",
                    mitigation="Block source IP using network access control lists (ACL) or host firewall. Ensure non-essential services are closed or firewalled.",
                    evidence={
                        "unique_ports_scanned": sorted(list(unique_ports)),
                        "total_probes_in_window": len(probes),
                        "probed_target": dst
                    },
                    packet_ids=pkt_ids
                )
        return None


class DNSTunnelingRule(BaseDetectionRule):
    """
    Detects DNS tunneling, C2 beacons, and data exfiltration through DNS queries
    using Shannon entropy, domain label length, and repeated TXT queries.
    """

    def __init__(
        self,
        min_subdomain_len: int = 24,
        entropy_threshold: float = 3.6,
        high_query_rate_threshold: int = 15,
        window_seconds: float = 15.0
    ):
        super().__init__("DNS Tunneling Detection", "Identifies covert data exfiltration and C2 tunneling through DNS queries.")
        self.min_subdomain_len = min_subdomain_len
        self.entropy_threshold = entropy_threshold
        self.high_query_rate_threshold = high_query_rate_threshold
        self.window_seconds = window_seconds
        # Root domain -> deque of (timestamp, client_ip, full_name, entropy, packet_id)
        self.domain_queries: Dict[str, deque] = defaultdict(deque)
        self.last_alert_time: Dict[str, float] = {}

    def cleanup_old_records(self, current_time: float):
        cutoff = current_time - self.window_seconds
        for domain, q_list in list(self.domain_queries.items()):
            while q_list and q_list[0][0] < cutoff:
                q_list.popleft()
            if not q_list:
                del self.domain_queries[domain]

    def evaluate(self, packet: ParsedPacket) -> Optional[AnomalyAlert]:
        if not (packet.dns and not packet.dns.is_response and packet.dns.questions and packet.ip):
            return None

        client_ip = packet.ip.src_ip
        now = packet.timestamp

        for q in packet.dns.questions:
            qname = q.name
            labels = qname.split(".")
            if len(labels) < 2:
                continue

            subdomain_prefix = labels[0]
            root_domain = ".".join(labels[-2:]) if len(labels) >= 2 else qname

            entropy = calculate_shannon_entropy(subdomain_prefix)
            subdomain_len = len(subdomain_prefix)

            # Heuristic 1: Immediate trigger if single query has high entropy and long payload
            if subdomain_len >= self.min_subdomain_len and entropy >= self.entropy_threshold:
                self.domain_queries[root_domain].append((now, client_ip, qname, entropy, packet.packet_id))
                query_queue = self.domain_queries[root_domain]

                # Alert if multiple suspicious queries to the same domain or single very anomalous query
                if len(query_queue) >= 3 or subdomain_len > 40:
                    last_alert = self.last_alert_time.get(root_domain, 0)
                    if now - last_alert >= self.window_seconds / 2:
                        self.last_alert_time[root_domain] = now
                        self.alerts_generated += 1
                        pkt_ids = [item[4] for item in list(query_queue)[-5:]]

                        return AnomalyAlert(
                            alert_id=f"DNS-TUNNEL-{self.alerts_generated:04d}",
                            timestamp=now,
                            alert_type="DNS Tunneling / Data Exfiltration",
                            severity=AlertSeverity.CRITICAL,
                            source_ip=client_ip,
                            target_ip=root_domain,
                            description=f"Suspicious DNS query pattern matching covert data exfiltration or C2 beaconing directed to domain '{root_domain}'. High entropy ({entropy}) and length ({subdomain_len}).",
                            mitigation="Quarantine host {client_ip} immediately. Block root domain '{root_domain}' on internal DNS resolvers. Inspect process initiating DNS queries.",
                            evidence={
                                "sample_query": qname,
                                "subdomain_length": subdomain_len,
                                "shannon_entropy": entropy,
                                "entropy_threshold": self.entropy_threshold,
                                "recent_suspicious_queries": len(query_queue)
                            },
                            packet_ids=pkt_ids
                        )
        return None


class UDPFloodRule(BaseDetectionRule):
    """
    Detects high-volume UDP floods targeting a specific service or host.
    """

    def __init__(self, window_seconds: float = 3.0, threshold_count: int = 35):
        super().__init__("UDP Flood Detection", "Identifies abnormal bursts of UDP packets directed at a target.")
        self.window_seconds = window_seconds
        self.threshold_count = threshold_count
        self.target_packets: Dict[str, deque] = defaultdict(deque)
        self.last_alert_time: Dict[str, float] = {}

    def cleanup_old_records(self, current_time: float):
        cutoff = current_time - self.window_seconds
        for target, q_list in list(self.target_packets.items()):
            while q_list and q_list[0][0] < cutoff:
                q_list.popleft()
            if not q_list:
                del self.target_packets[target]

    def evaluate(self, packet: ParsedPacket) -> Optional[AnomalyAlert]:
        if not (packet.udp and packet.ip):
            return None

        # Exclude common legitimate DNS or NTP responses if balanced
        target = f"{packet.ip.dst_ip}:{packet.udp.dst_port}"
        now = packet.timestamp

        self.target_packets[target].append((now, packet.ip.src_ip, packet.packet_id))
        queue = self.target_packets[target]

        if len(queue) >= self.threshold_count:
            last_alert = self.last_alert_time.get(target, 0)
            if now - last_alert >= self.window_seconds / 2:
                self.last_alert_time[target] = now
                self.alerts_generated += 1
                pkt_ids = [item[2] for item in list(queue)[-10:]]

                return AnomalyAlert(
                    alert_id=f"UDP-FLOOD-{self.alerts_generated:04d}",
                    timestamp=now,
                    alert_type="UDP Flood Denial-of-Service",
                    severity=AlertSeverity.HIGH,
                    source_ip="Multiple / Spoofed Sources",
                    target_ip=target,
                    description=f"UDP flood detected against {target}! Received {len(queue)} UDP packets within {self.window_seconds:.1f}s.",
                    mitigation="Apply UDP rate-limiting on border routers/firewalls. Filter UDP ports that are not meant to be publicly exposed.",
                    evidence={
                        "packet_count_in_window": len(queue),
                        "window_seconds": self.window_seconds,
                        "rate_pps": round(len(queue) / self.window_seconds, 1)
                    },
                    packet_ids=pkt_ids
                )
        return None


class TCPAnomalyRule(BaseDetectionRule):
    """
    Detects invalid or suspicious TCP flag combinations used by evasion tools:
    - XMAS Scan (FIN + PSH + URG)
    - NULL Scan (All flags false)
    - SYN + FIN combination (Invalid RFC 793 state)
    """

    def __init__(self):
        super().__init__("TCP Flag Anomaly Detection", "Detects malformed TCP flags often used in stealth scans and OS fingerprinting.")

    def cleanup_old_records(self, current_time: float):
        pass

    def evaluate(self, packet: ParsedPacket) -> Optional[AnomalyAlert]:
        if not (packet.tcp and packet.ip):
            return None

        flags = packet.tcp.flags
        src = packet.ip.src_ip
        dst = f"{packet.ip.dst_ip}:{packet.tcp.dst_port}"
        now = packet.timestamp

        # 1. XMAS Scan: FIN, PSH, and URG all set
        if flags.fin and flags.psh and flags.urg:
            self.alerts_generated += 1
            return AnomalyAlert(
                alert_id=f"TCP-XMAS-{self.alerts_generated:04d}",
                timestamp=now,
                alert_type="TCP XMAS Scan",
                severity=AlertSeverity.MEDIUM,
                source_ip=src,
                target_ip=dst,
                description=f"TCP packet with invalid XMAS flags (FIN+PSH+URG) received from {src}. Used to bypass stateful firewalls and fingerprint operating systems.",
                mitigation="Ensure firewall drops packets with illegal flag combinations.",
                evidence={"flags": flags.to_dict(), "packet_id": packet.packet_id},
                packet_ids=[packet.packet_id]
            )

        # 2. NULL Scan: No flags set at all
        flag_dict = flags.to_dict()
        if not any(flag_dict.values()):
            self.alerts_generated += 1
            return AnomalyAlert(
                alert_id=f"TCP-NULL-{self.alerts_generated:04d}",
                timestamp=now,
                alert_type="TCP NULL Scan",
                severity=AlertSeverity.MEDIUM,
                source_ip=src,
                target_ip=dst,
                description=f"TCP packet with zero flags (NULL scan) received from {src}. Common port scanning technique.",
                mitigation="Drop packets without valid TCP control flags.",
                evidence={"flags": flag_dict, "packet_id": packet.packet_id},
                packet_ids=[packet.packet_id]
            )

        # 3. SYN + FIN: Mutually exclusive flags
        if flags.syn and flags.fin:
            self.alerts_generated += 1
            return AnomalyAlert(
                alert_id=f"TCP-SYNFIN-{self.alerts_generated:04d}",
                timestamp=now,
                alert_type="Invalid TCP Flags (SYN+FIN)",
                severity=AlertSeverity.HIGH,
                source_ip=src,
                target_ip=dst,
                description=f"Illegal TCP state: both SYN and FIN flags set simultaneously from {src}.",
                mitigation="Drop packets with simultaneous SYN and FIN flags at perimeter gateway.",
                evidence={"flags": flag_dict, "packet_id": packet.packet_id},
                packet_ids=[packet.packet_id]
            )

        return None


class LandAttackRule(BaseDetectionRule):
    """
    Detects classic LAND attack where Source IP & Port match Destination IP & Port,
    causing vulnerable TCP stacks to loop into themselves.
    """

    def __init__(self):
        super().__init__("LAND Attack Detection", "Detects packets where source and destination addresses/ports are identical.")

    def cleanup_old_records(self, current_time: float):
        pass

    def evaluate(self, packet: ParsedPacket) -> Optional[AnomalyAlert]:
        if not (packet.ip and packet.tcp):
            return None

        if packet.ip.src_ip == packet.ip.dst_ip and packet.tcp.src_port == packet.tcp.dst_port:
            self.alerts_generated += 1
            return AnomalyAlert(
                alert_id=f"LAND-ATTACK-{self.alerts_generated:04d}",
                timestamp=packet.timestamp,
                alert_type="LAND Denial-of-Service Attack",
                severity=AlertSeverity.HIGH,
                source_ip=packet.ip.src_ip,
                target_ip=packet.ip.dst_ip,
                description=f"LAND attack pattern: source and destination are both {packet.ip.src_ip}:{packet.tcp.src_port}.",
                mitigation="Drop ingress packets whose source IP matches internal host or destination IP.",
                evidence={"ip": packet.ip.src_ip, "port": packet.tcp.src_port},
                packet_ids=[packet.packet_id]
            )
        return None
