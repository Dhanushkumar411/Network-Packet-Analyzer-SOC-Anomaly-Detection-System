"""
Anomaly Detection Engine orchestrating real-time detection rules,
alert lifecycle, and traffic anomaly scoring.
"""

import threading
import time
from typing import List, Dict, Optional, Callable
from ..models import ParsedPacket, AnomalyAlert, TrafficStatistics
from .rules import (
    BaseDetectionRule,
    SYNFloodRule,
    PortScanRule,
    DNSTunnelingRule,
    UDPFloodRule,
    TCPAnomalyRule,
    LandAttackRule
)


class AnomalyDetectionEngine:
    """
    Stateful anomaly detection engine analyzing live packets or PCAP playback.
    Evaluates rule sets against sliding time windows.
    """

    def __init__(
        self,
        alert_callback: Optional[Callable[[AnomalyAlert], None]] = None,
        syn_flood_threshold: int = 25,
        port_scan_threshold: int = 7,
        dns_entropy_threshold: float = 3.6
    ):
        self.alert_callback = alert_callback
        self.rules: List[BaseDetectionRule] = [
            SYNFloodRule(window_seconds=5.0, threshold_count=syn_flood_threshold),
            PortScanRule(window_seconds=10.0, port_threshold=port_scan_threshold),
            DNSTunnelingRule(entropy_threshold=dns_entropy_threshold),
            UDPFloodRule(window_seconds=3.0, threshold_count=35),
            TCPAnomalyRule(),
            LandAttackRule()
        ]

        self.alerts: List[AnomalyAlert] = []
        self.alert_by_id: Dict[str, AnomalyAlert] = {}
        self.stats = TrafficStatistics()
        self._lock = threading.Lock()
        self._packets_processed = 0
        self._last_cleanup_time = time.time()

    def add_rule(self, rule: BaseDetectionRule):
        """Register a custom detection rule."""
        with self._lock:
            self.rules.append(rule)

    def process_packet(self, packet: ParsedPacket) -> List[AnomalyAlert]:
        """
        Evaluate a packet against all detection rules and update statistics.
        Returns any new AnomalyAlert objects triggered by this packet.
        """
        with self._lock:
            self._packets_processed += 1
            now = packet.timestamp

            # Periodic cleanup of sliding window state every 50 packets or 5 seconds
            if self._packets_processed % 50 == 0 or (now - self._last_cleanup_time) > 5.0:
                self._cleanup_rules(now)
                self._last_cleanup_time = now

            new_alerts: List[AnomalyAlert] = []

            for rule in self.rules:
                try:
                    alert = rule.evaluate(packet)
                    if alert:
                        new_alerts.append(alert)
                        self.alerts.append(alert)
                        self.alert_by_id[alert.alert_id] = alert

                        # Tag packet as anomaly
                        packet.is_anomaly = True
                        packet.alert_ids.append(alert.alert_id)

                        if self.alert_callback:
                            try:
                                self.alert_callback(alert)
                            except Exception:
                                pass
                except Exception as err:
                    # Guard against single rule evaluation errors
                    pass

            # Update traffic statistics
            self.stats.update(packet)
            return new_alerts

    def _cleanup_rules(self, current_time: float):
        """Trigger sliding window cleanup across all active rules."""
        for rule in self.rules:
            try:
                rule.cleanup_old_records(current_time)
            except Exception:
                pass

    def get_alerts(self, limit: Optional[int] = None) -> List[Dict]:
        """Return list of serialized alerts, newest first."""
        with self._lock:
            alerts_copy = [a.to_dict() for a in reversed(self.alerts)]
            if limit:
                return alerts_copy[:limit]
            return alerts_copy

    def get_alert_by_id(self, alert_id: str) -> Optional[Dict]:
        with self._lock:
            alert = self.alert_by_id.get(alert_id)
            return alert.to_dict() if alert else None

    def get_statistics(self) -> Dict:
        with self._lock:
            return self.stats.to_dict()

    def reset(self):
        """Reset all engine state, alerts, and counters."""
        with self._lock:
            self.alerts.clear()
            self.alert_by_id.clear()
            self.stats = TrafficStatistics()
            self._packets_processed = 0
            self._last_cleanup_time = time.time()
            for rule in self.rules:
                rule.alerts_generated = 0
                rule.cleanup_old_records(time.time() + 999999)
