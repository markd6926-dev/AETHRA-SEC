"""Built-in heuristic detectors.

Snort is signature-based: it catches what somebody has already written a rule
for. These detectors are behavioural -- they watch rates, ratios and fan-out in
the live packet stream and fire when the *shape* of the traffic is wrong,
whether or not a signature exists.

Running both gives AETHRA-SEC two independent opinions, which is what makes the
correlation engine's "confirmed by N subsystems" confidence meaningful. It also
means intrusion detection still works in a lab where Snort was never installed.

Every detector is fed one packet at a time from the capture thread, so each
:meth:`inspect` must be cheap and must never raise.
"""
from __future__ import annotations

import logging
import time
from abc import ABC, abstractmethod
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Deque, Dict, List, Optional, Set, Tuple

from ...core.config import AppConfig, get_config
from ...core.constants import AttackCategory, Severity, SourceMode
from ...utils.concurrency import SlidingWindow, Throttle
from ...utils.netutils import is_internal

log = logging.getLogger(__name__)

AUTH_PORTS = {21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 110: "POP3",
              143: "IMAP", 389: "LDAP", 445: "SMB", 1433: "MSSQL",
              3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC"}


@dataclass
class Detection:
    """A heuristic finding, shaped like a Snort alert so both share one path."""

    category: AttackCategory
    signature: str
    severity: Severity
    src_ip: str = ""
    dst_ip: str = ""
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    protocol: str = ""
    classification: str = "Behavioural Detection"
    priority: int = 2
    evidence: Dict[str, Any] = field(default_factory=dict)
    detector: str = ""

    def to_alert(self) -> Dict[str, Any]:
        return {
            "source": "HEURISTIC",
            "source_mode": str(SourceMode.REAL),
            "gid": 9000,
            "sid": _detector_sid(self.detector),
            "rev": 1,
            "signature": self.signature[:255],
            "classification": self.classification[:128],
            "priority": self.priority,
            "severity": str(self.severity),
            "category": str(self.category),
            "protocol": self.protocol,
            "src_ip": self.src_ip,
            "src_port": self.src_port,
            "dst_ip": self.dst_ip,
            "dst_port": self.dst_port,
            "ts": datetime.now(),
            "raw": f"[AETHRA heuristic:{self.detector}] {self.signature} | "
                   f"{self.evidence}"[:1000],
        }


_DETECTOR_SIDS = {
    "port_scan": 9000001,
    "brute_force": 9000002,
    "syn_flood": 9000003,
    "udp_flood": 9000004,
    "icmp_flood": 9000005,
    "http_flood": 9000006,
    "arp_spoof": 9000007,
    "dns_tunnel": 9000008,
    "exfiltration": 9000009,
    "traffic_spike": 9000010,
    "protocol_anomaly": 9000011,
    "sweep": 9000012,
}


def _detector_sid(name: str) -> int:
    return _DETECTOR_SIDS.get(name, 9000000)


def _is_private(ip: str) -> bool:
    """Inside the monitored network?

    Uses :func:`aethra.utils.netutils.is_internal` rather than Python's
    ``ip_address().is_private``, which also covers the documentation ranges
    (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) that lab exercises use to
    represent *external* attackers.
    """
    return is_internal(ip)


# =========================================================================== #
# Base
# =========================================================================== #
class Detector(ABC):
    name = "detector"
    #: seconds before the same key can fire again
    cooldown = 60.0

    def __init__(self, cfg: Optional[AppConfig] = None):
        self.cfg = cfg or get_config()
        self.thresholds = self.cfg.monitoring
        self._throttle = Throttle(self.cooldown)
        self.fired = 0
        self.enabled = True

    @abstractmethod
    def inspect(self, packet: Dict[str, Any]) -> Optional[Detection]:
        """Examine one packet. Return a Detection when the rule trips."""

    def _fire(self, key: str, detection: Detection) -> Optional[Detection]:
        """Emit at most one detection per key per cooldown period."""
        if not self._throttle.should_fire(key):
            return None
        self.fired += 1
        detection.detector = self.name
        return detection

    def reset(self) -> None:
        self._throttle.reset()


# =========================================================================== #
# Detectors
# =========================================================================== #
class PortScanDetector(Detector):
    """One source touching many distinct ports on one destination."""

    name = "port_scan"
    cooldown = 90.0

    def __init__(self, cfg: Optional[AppConfig] = None):
        super().__init__(cfg)
        self._windows: Dict[Tuple[str, str], SlidingWindow] = {}
        self.window_seconds = self.thresholds.port_scan_window_seconds
        self.threshold = self.thresholds.port_scan_unique_ports

    def inspect(self, packet: Dict[str, Any]) -> Optional[Detection]:
        src, dst = packet.get("src_ip"), packet.get("dst_ip")
        dst_port = packet.get("dst_port")
        if not (src and dst and dst_port):
            return None
        # Only count connection attempts, not established conversations.
        flags = (packet.get("tcp_flags") or "").upper()
        if flags and "SYN" not in flags:
            return None

        key = (src, dst)
        window = self._windows.get(key)
        if window is None:
            window = SlidingWindow(self.window_seconds, maxlen=5000)
            self._windows[key] = window
            if len(self._windows) > 4000:      # bound memory on busy links
                self._windows = dict(list(self._windows.items())[-2000:])
        window.add(int(dst_port))

        unique_ports = window.unique(lambda p: p)
        if unique_ports < self.threshold:
            return None

        return self._fire(f"{src}->{dst}", Detection(
            category=AttackCategory.PORT_SCAN,
            signature=(f"Port scan: {unique_ports} distinct ports probed on {dst} "
                       f"in {self.window_seconds}s"),
            severity=Severity.HIGH if unique_ports >= self.threshold * 4
            else Severity.MEDIUM,
            src_ip=src, dst_ip=dst, dst_port=int(dst_port),
            protocol=packet.get("protocol", "TCP"),
            classification="Detection of a Network Scan",
            priority=2,
            evidence={"unique_ports": unique_ports,
                      "window_seconds": self.window_seconds,
                      "threshold": self.threshold,
                      "internal_source": _is_private(src)},
        ))


class SweepDetector(Detector):
    """One source touching the same port across many distinct hosts."""

    name = "sweep"
    cooldown = 120.0

    def __init__(self, cfg: Optional[AppConfig] = None):
        super().__init__(cfg)
        self._windows: Dict[Tuple[str, Optional[int]], SlidingWindow] = {}
        self.threshold = 12

    def inspect(self, packet: Dict[str, Any]) -> Optional[Detection]:
        src, dst = packet.get("src_ip"), packet.get("dst_ip")
        if not (src and dst):
            return None
        port = packet.get("dst_port")
        protocol = (packet.get("protocol") or "").upper()
        if protocol not in ("TCP", "ICMP", "ARP") and not port:
            return None

        key = (src, port)
        window = self._windows.get(key)
        if window is None:
            window = SlidingWindow(30.0, maxlen=5000)
            self._windows[key] = window
            if len(self._windows) > 3000:
                self._windows = dict(list(self._windows.items())[-1500:])
        window.add(dst)

        unique_hosts = window.unique(lambda h: h)
        if unique_hosts < self.threshold:
            return None

        label = f"port {port}" if port else protocol
        return self._fire(f"sweep:{src}:{port}", Detection(
            category=AttackCategory.RECONNAISSANCE,
            signature=(f"Network sweep: {src} contacted {unique_hosts} hosts on "
                       f"{label} within 30s"),
            severity=Severity.MEDIUM,
            src_ip=src, dst_port=port, protocol=protocol or "TCP",
            classification="Attempted Information Leak",
            priority=3,
            evidence={"unique_hosts": unique_hosts, "port": port,
                      "internal_source": _is_private(src)},
        ))


class BruteForceDetector(Detector):
    """Repeated connections from one source to an authentication service."""

    name = "brute_force"
    cooldown = 120.0

    def __init__(self, cfg: Optional[AppConfig] = None):
        super().__init__(cfg)
        self._windows: Dict[Tuple[str, str, int], SlidingWindow] = {}
        self.window_seconds = self.thresholds.brute_force_window_seconds
        self.threshold = self.thresholds.brute_force_attempts

    def inspect(self, packet: Dict[str, Any]) -> Optional[Detection]:
        dst_port = packet.get("dst_port")
        src, dst = packet.get("src_ip"), packet.get("dst_ip")
        if not (src and dst and dst_port) or int(dst_port) not in AUTH_PORTS:
            return None

        flags = (packet.get("tcp_flags") or "").upper()
        # New attempts (SYN) and resets (failed/closed) both count; steady
        # PSH/ACK traffic is an established session, not repeated attempts.
        if flags and not ("SYN" in flags or "RST" in flags):
            return None

        key = (src, dst, int(dst_port))
        window = self._windows.get(key)
        if window is None:
            window = SlidingWindow(self.window_seconds, maxlen=10000)
            self._windows[key] = window
            if len(self._windows) > 3000:
                self._windows = dict(list(self._windows.items())[-1500:])
        window.add(time.time())

        attempts = window.count()
        if attempts < self.threshold:
            return None

        service = AUTH_PORTS[int(dst_port)]
        severity = Severity.CRITICAL if attempts >= self.threshold * 8 else \
            Severity.HIGH if attempts >= self.threshold * 3 else Severity.MEDIUM

        return self._fire(f"bf:{src}:{dst}:{dst_port}", Detection(
            category=AttackCategory.BRUTE_FORCE,
            signature=(f"{service} brute force: {attempts} connection attempts "
                       f"from {src} to {dst}:{dst_port} in "
                       f"{self.window_seconds}s"),
            severity=severity,
            src_ip=src, dst_ip=dst, dst_port=int(dst_port),
            protocol=packet.get("protocol", "TCP"),
            classification="Attempted Administrator Privilege Gain",
            priority=1,
            evidence={"attempts": attempts, "service": service,
                      "window_seconds": self.window_seconds,
                      "internal_source": _is_private(src)},
        ))


class SynFloodDetector(Detector):
    """High SYN rate to one destination with few completed handshakes."""

    name = "syn_flood"
    cooldown = 60.0

    def __init__(self, cfg: Optional[AppConfig] = None):
        super().__init__(cfg)
        self._syn: Dict[Tuple[str, Optional[int]], SlidingWindow] = {}
        self._ack: Dict[Tuple[str, Optional[int]], SlidingWindow] = {}
        self._sources: Dict[Tuple[str, Optional[int]], SlidingWindow] = {}
        self.threshold = self.thresholds.syn_flood_pps

    def inspect(self, packet: Dict[str, Any]) -> Optional[Detection]:
        flags = (packet.get("tcp_flags") or "").upper()
        dst = packet.get("dst_ip")
        if not dst or not flags:
            return None
        key = (dst, packet.get("dst_port"))

        if "SYN" in flags and "ACK" not in flags:
            window = self._syn.setdefault(key, SlidingWindow(5.0, maxlen=50000))
            window.add(1)
            sources = self._sources.setdefault(key, SlidingWindow(5.0, maxlen=50000))
            sources.add(packet.get("src_ip", ""))
        elif "ACK" in flags:
            self._ack.setdefault(key, SlidingWindow(5.0, maxlen=50000)).add(1)
            return None
        else:
            return None

        if len(self._syn) > 2000:
            self._syn = dict(list(self._syn.items())[-1000:])
            self._ack = dict(list(self._ack.items())[-1000:])
            self._sources = dict(list(self._sources.items())[-1000:])

        syn_rate = self._syn[key].rate()
        if syn_rate < self.threshold:
            return None

        ack_rate = self._ack.get(key, SlidingWindow(5.0)).rate()
        # A busy but healthy server answers its SYNs. A flooded one does not.
        if ack_rate > syn_rate * 0.4:
            return None

        unique_sources = self._sources[key].unique(lambda s: s)
        spoofed = unique_sources > 50

        return self._fire(f"syn:{dst}:{key[1]}", Detection(
            category=AttackCategory.SYN_FLOOD,
            signature=(f"TCP SYN flood: {syn_rate:.0f} SYN/s to {dst}"
                       f"{':' + str(key[1]) if key[1] else ''} with "
                       f"{ack_rate:.0f} ACK/s"
                       + (f" from {unique_sources} sources (likely spoofed)"
                          if spoofed else "")),
            severity=Severity.CRITICAL if syn_rate > self.threshold * 5
            else Severity.HIGH,
            dst_ip=dst, dst_port=key[1], protocol="TCP",
            src_ip="" if spoofed else packet.get("src_ip", ""),
            classification="Attempted Denial of Service",
            priority=1,
            evidence={"syn_rate": round(syn_rate, 1),
                      "ack_rate": round(ack_rate, 1),
                      "unique_sources": unique_sources,
                      "spoofed": spoofed,
                      "threshold": self.threshold},
        ))


class FloodDetector(Detector):
    """Shared rate detector for UDP, ICMP and HTTP floods."""

    def __init__(self, cfg: Optional[AppConfig] = None, *, protocol: str = "UDP",
                 category: AttackCategory = AttackCategory.UDP_FLOOD,
                 threshold: int = 300, name: str = "udp_flood"):
        self.name = name
        super().__init__(cfg)
        self.protocol = protocol
        self.category = category
        self.threshold = threshold
        self._windows: Dict[str, SlidingWindow] = {}

    def inspect(self, packet: Dict[str, Any]) -> Optional[Detection]:
        protocol = (packet.get("protocol") or "").upper()
        if protocol != self.protocol:
            return None
        dst = packet.get("dst_ip")
        if not dst:
            return None

        window = self._windows.setdefault(dst, SlidingWindow(5.0, maxlen=50000))
        window.add(packet.get("src_ip", ""))
        if len(self._windows) > 2000:
            self._windows = dict(list(self._windows.items())[-1000:])

        rate = window.rate()
        if rate < self.threshold:
            return None

        sources = window.unique(lambda s: s)
        return self._fire(f"{self.name}:{dst}", Detection(
            category=self.category,
            signature=(f"{self.protocol} flood: {rate:.0f} packets/s to {dst} "
                       f"from {sources} source(s)"),
            severity=Severity.HIGH if rate > self.threshold * 3 else Severity.MEDIUM,
            src_ip=packet.get("src_ip", "") if sources == 1 else "",
            dst_ip=dst, dst_port=packet.get("dst_port"),
            protocol=self.protocol,
            classification="Attempted Denial of Service",
            priority=1 if rate > self.threshold * 3 else 2,
            evidence={"rate": round(rate, 1), "threshold": self.threshold,
                      "unique_sources": sources},
        ))


class ArpSpoofDetector(Detector):
    """One IP address claimed by more than one MAC address."""

    name = "arp_spoof"
    cooldown = 300.0

    def __init__(self, cfg: Optional[AppConfig] = None):
        super().__init__(cfg)
        self._bindings: Dict[str, str] = {}
        self._history: Dict[str, Deque[Tuple[float, str]]] = defaultdict(
            lambda: deque(maxlen=10))

    def inspect(self, packet: Dict[str, Any]) -> Optional[Detection]:
        if (packet.get("protocol") or "").upper() != "ARP":
            return None
        ip = packet.get("src_ip")
        mac = packet.get("src_mac")
        if not (ip and mac):
            return None

        known = self._bindings.get(ip)
        self._history[ip].append((time.time(), mac))

        if known is None:
            self._bindings[ip] = mac
            return None
        if known == mac:
            return None

        # A binding change is normal after a reboot or DHCP lease change. A
        # binding that flaps between two MACs within a short window is not.
        recent = [m for ts, m in self._history[ip] if time.time() - ts < 60]
        flapping = len(set(recent)) > 1 and len(recent) >= 3
        self._bindings[ip] = mac

        return self._fire(f"arp:{ip}", Detection(
            category=AttackCategory.ARP_SPOOFING,
            signature=(f"ARP anomaly: {ip} claimed by {mac} but was previously "
                       f"{known}" + (" (binding is flapping)" if flapping else "")),
            severity=Severity.CRITICAL if flapping else Severity.HIGH,
            src_ip=ip, protocol="ARP",
            classification="Attempted Denial of Service",
            priority=1,
            evidence={"previous_mac": known, "new_mac": mac,
                      "flapping": flapping,
                      "observations": len(self._history[ip])},
        ))


class DnsTunnelDetector(Detector):
    """Long or high-entropy DNS labels, or an abnormal query rate."""

    name = "dns_tunnel"
    cooldown = 180.0

    def __init__(self, cfg: Optional[AppConfig] = None):
        super().__init__(cfg)
        self._rates: Dict[str, SlidingWindow] = {}
        self._long_labels: Dict[str, int] = defaultdict(int)
        self.label_threshold = 45
        self.rate_threshold = 60          # queries per minute from one host

    def inspect(self, packet: Dict[str, Any]) -> Optional[Detection]:
        if (packet.get("protocol") or "").upper() != "DNS":
            return None
        src = packet.get("src_ip")
        if not src:
            return None

        window = self._rates.setdefault(src, SlidingWindow(60.0, maxlen=20000))
        window.add(1)
        if len(self._rates) > 1000:
            self._rates = dict(list(self._rates.items())[-500:])

        info = str(packet.get("info") or "")
        longest = 0
        if "query" in info.lower():
            query = info.split()[-1] if info.split() else ""
            for label in query.split("."):
                longest = max(longest, len(label))
            if longest >= self.label_threshold:
                self._long_labels[src] += 1

        query_count = window.count()
        long_count = self._long_labels.get(src, 0)

        if long_count >= 5:
            return self._fire(f"dnstunnel:{src}", Detection(
                category=AttackCategory.DNS_TUNNELING,
                signature=(f"DNS tunneling suspected: {long_count} queries from "
                           f"{src} with labels over {self.label_threshold} "
                           "characters"),
                severity=Severity.HIGH,
                src_ip=src, dst_ip=packet.get("dst_ip", ""), dst_port=53,
                protocol="DNS",
                classification="Misc Attack", priority=1,
                evidence={"long_label_queries": long_count,
                          "longest_label": longest,
                          "queries_per_minute": query_count},
            ))

        if query_count >= self.rate_threshold * 3:
            return self._fire(f"dnsrate:{src}", Detection(
                category=AttackCategory.DNS_TUNNELING,
                signature=(f"Abnormal DNS query rate: {query_count} queries from "
                           f"{src} in 60 seconds"),
                severity=Severity.MEDIUM,
                src_ip=src, dst_port=53, protocol="DNS",
                classification="Misc Activity", priority=2,
                evidence={"queries_per_minute": query_count,
                          "threshold": self.rate_threshold},
            ))
        return None


class ExfiltrationDetector(Detector):
    """Large sustained outbound transfer from an internal host."""

    name = "exfiltration"
    cooldown = 300.0

    def __init__(self, cfg: Optional[AppConfig] = None):
        super().__init__(cfg)
        self._volumes: Dict[Tuple[str, str], SlidingWindow] = {}
        self.byte_threshold = 50_000_000        # 50 MB in 60 seconds

    def inspect(self, packet: Dict[str, Any]) -> Optional[Detection]:
        src, dst = packet.get("src_ip"), packet.get("dst_ip")
        if not (src and dst):
            return None
        # Only outbound: internal source, external destination.
        if not _is_private(src) or _is_private(dst):
            return None

        key = (src, dst)
        window = self._volumes.setdefault(key, SlidingWindow(60.0, maxlen=200000))
        window.add(int(packet.get("length") or 0))
        if len(self._volumes) > 2000:
            self._volumes = dict(list(self._volumes.items())[-1000:])

        total = sum(window.items())
        if total < self.byte_threshold:
            return None

        return self._fire(f"exfil:{src}:{dst}", Detection(
            category=AttackCategory.DATA_EXFILTRATION,
            signature=(f"Large outbound transfer: {total / 1_000_000:.1f} MB from "
                       f"{src} to external host {dst} in 60 seconds"),
            severity=Severity.HIGH,
            src_ip=src, dst_ip=dst, dst_port=packet.get("dst_port"),
            protocol=packet.get("protocol", "TCP"),
            classification="Misc Attack", priority=1,
            evidence={"bytes": total, "megabytes": round(total / 1_000_000, 1),
                      "window_seconds": 60},
        ))


class ProtocolAnomalyDetector(Detector):
    """Invalid TCP flag combinations used by stealth scanners."""

    name = "protocol_anomaly"
    cooldown = 120.0

    INVALID = {
        frozenset(): ("NULL scan", Severity.MEDIUM),
        frozenset({"FIN"}): ("FIN scan", Severity.MEDIUM),
        frozenset({"FIN", "PSH", "URG"}): ("Xmas scan", Severity.MEDIUM),
        frozenset({"SYN", "FIN"}): ("SYN/FIN (invalid combination)", Severity.HIGH),
        frozenset({"SYN", "RST"}): ("SYN/RST (invalid combination)", Severity.HIGH),
        frozenset({"FIN", "RST"}): ("FIN/RST (invalid combination)", Severity.MEDIUM),
    }

    def inspect(self, packet: Dict[str, Any]) -> Optional[Detection]:
        if (packet.get("protocol") or "").upper() not in (
                "TCP", "HTTP", "HTTPS", "SSH", "SMB", "RDP", "FTP", "TELNET"):
            return None
        raw_flags = (packet.get("tcp_flags") or "").strip().upper()
        if not raw_flags:
            return None
        flags = frozenset(f for f in raw_flags.split(",") if f)
        if flags not in self.INVALID:
            return None

        label, severity = self.INVALID[flags]
        src = packet.get("src_ip", "")
        dst = packet.get("dst_ip", "")

        return self._fire(f"anomaly:{src}:{dst}:{raw_flags}", Detection(
            category=AttackCategory.PROTOCOL_ANOMALY,
            signature=f"TCP {label} detected from {src} to {dst}",
            severity=severity,
            src_ip=src, dst_ip=dst, dst_port=packet.get("dst_port"),
            protocol="TCP",
            classification="Detection of a Non-Standard Protocol or Event",
            priority=2,
            evidence={"flags": raw_flags or "(none)", "technique": label},
        ))


class TrafficSpikeDetector(Detector):
    """Overall packet rate far above the rolling baseline."""

    name = "traffic_spike"
    cooldown = 180.0

    def __init__(self, cfg: Optional[AppConfig] = None, analyzer=None):
        super().__init__(cfg)
        self.analyzer = analyzer
        self.multiplier = self.thresholds.traffic_spike_multiplier
        self._checked_at = 0.0

    def inspect(self, packet: Dict[str, Any]) -> Optional[Detection]:
        if self.analyzer is None:
            return None
        now = time.time()
        if now - self._checked_at < 5.0:      # this is a global check, not per packet
            return None
        self._checked_at = now

        baseline = self.analyzer.baseline_pps()
        if baseline < 5:                       # not enough history yet
            return None
        current = self.analyzer.current_pps()
        ratio = current / baseline if baseline else 0.0
        if ratio < self.multiplier:
            return None

        return self._fire("spike", Detection(
            category=AttackCategory.PROTOCOL_ANOMALY,
            signature=(f"Traffic spike: {current:.0f} packets/s against a baseline "
                       f"of {baseline:.0f} ({ratio:.1f}x)"),
            severity=Severity.MEDIUM if ratio < self.multiplier * 2 else Severity.HIGH,
            protocol="ALL",
            classification="Misc Activity", priority=3,
            evidence={"current_pps": round(current, 1),
                      "baseline_pps": round(baseline, 1),
                      "ratio": round(ratio, 2),
                      "multiplier_threshold": self.multiplier},
        ))


# =========================================================================== #
# Coordinator
# =========================================================================== #
class HeuristicEngine:
    """Runs every detector over the packet stream."""

    def __init__(self, cfg: Optional[AppConfig] = None, analyzer=None):
        self.cfg = cfg or get_config()
        thresholds = self.cfg.monitoring
        self.detectors: List[Detector] = [
            PortScanDetector(self.cfg),
            SweepDetector(self.cfg),
            BruteForceDetector(self.cfg),
            SynFloodDetector(self.cfg),
            FloodDetector(self.cfg, protocol="UDP",
                          category=AttackCategory.UDP_FLOOD,
                          threshold=thresholds.udp_flood_pps, name="udp_flood"),
            FloodDetector(self.cfg, protocol="ICMP",
                          category=AttackCategory.ICMP_FLOOD,
                          threshold=thresholds.icmp_flood_pps, name="icmp_flood"),
            FloodDetector(self.cfg, protocol="HTTP",
                          category=AttackCategory.HTTP_FLOOD,
                          threshold=max(1, thresholds.http_flood_rpm // 60),
                          name="http_flood"),
            ArpSpoofDetector(self.cfg),
            DnsTunnelDetector(self.cfg),
            ExfiltrationDetector(self.cfg),
            ProtocolAnomalyDetector(self.cfg),
            TrafficSpikeDetector(self.cfg, analyzer=analyzer),
        ]
        self.total_detections = 0

    def inspect(self, packet: Dict[str, Any]) -> List[Detection]:
        """Run every enabled detector. Never raises."""
        results: List[Detection] = []
        for detector in self.detectors:
            if not detector.enabled:
                continue
            try:
                detection = detector.inspect(packet)
                if detection is not None:
                    results.append(detection)
                    self.total_detections += 1
            except Exception:
                log.exception("Detector %s failed", detector.name)
        return results

    def by_name(self, name: str) -> Optional[Detector]:
        return next((d for d in self.detectors if d.name == name), None)

    def set_enabled(self, name: str, enabled: bool) -> bool:
        detector = self.by_name(name)
        if detector is None:
            return False
        detector.enabled = enabled
        return True

    def stats(self) -> List[Dict[str, Any]]:
        return [{
            "name": d.name,
            "enabled": d.enabled,
            "fired": d.fired,
            "cooldown": d.cooldown,
            "threshold": getattr(d, "threshold", None),
        } for d in self.detectors]

    def reset(self) -> None:
        for detector in self.detectors:
            detector.reset()
        self.total_detections = 0
