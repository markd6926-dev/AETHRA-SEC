"""Live traffic analysis: flow tracking, rolling statistics and top-talkers.

The analyser is the layer between raw packets and everything that reasons about
them. It keeps bounded, time-windowed state so a capture can run for hours
without growing without limit, and exposes a snapshot the dashboard and the
correlation engine both read.
"""
from __future__ import annotations

import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Deque, Dict, List, Optional, Tuple

from ...core.constants import PROTOCOLS
from ...utils.concurrency import Counter, SlidingWindow


@dataclass
class FlowRecord:
    src_ip: str
    dst_ip: str
    src_port: Optional[int]
    dst_port: Optional[int]
    protocol: str
    first_seen: datetime
    last_seen: datetime
    packet_count: int = 0
    byte_count: int = 0
    syn_count: int = 0
    ack_count: int = 0
    rst_count: int = 0
    fin_count: int = 0
    is_suspicious: bool = False
    suspicion_reason: str = ""

    @property
    def key(self) -> Tuple:
        return (self.src_ip, self.dst_ip, self.src_port, self.dst_port, self.protocol)

    @property
    def duration_ms(self) -> float:
        return max(0.0, (self.last_seen - self.first_seen).total_seconds() * 1000)

    @property
    def state(self) -> str:
        """Best-effort connection state from observed flags."""
        if self.rst_count:
            return "RESET"
        if self.fin_count:
            return "CLOSED"
        if self.syn_count and not self.ack_count:
            return "SYN_SENT"     # half-open: the shape a SYN flood produces
        if self.ack_count:
            return "ESTABLISHED"
        return "STATELESS"

    def to_row(self) -> Dict[str, Any]:
        return {
            "src_ip": self.src_ip, "dst_ip": self.dst_ip,
            "src_port": self.src_port, "dst_port": self.dst_port,
            "protocol": self.protocol,
            "first_seen": self.first_seen, "last_seen": self.last_seen,
            "packet_count": self.packet_count, "byte_count": self.byte_count,
            "duration_ms": round(self.duration_ms, 2),
            "state": self.state, "is_suspicious": self.is_suspicious,
        }


@dataclass
class TrafficSnapshot:
    """Everything the dashboard needs about the current second of traffic."""

    ts: datetime = field(default_factory=datetime.now)
    packets: int = 0
    bytes: int = 0
    pps: float = 0.0
    bps: float = 0.0
    unique_src: int = 0
    unique_dst: int = 0
    protocol_counts: Dict[str, int] = field(default_factory=dict)
    tcp_packets: int = 0
    udp_packets: int = 0
    icmp_packets: int = 0
    other_packets: int = 0
    active_flows: int = 0
    top_talkers: List[Tuple[str, int]] = field(default_factory=list)
    top_destinations: List[Tuple[str, int]] = field(default_factory=list)

    def as_stat_row(self) -> Dict[str, Any]:
        return {
            "bucket_ts": self.ts, "protocol": "ALL",
            "packets": self.packets, "bytes": self.bytes,
            "pps": round(self.pps, 2), "bps": round(self.bps, 2),
            "unique_src": self.unique_src, "unique_dst": self.unique_dst,
            "tcp_packets": self.tcp_packets, "udp_packets": self.udp_packets,
            "icmp_packets": self.icmp_packets, "other_packets": self.other_packets,
        }


class TrafficAnalyzer:
    """Aggregates packets into flows, rates and rolling distributions.

    Thread-safe: :meth:`observe` is called from the capture thread while
    :meth:`snapshot` is called from the UI and correlation threads.
    """

    def __init__(self, *, flow_timeout: float = 120.0, window_seconds: float = 60.0,
                 max_flows: int = 20_000, baseline_seconds: float = 300.0):
        self.flow_timeout = flow_timeout
        self.window_seconds = window_seconds
        self.max_flows = max_flows

        self._lock = threading.RLock()
        self._flows: Dict[Tuple, FlowRecord] = {}
        self._rate_window: Deque[Tuple[float, int]] = deque(maxlen=100_000)
        self._src_counter = Counter()
        self._dst_counter = Counter()
        self._protocol_counter = Counter()
        self._port_counter = Counter()
        self._recent = SlidingWindow(window_seconds)
        self._baseline: Deque[float] = deque(maxlen=int(baseline_seconds))
        self._last_bucket = int(time.time())
        self._bucket_packets = 0
        self._bucket_bytes = 0
        self._bucket_proto = defaultdict(int)

        self.total_packets = 0
        self.total_bytes = 0
        self.started_at = time.time()

    # ------------------------------------------------------------ observe --
    def observe(self, packet: Dict[str, Any]) -> Optional[FlowRecord]:
        now = time.time()
        length = int(packet.get("length") or 0)
        protocol = (packet.get("protocol") or "OTHER").upper()

        with self._lock:
            self.total_packets += 1
            self.total_bytes += length
            self._rate_window.append((now, length))
            self._recent.add(packet, ts=now)

            src = packet.get("src_ip") or ""
            dst = packet.get("dst_ip") or ""
            if src:
                self._src_counter.incr(src)
            if dst:
                self._dst_counter.incr(dst)
            self._protocol_counter.incr(protocol)
            if packet.get("dst_port"):
                self._port_counter.incr(int(packet["dst_port"]))

            self._bucket_packets += 1
            self._bucket_bytes += length
            self._bucket_proto[protocol] += 1

            flow = self._track_flow(packet, protocol, length)
            self._expire_flows(now)
            return flow

    def _track_flow(self, packet: Dict[str, Any], protocol: str,
                    length: int) -> Optional[FlowRecord]:
        src, dst = packet.get("src_ip"), packet.get("dst_ip")
        if not src or not dst:
            return None
        ts = packet.get("ts") or datetime.now()
        if not isinstance(ts, datetime):
            ts = datetime.now()

        key = (src, dst, packet.get("src_port"), packet.get("dst_port"), protocol)
        flow = self._flows.get(key)
        if flow is None:
            if len(self._flows) >= self.max_flows:
                self._evict_oldest_flow()
            flow = FlowRecord(
                src_ip=src, dst_ip=dst,
                src_port=packet.get("src_port"), dst_port=packet.get("dst_port"),
                protocol=protocol, first_seen=ts, last_seen=ts)
            self._flows[key] = flow

        flow.last_seen = ts
        flow.packet_count += 1
        flow.byte_count += length

        flags = (packet.get("tcp_flags") or "").upper()
        if "SYN" in flags and "ACK" not in flags:
            flow.syn_count += 1
        if "ACK" in flags:
            flow.ack_count += 1
        if "RST" in flags:
            flow.rst_count += 1
        if "FIN" in flags:
            flow.fin_count += 1

        # A conversation that only ever sends SYNs is not a conversation.
        if flow.syn_count >= 5 and flow.ack_count == 0:
            flow.is_suspicious = True
            flow.suspicion_reason = "Repeated SYN with no completed handshake"
        elif flow.byte_count > 50_000_000:
            flow.is_suspicious = True
            flow.suspicion_reason = "Unusually large data transfer"

        return flow

    def _evict_oldest_flow(self) -> None:
        if not self._flows:
            return
        oldest = min(self._flows.items(), key=lambda kv: kv[1].last_seen)
        self._flows.pop(oldest[0], None)

    def _expire_flows(self, now: float) -> None:
        if len(self._flows) < 200:
            return
        cutoff = datetime.now() - timedelta(seconds=self.flow_timeout)
        stale = [k for k, f in self._flows.items() if f.last_seen < cutoff]
        for key in stale:
            self._flows.pop(key, None)

    # ----------------------------------------------------------- reading --
    def snapshot(self) -> TrafficSnapshot:
        with self._lock:
            now = time.time()
            cutoff = now - self.window_seconds
            while self._rate_window and self._rate_window[0][0] < cutoff:
                self._rate_window.popleft()

            packets = len(self._rate_window)
            byte_total = sum(size for _, size in self._rate_window)
            span = self.window_seconds
            if self._rate_window:
                span = max(1.0, self._rate_window[-1][0] - self._rate_window[0][0])

            recent = self._recent.items()
            protocol_counts: Dict[str, int] = defaultdict(int)
            unique_src, unique_dst = set(), set()
            tcp = udp = icmp = other = 0
            for item in recent:
                proto = (item.get("protocol") or "OTHER").upper()
                protocol_counts[proto] += 1
                if item.get("src_ip"):
                    unique_src.add(item["src_ip"])
                if item.get("dst_ip"):
                    unique_dst.add(item["dst_ip"])
                if proto in ("TCP", "HTTP", "HTTPS", "SSH", "FTP", "SMTP",
                             "SMB", "RDP", "TLS", "TELNET", "LDAP"):
                    tcp += 1
                elif proto in ("UDP", "DNS", "DHCP", "NTP", "SNMP", "MQTT"):
                    udp += 1
                elif proto == "ICMP":
                    icmp += 1
                else:
                    other += 1

            return TrafficSnapshot(
                ts=datetime.now(),
                packets=packets,
                bytes=byte_total,
                pps=round(packets / span, 2),
                bps=round((byte_total * 8) / span, 2),
                unique_src=len(unique_src),
                unique_dst=len(unique_dst),
                protocol_counts=dict(protocol_counts),
                tcp_packets=tcp, udp_packets=udp,
                icmp_packets=icmp, other_packets=other,
                active_flows=len(self._flows),
                top_talkers=self._src_counter.top(10),
                top_destinations=self._dst_counter.top(10),
            )

    def rollup(self) -> Optional[Dict[str, Any]]:
        """Emit a one-second bucket when the clock ticks over, else ``None``."""
        with self._lock:
            current = int(time.time())
            if current == self._last_bucket:
                return None
            elapsed = max(1, current - self._last_bucket)
            packets = self._bucket_packets
            byte_total = self._bucket_bytes
            proto = dict(self._bucket_proto)

            self._last_bucket = current
            self._bucket_packets = 0
            self._bucket_bytes = 0
            self._bucket_proto = defaultdict(int)

            pps = packets / elapsed
            self._baseline.append(pps)

            tcp = sum(v for k, v in proto.items() if k in (
                "TCP", "HTTP", "HTTPS", "SSH", "FTP", "SMTP", "SMB", "RDP",
                "TLS", "TELNET", "LDAP"))
            udp = sum(v for k, v in proto.items() if k in (
                "UDP", "DNS", "DHCP", "NTP", "SNMP", "MQTT"))
            icmp = proto.get("ICMP", 0)
            return {
                "bucket_ts": datetime.now(),
                "protocol": "ALL",
                "packets": packets,
                "bytes": byte_total,
                "pps": round(pps, 2),
                "bps": round((byte_total * 8) / elapsed, 2),
                "unique_src": self._src_counter.total() and len(self._src_counter.snapshot()),
                "unique_dst": len(self._dst_counter.snapshot()),
                "tcp_packets": tcp,
                "udp_packets": udp,
                "icmp_packets": icmp,
                "other_packets": max(0, packets - tcp - udp - icmp),
            }

    def baseline_pps(self) -> float:
        with self._lock:
            if len(self._baseline) < 10:
                return 0.0
            ordered = sorted(self._baseline)
            return ordered[len(ordered) // 2]        # median resists spikes

    def current_pps(self) -> float:
        return self.snapshot().pps

    def spike_ratio(self) -> float:
        baseline = self.baseline_pps()
        if baseline <= 0:
            return 0.0
        return self.current_pps() / baseline

    def protocol_distribution(self, limit: int = 12) -> List[Tuple[str, int]]:
        counts = self._protocol_counter.top(limit)
        return counts or [(p, 0) for p in PROTOCOLS[:4]]

    def top_talkers(self, limit: int = 10) -> List[Tuple[str, int]]:
        return self._src_counter.top(limit)

    def top_destinations(self, limit: int = 10) -> List[Tuple[str, int]]:
        return self._dst_counter.top(limit)

    def top_ports(self, limit: int = 10) -> List[Tuple[int, int]]:
        return self._port_counter.top(limit)

    def flows(self, *, limit: int = 200, suspicious_only: bool = False) -> List[FlowRecord]:
        with self._lock:
            values = list(self._flows.values())
        if suspicious_only:
            values = [f for f in values if f.is_suspicious]
        values.sort(key=lambda f: f.byte_count, reverse=True)
        return values[:limit]

    def flow_rows(self, limit: int = 200) -> List[Dict[str, Any]]:
        return [f.to_row() for f in self.flows(limit=limit)]

    def uptime(self) -> float:
        return time.time() - self.started_at

    def stats(self) -> Dict[str, Any]:
        snapshot = self.snapshot()
        return {
            "total_packets": self.total_packets,
            "total_bytes": self.total_bytes,
            "pps": snapshot.pps,
            "bps": snapshot.bps,
            "active_flows": snapshot.active_flows,
            "baseline_pps": round(self.baseline_pps(), 2),
            "spike_ratio": round(self.spike_ratio(), 2),
            "uptime": round(self.uptime(), 1),
        }

    def reset(self) -> None:
        with self._lock:
            self._flows.clear()
            self._rate_window.clear()
            self._src_counter.clear()
            self._dst_counter.clear()
            self._protocol_counter.clear()
            self._port_counter.clear()
            self._recent.clear()
            self._baseline.clear()
            self.total_packets = 0
            self.total_bytes = 0
            self.started_at = time.time()
