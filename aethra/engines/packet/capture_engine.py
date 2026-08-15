"""The live network monitoring engine.

Owns the capture thread, the analyser and the persistence buffer. Packets are
never written to the database one at a time -- at even modest rates that would
serialise the whole application on disk I/O -- they are batched, and the batch
size is configurable.

Threading model::

    capture thread   -> reads source, updates analyser, fills ring + buffer,
                        publishes CAPTURE_PACKET (rate limited)
    stats thread     -> once per second: rollup, persist, publish CAPTURE_STATS
    UI thread        -> drains the event queue, reads the ring buffer

Nothing else touches the ring buffer without the lock.
"""
from __future__ import annotations

import logging
import threading
import time
from collections import deque
from datetime import datetime
from typing import Any, Callable, Deque, Dict, List, Optional

from ...core.config import AppConfig, get_config
from ...core.constants import (
    MAX_LIVE_PACKET_ROWS,
    ServiceState,
    SourceMode,
    Topic,
)
from ...core.event_bus import EventBus, get_bus
from ...core.exceptions import AethraError, CaptureError, PrivilegeError
from ...core.service import BackgroundService
from ...database.repositories import RepositoryBundle
from ...utils.concurrency import RateLimiter
from .analyzer import TrafficAnalyzer, TrafficSnapshot
from .pyshark_adapter import BasePacketSource, SimulatedSource, build_source

log = logging.getLogger(__name__)

PacketHook = Callable[[Dict[str, Any]], None]


class CaptureEngine(BackgroundService):
    """Continuous packet capture with live analysis and batched persistence."""

    display_name = "Traffic Monitor"
    interval = 1.0            # the stats cycle; capture runs on its own thread

    def __init__(self, repos: RepositoryBundle, *, cfg: Optional[AppConfig] = None,
                 bus: Optional[EventBus] = None,
                 source: Optional[BasePacketSource] = None):
        super().__init__("capture", bus=bus or get_bus())
        self.repos = repos
        self.cfg = cfg or get_config()
        self._source = source
        self.analyzer = TrafficAnalyzer(
            baseline_seconds=self.cfg.monitoring.baseline_window_seconds)

        self._ring: Deque[Dict[str, Any]] = deque(
            maxlen=max(200, self.cfg.integrations.capture_ring_size))
        self._ring_lock = threading.RLock()
        self._pending: List[Dict[str, Any]] = []
        self._pending_lock = threading.Lock()

        self._capture_thread: Optional[threading.Thread] = None
        self._publish_limiter = RateLimiter(rate=60, burst=120)
        self._hooks: List[PacketHook] = []

        self.capture_id: Optional[int] = None
        self.user_id: Optional[int] = None
        self.interface = ""
        self.bpf_filter = ""
        self.persist = True
        self.dropped = 0
        self.batch_size = max(10, self.cfg.integrations.capture_persist_every)
        #: Why live capture was abandoned, when it was. Surfaced in the UI so
        #: a simulated badge always has a reason behind it.
        self.last_source_error = ""

    def _open_source(self) -> None:
        """Open the packet source, degrading to simulation if the live one fails.

        ``build_source`` can only test what is knowable up front -- pyshark
        imported, tshark on PATH, capture privileges held. Opening the
        interface is where the rest surfaces: an adapter that disappeared, a
        driver that refuses, or PyShark failing against a Python it does not
        support yet. Those arrived as a dead Live Traffic view, because a
        failure here aborted the whole service.

        Every other subsystem in the platform falls back to simulation and
        badges itself; capture was the exception only because this path was
        not covered. The fallback is still refused when the operator asked for
        real capture explicitly, or disabled simulated mode -- silently
        substituting generated packets for a lab exercise that requires real
        ones would be far worse than failing.
        """
        try:
            self.source.open(self.interface, self.bpf_filter)
            return
        except (CaptureError, PrivilegeError) as exc:
            mode = (self.cfg.integrations.capture_mode or "auto").lower()
            if mode == "real" or not self.cfg.security.allow_simulated_mode:
                raise
            if self.source.source_mode == SourceMode.SIMULATED:
                raise          # already simulating; nothing left to fall back to

            log.warning("Live capture could not open (%s) -- falling back to "
                        "simulation", getattr(exc, "message", exc))
            self.last_source_error = str(getattr(exc, "message", exc))

        self._source = SimulatedSource(self.cfg)
        self._source.open(self.interface, self.bpf_filter)
        self.bus.publish(Topic.SERVICE_STATE, {
            "service": self.name,
            "display_name": self.display_name,
            "state": str(ServiceState.RUNNING),
            "error": f"Live capture unavailable: {self.last_source_error}",
        }, source=self.name)

    # ------------------------------------------------------------- source --
    @property
    def source(self) -> BasePacketSource:
        if self._source is None:
            self._source = build_source(self.cfg)
        return self._source

    @property
    def source_mode(self) -> SourceMode:
        return self.source.source_mode

    @property
    def unavailable_reason(self) -> str:
        """Why capture cannot run, or "" when it can.

        Non-empty means tshark is missing and simulation is switched off, so
        there is no source to read at all.
        """
        try:
            self.source
            return ""
        except AethraError as exc:
            return exc.message
        except Exception as exc:                 # pragma: no cover - defensive
            return str(exc)

    @property
    def is_simulated(self) -> bool:
        """Whether packets would be generated rather than captured.

        A status question, so it answers rather than raising. A source that
        cannot be built is unavailable rather than simulated -- see
        :attr:`unavailable_reason`.
        """
        try:
            return self.source_mode == SourceMode.SIMULATED
        except Exception:
            return False

    def availability(self) -> Dict[str, Any]:
        """Describe the capture source without ever raising.

        Building the source raises when tshark is missing and simulation is
        disallowed. This method is what the health monitor calls, so it must
        report that state rather than propagate it.
        """
        info = BasePacketSource.availability()
        try:
            info["mode"] = str(self.source_mode)
        except Exception as exc:
            info["mode"] = "UNAVAILABLE"
            info["error"] = getattr(exc, "message", str(exc))
        if self.last_source_error:
            info["fallback_reason"] = self.last_source_error
        return info

    def add_hook(self, hook: PacketHook) -> None:
        """Register a per-packet callback (used by the heuristic detectors).

        Hooks run on the capture thread and must be fast and exception-safe;
        anything slow belongs on its own thread behind the event bus.
        """
        self._hooks.append(hook)

    # ---------------------------------------------------------- lifecycle --
    def configure(self, *, interface: str = "", bpf_filter: str = "",
                  user_id: Optional[int] = None, persist: bool = True) -> None:
        self.interface = interface
        self.bpf_filter = bpf_filter
        self.user_id = user_id
        self.persist = persist

    def on_start(self) -> None:
        self._open_source()
        self.interface = self.source.interface
        self.bpf_filter = self.source.bpf_filter
        self.analyzer.reset()
        self.dropped = 0

        self.capture_id = self.repos.captures.open(
            user_id=self.user_id, interface=self.interface,
            bpf_filter=self.bpf_filter, source_mode=self.source_mode)

        self._capture_thread = threading.Thread(
            target=self._capture_loop, name="aethra-capture-reader", daemon=True)
        self._capture_thread.start()

        self.repos.logs.write(
            level="INFO", category="CAPTURE", source="capture_engine",
            user_id=self.user_id,
            message=f"Packet capture started on {self.interface}"
                    f"{' (simulated)' if self.is_simulated else ''}",
            details={"filter": self.bpf_filter, "mode": str(self.source_mode)})

        self.bus.publish(Topic.CAPTURE_STARTED, {
            "capture_id": self.capture_id,
            "interface": self.interface,
            "filter": self.bpf_filter,
            "source_mode": str(self.source_mode),
        }, source="capture")

    def on_stop(self) -> None:
        try:
            self.source.close()
        except Exception:
            pass
        if self._capture_thread and self._capture_thread.is_alive():
            self._capture_thread.join(timeout=3.0)
        self._capture_thread = None

        self._flush(force=True)

        if self.capture_id:
            self.repos.captures.close(
                self.capture_id,
                packets=self.analyzer.total_packets,
                bytes_total=self.analyzer.total_bytes,
                dropped=self.dropped)
            self.repos.logs.write(
                level="INFO", category="CAPTURE", source="capture_engine",
                user_id=self.user_id,
                message=(f"Packet capture stopped: {self.analyzer.total_packets} "
                         f"packets, {self.analyzer.total_bytes} bytes"))
            self.bus.publish(Topic.CAPTURE_STOPPED, {
                "capture_id": self.capture_id,
                "packets": self.analyzer.total_packets,
                "bytes": self.analyzer.total_bytes,
            }, source="capture")
        self.capture_id = None

    # ------------------------------------------------------ capture loop --
    def _capture_loop(self) -> None:
        try:
            for packet in self.source.packets():
                if self._stop.is_set():
                    break
                if self._pause.is_set():
                    # Paused means "stop showing me", not "stop monitoring".
                    # Counting, persistence and the detectors all carry on;
                    # only the live view stops moving. Skipping the rest of
                    # _handle used to drop paused packets from the database and
                    # hide them from the heuristics, so pausing the view left
                    # the packet counter describing rows that were never
                    # written and quietly disabled detection while it lasted.
                    self._handle(packet, display=False)
                    continue
                self._handle(packet)
        except CaptureError as exc:
            if not self._stop.is_set():
                log.error("Capture loop failed: %s", exc)
                self._set_state(ServiceState.ERROR, exc.message)
                self.repos.logs.write(
                    level="ERROR", category="CAPTURE", source="capture_engine",
                    message=f"Capture failed: {exc.message}")
        except Exception as exc:               # pragma: no cover - defensive
            if not self._stop.is_set():
                log.exception("Capture loop crashed")
                self._set_state(ServiceState.ERROR, str(exc))

    def _handle(self, packet: Dict[str, Any], *, display: bool = True) -> None:
        """Process one packet. ``display=False`` while the view is paused.

        Everything that makes the packet *count* -- the analyser, the
        detectors, the database -- runs either way. Only the two steps that
        move the live view are skipped, because those are what pause is for.
        """
        packet.setdefault("ts", datetime.now())
        packet["capture_id"] = self.capture_id

        self.analyzer.observe(packet)

        if display:
            with self._ring_lock:
                self._ring.append(packet)

        for hook in self._hooks:
            try:
                hook(packet)
            except Exception:
                log.exception("Packet hook failed")

        if self.persist:
            with self._pending_lock:
                self._pending.append(_persist_row(packet))
                should_flush = len(self._pending) >= self.batch_size
            if should_flush:
                self._flush()

        # Publishing every packet would swamp the UI queue at high rates. The
        # limiter keeps the live view responsive; the ring buffer still holds
        # everything for the table to read.
        if display and self._publish_limiter.allow():
            self.bus.publish(Topic.CAPTURE_PACKET, packet, source="capture")

    def _flush(self, force: bool = False) -> int:
        with self._pending_lock:
            if not self._pending or (not force and len(self._pending) < self.batch_size):
                return 0
            batch, self._pending = self._pending, []
        try:
            return self.repos.packets.bulk_insert(batch)
        except Exception as exc:
            self.dropped += len(batch)
            log.error("Failed to persist %d packets: %s", len(batch), exc)
            return 0

    # -------------------------------------------------------- stats cycle --
    def run_cycle(self) -> None:
        rollup = self.analyzer.rollup()
        if rollup and self.persist and self.capture_id:
            try:
                self.repos.traffic.record(self.capture_id, rollup)
            except Exception as exc:
                log.debug("Traffic stat write failed: %s", exc)

        snapshot = self.analyzer.snapshot()
        self.bus.publish(Topic.CAPTURE_STATS, {
            "capture_id": self.capture_id,
            "pps": snapshot.pps,
            "bps": snapshot.bps,
            "packets": self.analyzer.total_packets,
            "bytes": self.analyzer.total_bytes,
            "unique_src": snapshot.unique_src,
            "unique_dst": snapshot.unique_dst,
            "active_flows": snapshot.active_flows,
            "protocol_counts": snapshot.protocol_counts,
            "top_talkers": snapshot.top_talkers,
            "baseline_pps": self.analyzer.baseline_pps(),
            "spike_ratio": self.analyzer.spike_ratio(),
            "source_mode": str(self.source_mode),
        }, source="capture")

        # Persist flow summaries periodically rather than per packet.
        if self.persist and self.capture_id and self.cycles % 30 == 0:
            self._persist_flows()

        if self.cycles % 10 == 0:
            self._flush(force=True)
            if self.capture_id:
                try:
                    self.repos.captures.update_counters(
                        self.capture_id, self.analyzer.total_packets,
                        self.analyzer.total_bytes)
                except Exception:
                    pass

    def _persist_flows(self) -> None:
        try:
            for flow in self.analyzer.flows(limit=150):
                self.repos.flows.upsert(self.capture_id, flow.to_row())
        except Exception as exc:
            log.debug("Flow persistence failed: %s", exc)

    # ------------------------------------------------------------ reading --
    def recent_packets(self, limit: int = MAX_LIVE_PACKET_ROWS, *,
                       protocol: str = "", src_ip: str = "", dst_ip: str = "",
                       port: Optional[int] = None,
                       text: str = "") -> List[Dict[str, Any]]:
        """Read from the in-memory ring buffer with optional live filtering."""
        with self._ring_lock:
            packets = list(self._ring)

        if protocol:
            wanted = protocol.upper()
            packets = [p for p in packets if (p.get("protocol") or "").upper() == wanted]
        if src_ip:
            packets = [p for p in packets if p.get("src_ip") == src_ip]
        if dst_ip:
            packets = [p for p in packets if p.get("dst_ip") == dst_ip]
        if port:
            packets = [p for p in packets
                       if p.get("src_port") == port or p.get("dst_port") == port]
        if text:
            needle = text.lower().strip()
            packets = [p for p in packets if needle in str(p.get("info", "")).lower()
                       or needle in str(p.get("src_ip", ""))
                       or needle in str(p.get("dst_ip", ""))]
        return packets[-limit:]

    def snapshot(self) -> TrafficSnapshot:
        return self.analyzer.snapshot()

    def clear_buffer(self) -> None:
        with self._ring_lock:
            self._ring.clear()

    def status(self) -> Dict[str, Any]:
        base = super().status()
        base.update({
            "capture_id": self.capture_id,
            "interface": self.interface,
            "filter": self.bpf_filter,
            "source_mode": str(self.source_mode),
            "simulated": self.is_simulated,
            "packets": self.analyzer.total_packets,
            "bytes": self.analyzer.total_bytes,
            "dropped": self.dropped,
            "buffered": len(self._ring),
            **self.analyzer.stats(),
        })
        return base


def _persist_row(packet: Dict[str, Any]) -> Dict[str, Any]:
    """Trim a live packet down to the columns the ``packets`` table holds."""
    return {
        "capture_id": packet.get("capture_id"),
        "ts": packet.get("ts"),
        "frame_number": packet.get("frame_number"),
        "src_ip": (packet.get("src_ip") or "")[:45],
        "dst_ip": (packet.get("dst_ip") or "")[:45],
        "src_port": packet.get("src_port"),
        "dst_port": packet.get("dst_port"),
        "protocol": (packet.get("protocol") or "")[:16],
        "highest_layer": (packet.get("highest_layer") or "")[:24],
        "length": int(packet.get("length") or 0),
        "ttl": packet.get("ttl"),
        "tcp_flags": (packet.get("tcp_flags") or "")[:32],
        "src_mac": (packet.get("src_mac") or "")[:17],
        "dst_mac": (packet.get("dst_mac") or "")[:17],
        "info": (packet.get("info") or "")[:255],
        "is_flagged": bool(packet.get("is_flagged")),
        "flag_reason": (packet.get("flag_reason") or "")[:128],
    }
