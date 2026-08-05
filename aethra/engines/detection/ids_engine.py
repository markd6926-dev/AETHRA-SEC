"""The intrusion detection engine.

Two alert producers converge here:

* Snort, over the alert socket or a tailed log, on a dedicated reader thread.
* The built-in heuristic detectors, driven from the capture engine's packet
  hook so they see the same packets the monitor does.

Both produce the same alert dictionary, are persisted through the same
repository, and are published on the same topic. Everything downstream --
correlation, dashboard, reporting -- therefore treats them identically, while
the ``source`` column still records which subsystem found it.
"""
from __future__ import annotations

import logging
import threading
import time
from datetime import datetime, timedelta
from typing import Any, Callable, Dict, List, Optional

from ...core.config import AppConfig, get_config
from ...core.constants import (
    AttackCategory,
    ServiceState,
    Severity,
    SourceMode,
    Topic,
)
from ...core.event_bus import EventBus, get_bus
from ...core.exceptions import DetectionError, ToolUnavailable
from ...core.service import BackgroundService
from ...database.repositories import RepositoryBundle
from ...utils.concurrency import Counter
from ...utils.netutils import is_internal
from .categorizer import categorise, escalate
from .heuristics import Detection, HeuristicEngine
from .snort_client import BaseSnortClient, build_client, snort_availability

log = logging.getLogger(__name__)

AlertHook = Callable[[Dict[str, Any], int], None]


class IDSEngine(BackgroundService):
    """Consumes Snort alerts and heuristic detections into one alert stream."""

    display_name = "Intrusion Detection"
    interval = 2.0

    def __init__(self, repos: RepositoryBundle, *, cfg: Optional[AppConfig] = None,
                 bus: Optional[EventBus] = None,
                 client: Optional[BaseSnortClient] = None,
                 analyzer=None):
        super().__init__("ids", bus=bus or get_bus())
        self.repos = repos
        self.cfg = cfg or get_config()
        self._client = client
        self._reader: Optional[threading.Thread] = None
        self._hooks: List[AlertHook] = []

        self.heuristics = HeuristicEngine(self.cfg, analyzer=analyzer)
        self.heuristics_enabled = self.cfg.integrations.heuristics_enabled

        self.capture_id: Optional[int] = None
        self.snort_alerts = 0
        self.heuristic_alerts = 0
        self.last_alert: Optional[Dict[str, Any]] = None
        self._category_counter = Counter()
        self._source_counter = Counter()
        self._recent: List[Dict[str, Any]] = []
        self._recent_lock = threading.RLock()
        self._reconnect_at = 0.0

    # ------------------------------------------------------------- client --
    @property
    def client(self) -> BaseSnortClient:
        if self._client is None:
            self._client = build_client(self.cfg)
        return self._client

    @property
    def source_mode(self) -> SourceMode:
        try:
            return self.client.source_mode
        except ToolUnavailable:
            return SourceMode.SIMULATED

    @property
    def is_simulated(self) -> bool:
        return self.source_mode == SourceMode.SIMULATED

    def availability(self) -> Dict[str, Any]:
        info = snort_availability(self.cfg)
        try:
            info.update(self.client.status())
        except ToolUnavailable as exc:
            info["error"] = exc.message
        info["heuristics_enabled"] = self.heuristics_enabled
        info["detectors"] = len(self.heuristics.detectors)
        return info

    def add_hook(self, hook: AlertHook) -> None:
        """Register a callback invoked as ``hook(alert_dict, alert_id)``."""
        self._hooks.append(hook)

    def set_capture(self, capture_id: Optional[int]) -> None:
        self.capture_id = capture_id

    # ---------------------------------------------------------- lifecycle --
    def on_start(self) -> None:
        try:
            self.client.connect()
        except (ToolUnavailable, DetectionError) as exc:
            # A missing Snort must not stop the heuristics from running -- the
            # platform still detects attacks, just without signature matching.
            log.warning("Snort unavailable: %s", getattr(exc, "message", exc))
            self.repos.logs.write(
                level="WARNING", category="IDS", source="ids_engine",
                message=f"Snort alert source unavailable: {getattr(exc, 'message', exc)}",
                details={"heuristics_still_active": self.heuristics_enabled})
            if not self.heuristics_enabled:
                raise
        else:
            self._reader = threading.Thread(
                target=self._read_loop, name="aethra-ids-reader", daemon=True)
            self._reader.start()

        self.bus.publish(Topic.IDS_STATE, {
            "state": str(ServiceState.RUNNING),
            "transport": getattr(self._client, "transport", "none"),
            "source_mode": str(self.source_mode),
            "heuristics": self.heuristics_enabled,
        }, source="ids")

        self.repos.logs.write(
            level="INFO", category="IDS", source="ids_engine",
            message=f"Intrusion detection started "
                    f"({getattr(self._client, 'transport', 'heuristics-only')})")

    def on_stop(self) -> None:
        if self._client is not None:
            try:
                self._client.close()
            except Exception:
                pass
        if self._reader and self._reader.is_alive():
            self._reader.join(timeout=3.0)
        self._reader = None
        self.bus.publish(Topic.IDS_STATE, {
            "state": str(ServiceState.STOPPED)}, source="ids")
        self.repos.logs.write(
            level="INFO", category="IDS", source="ids_engine",
            message=f"Intrusion detection stopped after {self.snort_alerts} Snort "
                    f"and {self.heuristic_alerts} heuristic alerts")

    # --------------------------------------------------------- Snort read --
    def _read_loop(self) -> None:
        while not self._stop.is_set():
            try:
                for alert in self.client.alerts():
                    if self._stop.is_set():
                        break
                    self.snort_alerts += 1
                    self.ingest(alert)
            except DetectionError as exc:
                if self._stop.is_set():
                    break
                log.warning("Snort connection lost: %s", exc.message)
                self._set_state(ServiceState.ERROR, exc.message)
                if not self._reconnect():
                    break
            except Exception as exc:               # pragma: no cover - defensive
                if self._stop.is_set():
                    break
                log.exception("IDS reader crashed")
                self._set_state(ServiceState.ERROR, str(exc))
                if not self._reconnect():
                    break

    def _reconnect(self) -> bool:
        delay = max(2, self.cfg.integrations.snort_reconnect_seconds)
        log.info("Reconnecting to Snort in %ss", delay)
        if self._stop.wait(delay):
            return False
        try:
            self.client.connect()
            self._set_state(ServiceState.RUNNING)
            self.repos.logs.write(
                level="INFO", category="IDS", source="ids_engine",
                message="Reconnected to the Snort alert source")
            return True
        except Exception as exc:
            log.warning("Snort reconnect failed: %s", exc)
            return True      # keep trying; the loop will call us again

    # ---------------------------------------------------- packet hookup --
    def inspect_packet(self, packet: Dict[str, Any]) -> None:
        """Capture-engine hook. Runs the heuristics over one packet."""
        if not self.heuristics_enabled or self._stop.is_set():
            return
        for detection in self.heuristics.inspect(packet):
            self.heuristic_alerts += 1
            self.ingest(detection.to_alert(), detection=detection)

    # --------------------------------------------------------- ingestion --
    def ingest(self, alert: Dict[str, Any],
               detection: Optional[Detection] = None) -> Optional[int]:
        """Normalise, contextualise, persist and publish one alert."""
        try:
            alert = self._enrich(alert, detection)
            alert_id = self.repos.alerts.add(alert)
        except Exception as exc:
            log.error("Failed to record alert: %s", exc)
            return None

        self.last_alert = alert
        self._category_counter.incr(alert.get("category", "UNKNOWN"))
        self._source_counter.incr(alert.get("source", "SNORT"))
        with self._recent_lock:
            self._recent.append({**alert, "id": alert_id})
            if len(self._recent) > 500:
                self._recent = self._recent[-300:]

        self.bus.publish(Topic.ALERT_RAISED, {**alert, "id": alert_id},
                         source="ids")

        for hook in self._hooks:
            try:
                hook(alert, alert_id)
            except Exception:
                log.exception("Alert hook failed")

        severity = Severity.coerce(alert.get("severity"))
        if severity in (Severity.CRITICAL, Severity.HIGH):
            self.repos.logs.write(
                level="WARNING", category="IDS", source=alert.get("source", "IDS"),
                message=f"{severity} alert: {alert.get('signature', '')[:200]}",
                details={"src": alert.get("src_ip"), "dst": alert.get("dst_ip"),
                         "category": alert.get("category")})
        return alert_id

    def _enrich(self, alert: Dict[str, Any],
                detection: Optional[Detection] = None) -> Dict[str, Any]:
        """Fill in category, severity and host linkage before persisting."""
        alert = dict(alert)
        alert.setdefault("ts", datetime.now())
        alert.setdefault("source", "SNORT")
        alert.setdefault("gid", 1)
        alert.setdefault("rev", 1)
        alert.setdefault("priority", 3)
        alert["capture_id"] = alert.get("capture_id") or self.capture_id

        if not alert.get("category") or alert["category"] == str(AttackCategory.UNKNOWN):
            alert["category"] = str(categorise(
                alert.get("signature", ""), alert.get("classification", ""),
                alert.get("sid")))

        # Context-aware severity: how often, from where, corroborated by what.
        try:
            category = AttackCategory(str(alert["category"]).upper())
        except ValueError:
            category = AttackCategory.UNKNOWN

        base = Severity.coerce(alert.get("severity"))
        src_ip = alert.get("src_ip") or ""
        repeats = 1
        if src_ip:
            try:
                repeats = len(self.repos.alerts.recent_for_pair(
                    src_ip, alert.get("dst_ip") or "", minutes=10, limit=200))
            except Exception:
                repeats = 1

        corroborated = False
        if src_ip and alert.get("source") == "HEURISTIC":
            # A heuristic finding that Snort also saw is worth more.
            corroborated = any(
                a.source == "SNORT"
                for a in self.repos.alerts.recent_for_pair(src_ip, minutes=10, limit=50))

        alert["severity"] = str(escalate(
            category, base, repeat_count=repeats, corroborated=corroborated,
            internal_source=bool(src_ip and is_internal(src_ip))))

        # Link the alert to the inventory so the host view can show it.
        target = alert.get("dst_ip") or ""
        if target:
            try:
                host = self.repos.hosts.by_ip(target)
                if host:
                    alert["host_id"] = host.id
            except Exception:
                pass

        if detection is not None:
            alert.setdefault("raw", "")
            alert["raw"] = (alert["raw"] + f" evidence={detection.evidence}")[:4000]

        return alert

    # ------------------------------------------------------------- cycle --
    def run_cycle(self) -> None:
        """Health reporting; the actual work happens on the reader thread."""
        client_ok = bool(self._client and self._client.connected)
        if self._client and not client_ok and self.heuristics_enabled:
            # Degraded but functional: heuristics still running.
            if self.state != ServiceState.ERROR:
                self._set_state(ServiceState.RUNNING)

        if self.cycles % 30 == 0:
            self.bus.publish(Topic.IDS_STATE, {
                "state": str(self.state),
                "snort_connected": client_ok,
                "snort_alerts": self.snort_alerts,
                "heuristic_alerts": self.heuristic_alerts,
                "source_mode": str(self.source_mode),
            }, source="ids")

    # ------------------------------------------------------------ queries --
    def recent(self, limit: int = 100) -> List[Dict[str, Any]]:
        with self._recent_lock:
            return list(self._recent[-limit:])

    def category_counts(self) -> Dict[str, int]:
        return self._category_counter.snapshot()

    def source_counts(self) -> Dict[str, int]:
        return self._source_counter.snapshot()

    def acknowledge(self, alert_id: int, user_id: Optional[int]) -> int:
        return self.repos.alerts.acknowledge(alert_id, user_id)

    def status(self) -> Dict[str, Any]:
        base = super().status()
        base.update({
            "snort_connected": bool(self._client and self._client.connected),
            "transport": getattr(self._client, "transport", "none"),
            "source_mode": str(self.source_mode),
            "simulated": self.is_simulated,
            "snort_alerts": self.snort_alerts,
            "heuristic_alerts": self.heuristic_alerts,
            "total_alerts": self.snort_alerts + self.heuristic_alerts,
            "heuristics_enabled": self.heuristics_enabled,
            "detectors": self.heuristics.stats(),
        })
        return base
