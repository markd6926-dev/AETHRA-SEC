"""The application container.

:class:`Platform` owns every engine, service and repository, and knows the order
in which they must start and stop. The UI holds exactly one reference -- to this
object -- which is what keeps the view layer from reaching into the database or
an engine directly.

Start-up order matters and is deliberate:

1. database (everything else needs it)
2. repositories and the mitigation knowledge base
3. correlation engine (must be subscribed *before* alerts start flowing)
4. health monitor
5. capture and IDS engines, wired together so heuristics see live packets

Shutdown runs in reverse, with producers stopped before consumers so no engine
is publishing into a service that has already gone away.
"""
from __future__ import annotations

import logging
import threading
from typing import Any, Dict, List, Optional

from ..core.config import AppConfig, get_config
from ..core.constants import APP_NAME, APP_VERSION, ServiceState, Topic
from ..core.event_bus import EventBus, get_bus
from ..core.exceptions import AethraError, ConnectionFailed
from ..core.logging_setup import attach_database_handler, setup_logging
from ..core.service import ServiceRegistry
from ..database.bootstrap import seed_reference_data
from ..database.connection import Database, get_database
from ..database.repositories import RepositoryBundle
from ..engines.correlation import CorrelationEngine
from ..engines.detection import IDSEngine
from ..engines.mitigation import MitigationRecommender
from ..engines.packet import CaptureEngine
from ..engines.scanning import ScanEngine
from .auth_service import AuthService
from .dashboard_service import DashboardService
from .data_services import (
    BackupService,
    LogService,
    NotificationService,
    SettingsService,
)
from .health_service import HealthService
from .report_service import ReportService
from .security_services import (
    DetectionService,
    MitigationService,
    MonitorService,
    ScanService,
    ThreatService,
)

log = logging.getLogger(__name__)


class Platform:
    """Composition root: builds and owns the whole application."""

    def __init__(self, cfg: Optional[AppConfig] = None,
                 bus: Optional[EventBus] = None,
                 db: Optional[Database] = None):
        self.cfg = cfg or get_config()
        self.bus = bus or get_bus()
        self.registry = ServiceRegistry()
        self._lock = threading.RLock()
        self.started = False
        self.startup_warnings: List[str] = []

        # ---- data layer -------------------------------------------------
        self.db = db or get_database(self.cfg)
        if not self.db.connected:
            self.db.connect()
        self.repos = RepositoryBundle.build(self.db)

        try:
            attach_database_handler(self.repos.logs)
        except Exception:
            log.debug("Could not attach the database log handler", exc_info=True)

        # ---- engines ----------------------------------------------------
        self.recommender = MitigationRecommender(self.repos)
        self.scan_engine = ScanEngine(self.repos, cfg=self.cfg, bus=self.bus)
        self.capture_engine = CaptureEngine(self.repos, cfg=self.cfg, bus=self.bus)
        self.ids_engine = IDSEngine(self.repos, cfg=self.cfg, bus=self.bus,
                                    analyzer=self.capture_engine.analyzer)
        self.correlation_engine = CorrelationEngine(
            self.repos, cfg=self.cfg, bus=self.bus, recommender=self.recommender)
        self.health = HealthService(self.repos, cfg=self.cfg, bus=self.bus,
                                    platform=self)

        # The heuristic detectors see exactly the packets the monitor sees.
        self.capture_engine.add_hook(self.ids_engine.inspect_packet)
        self.bus.subscribe(Topic.CAPTURE_STARTED, self._on_capture_started)
        self.bus.subscribe(Topic.NOTIFICATION, self._on_notification)

        for service in (self.correlation_engine, self.health,
                        self.capture_engine, self.ids_engine):
            self.registry.register(service)

        # ---- services ---------------------------------------------------
        self.auth = AuthService(self.repos, cfg=self.cfg, bus=self.bus)
        self.dashboard = DashboardService(self.repos, cfg=self.cfg, bus=self.bus,
                                          platform=self)
        self.scans = ScanService(self.repos, self.auth, self.scan_engine,
                                 cfg=self.cfg)
        self.monitor = MonitorService(self.repos, self.auth, self.capture_engine,
                                      cfg=self.cfg)
        self.detection = DetectionService(self.repos, self.auth, self.ids_engine,
                                          cfg=self.cfg)
        self.threats = ThreatService(self.repos, self.auth,
                                     self.correlation_engine, self.recommender,
                                     cfg=self.cfg)
        self.mitigations = MitigationService(self.repos, self.auth,
                                             self.recommender, cfg=self.cfg)
        self.reports = ReportService(self.repos, self.auth, self.recommender,
                                     cfg=self.cfg, bus=self.bus,
                                     dashboard=self.dashboard)
        self.logs = LogService(self.repos, self.auth, cfg=self.cfg)
        self.settings = SettingsService(self.repos, self.auth, cfg=self.cfg)
        self.notifications = NotificationService(self.repos, self.auth, cfg=self.cfg)
        self.backups = BackupService(self.repos, self.auth, cfg=self.cfg)

    # ----------------------------------------------------------- factory --
    @classmethod
    def create(cls, cfg: Optional[AppConfig] = None, *,
               ensure_seed: bool = True) -> "Platform":
        """Build a ready-to-use platform, creating the schema if needed."""
        cfg = cfg or get_config()
        setup_logging(cfg)
        log.info("Starting %s %s", APP_NAME, APP_VERSION)

        database = get_database(cfg, connect=False)
        try:
            database.connect()
        except ConnectionFailed:
            raise
        platform = cls(cfg=cfg, db=database)

        if ensure_seed:
            try:
                seed_reference_data(platform.repos, quiet=True)
            except Exception:
                log.warning("Reference data seeding failed", exc_info=True)
                platform.startup_warnings.append(
                    "Reference data could not be seeded. Some knowledge-base "
                    "entries may be missing.")

        if database.fallback_reason:
            platform.startup_warnings.append(
                f"MySQL unavailable -- running on the SQLite fallback store "
                f"({database.fallback_reason}).")
        return platform

    # --------------------------------------------------------- lifecycle --
    def start_background_services(self, *, capture: bool = False,
                                  user_id: Optional[int] = None) -> Dict[str, bool]:
        """Start the always-on services, and optionally begin capture.

        Correlation starts first so it is subscribed before any alert can be
        published; otherwise the first alerts of a session would be recorded but
        never correlated.
        """
        results: Dict[str, bool] = {}
        with self._lock:
            results["correlation"] = self.correlation_engine.start()
            results["health"] = self.health.start()

            if capture:
                results.update(self.start_monitoring(user_id=user_id))
            else:
                # The IDS can run on Snort alerts alone, with heuristics idle
                # until packets start arriving.
                results["ids"] = self._start_ids()

            self.started = True

        self.bus.publish(Topic.APP_READY, {
            "services": results,
            "warnings": self.startup_warnings,
            "version": APP_VERSION,
        }, source="platform")
        return results

    def start_monitoring(self, *, interface: str = "", bpf_filter: str = "",
                         user_id: Optional[int] = None) -> Dict[str, bool]:
        """Start packet capture and intrusion detection together."""
        results: Dict[str, bool] = {}
        try:
            self.capture_engine.configure(
                interface=interface, bpf_filter=bpf_filter, user_id=user_id,
                persist=bool(self.repos.settings.get("capture.persist_packets", True)))
            results["capture"] = self.capture_engine.start()
        except Exception as exc:
            log.error("Capture failed to start: %s", exc)
            self.startup_warnings.append(
                f"Packet capture could not start: {getattr(exc, 'message', exc)}")
            results["capture"] = False

        results["ids"] = self._start_ids()
        if results.get("capture"):
            self.ids_engine.set_capture(self.capture_engine.capture_id)
        return results

    def _start_ids(self) -> bool:
        try:
            return self.ids_engine.start()
        except Exception as exc:
            log.error("Intrusion detection failed to start: %s", exc)
            self.startup_warnings.append(
                f"Intrusion detection could not start: {getattr(exc, 'message', exc)}")
            return False

    def stop_monitoring(self) -> None:
        for service in (self.capture_engine, self.ids_engine):
            try:
                if service.is_running:
                    service.stop()
            except Exception:
                log.exception("Failed to stop %s", service.name)

    def shutdown(self, *, timeout: float = 6.0) -> None:
        """Stop everything in the right order and release the database."""
        with self._lock:
            if not self.started:
                # Still close the DB handle even if we never fully started.
                self._close_database()
                return
            log.info("Shutting down %s", APP_NAME)
            self.bus.publish(Topic.APP_SHUTDOWN, {"reason": "user"},
                             source="platform")

            if self.scan_engine.is_running:
                self.scan_engine.cancel()

            self.registry.stop_all(timeout=timeout)

            try:
                if self.auth.is_authenticated:
                    self.auth.logout(reason="SHUTDOWN")
            except Exception:
                log.debug("Logout during shutdown failed", exc_info=True)

            try:
                self.repos.captures.close_orphans()
                self.repos.sessions.expire_stale()
            except Exception:
                log.debug("Shutdown housekeeping failed", exc_info=True)

            self._close_database()
            self.started = False
            log.info("Shutdown complete")

    def _close_database(self) -> None:
        try:
            self.db.close()
        except Exception:
            log.debug("Database close failed", exc_info=True)

    # ------------------------------------------------------------- events --
    def _on_capture_started(self, event) -> None:
        self.ids_engine.set_capture(event.get("capture_id"))

    def _on_notification(self, event) -> None:
        """Turn a platform notification into a per-user database record."""
        payload = event.payload if isinstance(event.payload, dict) else {}
        context = self.auth.context
        if not context or not context.user_id:
            return
        try:
            self.repos.notifications.push(
                user_id=context.user_id,
                title=payload.get("title", "Notification"),
                body=payload.get("body", ""),
                severity=payload.get("severity", "INFO"),
                link_view=payload.get("link_view", ""),
                link_id=payload.get("link_id", ""))
        except Exception:
            log.debug("Notification persistence failed", exc_info=True)

    # ------------------------------------------------------------ status --
    def service_statuses(self) -> List[Dict[str, Any]]:
        statuses = self.registry.statuses()
        for entry in statuses:
            if entry["name"] == "capture":
                entry["simulated"] = self.capture_engine.is_simulated
            elif entry["name"] == "ids":
                entry["simulated"] = self.ids_engine.is_simulated
        statuses.append({
            "name": "scan",
            "display_name": "Vulnerability Assessment",
            "state": str(ServiceState.RUNNING if self.scan_engine.is_running
                         else ServiceState.STOPPED),
            "simulated": self.scan_engine.is_simulated,
            "uptime": 0, "cycles": 0, "errors": 0, "last_error": "",
        })
        return statuses

    def integration_status(self) -> Dict[str, Any]:
        """What each external tool is actually doing right now."""
        return {
            "nmap": self.scan_engine.availability(),
            "pyshark": self.capture_engine.availability(),
            "snort": self.ids_engine.availability(),
            "database": self.db.info(),
        }

    def simulated_subsystems(self) -> List[str]:
        """Which subsystems generate their data instead of observing it.

        Read by the login window and the dashboard banner, so it answers for
        every subsystem it can and never raises. A subsystem whose tool is
        missing entirely is not listed here -- it is not generating anything --
        see :meth:`unavailable_subsystems`.
        """
        simulated = []
        for engine, label in ((self.scan_engine, "Vulnerability Assessment (Nmap)"),
                              (self.capture_engine, "Traffic Monitoring (PyShark)"),
                              (self.ids_engine, "Intrusion Detection (Snort)")):
            try:
                if engine.is_simulated:
                    simulated.append(label)
            except Exception:               # pragma: no cover - defensive
                log.debug("Could not read the mode of %s", label, exc_info=True)
        if self.db.dialect == "sqlite":
            simulated.append("Database (SQLite fallback)")
        return simulated

    def unavailable_subsystems(self) -> List[Dict[str, str]]:
        """Subsystems that can neither observe nor simulate, and why.

        This is the state real-data-only mode produces when a tool is missing:
        simulation is refused by configuration, so the subsystem does nothing
        at all. Saying so plainly is the whole point -- the alternative is a
        console that looks healthy and quietly reports nothing.
        """
        rows: List[Dict[str, str]] = []
        for engine, label in ((self.scan_engine, "Vulnerability Assessment (Nmap)"),
                              (self.capture_engine, "Traffic Monitoring (PyShark)")):
            try:
                reason = engine.unavailable_reason
            except Exception as exc:        # pragma: no cover - defensive
                reason = str(exc)
            if reason:
                rows.append({"subsystem": label, "reason": reason})
        return rows

    def summary(self) -> Dict[str, Any]:
        return {
            "app": APP_NAME,
            "version": APP_VERSION,
            "started": self.started,
            "database": self.db.info(),
            "services": self.service_statuses(),
            "simulated": self.simulated_subsystems(),
            "unavailable": self.unavailable_subsystems(),
            "warnings": self.startup_warnings,
            "event_bus": self.bus.stats(),
            "user": (self.auth.current_user.to_public_dict()
                     if self.auth.current_user else None),
        }

    # ---------------------------------------------------------- context --
    def __enter__(self) -> "Platform":
        return self

    def __exit__(self, *exc) -> None:
        self.shutdown()
