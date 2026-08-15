"""System health monitoring and data-retention housekeeping."""
from __future__ import annotations

import datetime as dt
import logging
import os
import shutil
import time
from typing import Any, Dict, List, Optional

from ..core.config import AppConfig, get_config
from ..core.constants import HEALTH_TICK_SECONDS, Severity, Topic
from ..core.event_bus import EventBus, get_bus
from ..core.service import BackgroundService
from ..database.repositories import RepositoryBundle
from ..utils.concurrency import Throttle

log = logging.getLogger(__name__)

try:  # pragma: no cover - environment dependent
    import psutil

    PSUTIL_AVAILABLE = True
except Exception:  # pragma: no cover
    psutil = None
    PSUTIL_AVAILABLE = False


class HealthService(BackgroundService):
    """Samples host and platform health, and runs retention jobs."""

    display_name = "System Health"
    interval = float(HEALTH_TICK_SECONDS)

    def __init__(self, repos: RepositoryBundle, *, cfg: Optional[AppConfig] = None,
                 bus: Optional[EventBus] = None, platform: Any = None):
        super().__init__("health", bus=bus or get_bus())
        self.repos = repos
        self.cfg = cfg or get_config()
        self.platform = platform
        self.last_sample: Dict[str, Any] = {}
        self._warn_throttle = Throttle(600.0)
        self._process = psutil.Process(os.getpid()) if PSUTIL_AVAILABLE else None
        self._samples_persisted = 0
        self._last_retention = 0.0

    def run_cycle(self) -> None:
        # The monitor must outlive whatever it is monitoring. A probe that
        # raises used to take the health service into ERROR on every cycle,
        # so the one component whose job is to report a broken environment
        # was the first to fall over in one.
        try:
            sample = self.sample()
        except Exception as exc:
            log.warning("Health sample failed: %s", exc)
            sample = {
                "ts": dt.datetime.now(),
                "error": str(exc),
                "checks": [{"check": "Health monitor", "ok": False,
                            "detail": f"Could not complete the health sample: {exc}",
                            "hint": "Run Settings > Diagnostics for detail."}],
            }
            self.last_sample = sample
            self.bus.publish(Topic.HEALTH_TICK, sample, source="health")
            return
        self.last_sample = sample
        self.bus.publish(Topic.HEALTH_TICK, sample, source="health")
        self._check_thresholds(sample)

        # Persist roughly once a minute rather than every tick.
        if self.cycles % max(1, int(60 / self.interval)) == 0:
            self._persist(sample)

        # Retention runs at most hourly.
        if time.time() - self._last_retention > 3600:
            self._last_retention = time.time()
            self.run_retention()

    # ------------------------------------------------------------ sampling --
    def sample(self) -> Dict[str, Any]:
        data: Dict[str, Any] = {
            "ts": dt.datetime.now(),
            "cpu_percent": 0.0,
            "memory_percent": 0.0,
            "memory_used_mb": 0.0,
            "memory_total_mb": 0.0,
            "disk_percent": 0.0,
            "disk_free_gb": 0.0,
            "process_memory_mb": 0.0,
            "process_threads": 0,
            "psutil": PSUTIL_AVAILABLE,
        }

        if PSUTIL_AVAILABLE:
            try:
                data["cpu_percent"] = psutil.cpu_percent(interval=None)
                memory = psutil.virtual_memory()
                data["memory_percent"] = memory.percent
                data["memory_used_mb"] = round(memory.used / 1_048_576, 1)
                data["memory_total_mb"] = round(memory.total / 1_048_576, 1)
                disk = psutil.disk_usage(self.cfg.paths.data_dir)
                data["disk_percent"] = disk.percent
                data["disk_free_gb"] = round(disk.free / 1_073_741_824, 2)
                if self._process:
                    data["process_memory_mb"] = round(
                        self._process.memory_info().rss / 1_048_576, 1)
                    data["process_threads"] = self._process.num_threads()
            except Exception:
                log.debug("psutil sampling failed", exc_info=True)
        else:
            # Fall back to what the standard library can tell us.
            try:
                usage = shutil.disk_usage(self.cfg.paths.data_dir)
                data["disk_percent"] = round(usage.used / usage.total * 100, 1)
                data["disk_free_gb"] = round(usage.free / 1_073_741_824, 2)
            except Exception:
                pass
            try:
                load = os.getloadavg()[0]
                cpus = os.cpu_count() or 1
                data["cpu_percent"] = round(min(100.0, load / cpus * 100), 1)
            except (AttributeError, OSError):
                pass

        data["database"] = self._database_health()
        data["services"] = (self.platform.service_statuses()
                            if self.platform else [])
        data["event_bus"] = self.bus.stats()
        return data

    def _database_health(self) -> Dict[str, Any]:
        try:
            started = time.perf_counter()
            ok = self.repos.db.ping()
            latency = (time.perf_counter() - started) * 1000
            info = self.repos.db.info()
            return {
                "connected": ok,
                "latency_ms": round(latency, 2),
                "dialect": info.get("dialect"),
                "size_bytes": info.get("size_bytes", 0),
                "queries": info.get("queries", 0),
                "slow_queries": info.get("slow_queries", 0),
                "fallback_reason": info.get("fallback_reason", ""),
            }
        except Exception as exc:
            return {"connected": False, "error": str(exc)}

    # ---------------------------------------------------------- alerting --
    def _check_thresholds(self, sample: Dict[str, Any]) -> None:
        thresholds = self.cfg.monitoring
        checks = [
            ("cpu_percent", thresholds.cpu_warning_percent, "CPU utilisation"),
            ("memory_percent", thresholds.memory_warning_percent, "Memory utilisation"),
            ("disk_percent", thresholds.disk_warning_percent, "Disk utilisation"),
        ]
        for key, limit, label in checks:
            value = float(sample.get(key) or 0)
            if value < limit:
                continue
            if not self._warn_throttle.should_fire(key):
                continue
            message = f"{label} is at {value:.0f}% (threshold {limit:.0f}%)"
            log.warning(message)
            self.repos.logs.write(
                level="WARNING", category="SYSTEM", source="health_service",
                message=message)
            self.bus.publish(Topic.NOTIFICATION, {
                "title": "System resource warning",
                "body": message,
                "severity": str(Severity.MEDIUM),
            }, source="health")

        database = sample.get("database", {})
        if not database.get("connected") and self._warn_throttle.should_fire("db"):
            self.bus.publish(Topic.NOTIFICATION, {
                "title": "Database unreachable",
                "body": database.get("error", "The database did not respond."),
                "severity": str(Severity.CRITICAL),
            }, source="health")

    def _persist(self, sample: Dict[str, Any]) -> None:
        try:
            services = {s.get("name"): s for s in sample.get("services", [])}
            self.repos.status.record({
                "cpu_percent": sample.get("cpu_percent", 0),
                "memory_percent": sample.get("memory_percent", 0),
                "disk_percent": sample.get("disk_percent", 0),
                "db_status": "CONNECTED" if sample.get("database", {}).get("connected")
                else "ERROR",
                "capture_status": services.get("capture", {}).get("state", "STOPPED"),
                "ids_status": services.get("ids", {}).get("state", "STOPPED"),
                "scan_status": "RUNNING" if (
                    self.platform and getattr(self.platform, "scan_engine", None)
                    and self.platform.scan_engine.is_running) else "IDLE",
                "packets_total": services.get("capture", {}).get("packets", 0),
                "packets_per_second": services.get("capture", {}).get("pps", 0),
                "alerts_today": self.repos.alerts.count_today(),
                "active_hosts": self.repos.hosts.active_since(
                    dt.datetime.now() - dt.timedelta(hours=24)),
                "open_threats": self.repos.threats.count_open(),
                "threat_score": self.repos.threats.risk_index(),
            })
            self._samples_persisted += 1
        except Exception:
            log.debug("Health persistence failed", exc_info=True)

    # ---------------------------------------------------------- retention --
    def run_retention(self) -> Dict[str, int]:
        """Delete data past its retention window. Never touches audit logs."""
        removed: Dict[str, int] = {}
        try:
            packet_days = int(self.repos.settings.get(
                "retention.packets_days", self.cfg.monitoring.retention_days_packets))
            log_days = int(self.repos.settings.get(
                "retention.logs_days", self.cfg.monitoring.retention_days_logs))
            alert_days = int(self.repos.settings.get("retention.alerts_days", 180))

            removed["packets"] = self.repos.packets.purge(packet_days)
            removed["traffic_stats"] = self.repos.traffic.purge(packet_days)
            removed["logs"] = self.repos.logs.purge(log_days)
            removed["alerts"] = self.repos.alerts.purge(alert_days)
            removed["status_samples"] = self.repos.status.purge(30)

            total = sum(v for v in removed.values() if v > 0)
            if total:
                log.info("Retention removed %d expired records: %s", total, removed)
                self.repos.logs.write(
                    level="INFO", category="SYSTEM", source="health_service",
                    message=f"Retention job removed {total} expired records",
                    details=removed)
        except Exception:
            log.warning("Retention job failed", exc_info=True)
        return removed

    # ------------------------------------------------------- diagnostics --
    def diagnostics(self) -> List[Dict[str, Any]]:
        """Rows for the System Diagnostics page."""
        rows: List[Dict[str, Any]] = []

        def add(name: str, ok: bool, detail: str, hint: str = "") -> None:
            rows.append({"check": name, "status": "OK" if ok else "ATTENTION",
                         "ok": ok, "detail": detail, "hint": hint})

        # Checked here rather than only at launch so that `--check` on a
        # headless machine reports it as a finding instead of refusing to run.
        try:
            import tkinter

            add("Graphical toolkit", True, f"Tk {tkinter.TkVersion}")
        except ImportError:
            add("Graphical toolkit", False, "Tkinter is not available",
                "Debian/Ubuntu: sudo apt install python3-tk. Windows/macOS: "
                "reinstall Python with the tcl/tk option.")
        try:
            import customtkinter

            add("CustomTkinter", True,
                getattr(customtkinter, "__version__", "installed"))
        except ImportError:
            add("CustomTkinter", False, "not installed",
                "pip install -r requirements.txt")

        info = self.repos.db.info()
        add("Database connection", bool(info.get("connected")),
            f"{info.get('dialect')} at {info.get('location')}",
            "Check [database] settings in config/settings.ini."
            if not info.get("connected") else "")
        if info.get("fallback_reason"):
            add("Database backend", False,
                f"Using the SQLite fallback: {info['fallback_reason']}",
                "Install and configure MySQL for the production configuration.")

        if self.platform:
            scan_engine = getattr(self.platform, "scan_engine", None)
            if scan_engine:
                nmap = scan_engine.availability()
                if nmap.get("binary"):
                    detail = (f"{nmap.get('version') or 'installed'} — running "
                              f"{'with' if nmap.get('privileged') else 'without'} "
                              "elevated privileges")
                    hint = ("" if nmap.get("privileged") else
                            "Without elevation, OS detection and SYN scanning "
                            "are unavailable; TCP connect scans are used instead.")
                else:
                    detail = "not found"
                    hint = "Install Nmap and add it to PATH for real assessments."
                add("Nmap integration", bool(nmap.get("binary")), detail, hint)

            capture = getattr(self.platform, "capture_engine", None)
            if capture:
                tshark = capture.availability()
                add("Wireshark/tshark integration", bool(tshark.get("binary")),
                    tshark.get("version") or "not found",
                    "Install Wireshark for live capture." if not tshark.get("binary") else "")
                add("Capture privileges", bool(tshark.get("privileged")),
                    "Available" if tshark.get("privileged") else "Not available",
                    "Run as Administrator (Windows) or grant CAP_NET_RAW (Linux).")

            ids = getattr(self.platform, "ids_engine", None)
            if ids:
                snort = ids.availability()
                reachable = bool(snort.get("unix_socket") or snort.get("alert_file")
                                 or snort.get("connected"))
                add("Snort alert source", reachable,
                    snort.get("transport", "none"),
                    "Configure alert_unixsock or alert_fast output in snort.conf."
                    if not reachable else "")
                add("Heuristic detectors", bool(snort.get("heuristics_enabled")),
                    f"{snort.get('detectors', 0)} detectors active")

        sample = self.last_sample or self.sample()
        add("CPU headroom", sample.get("cpu_percent", 0) < 90,
            f"{sample.get('cpu_percent', 0):.0f}% in use")
        add("Memory headroom", sample.get("memory_percent", 0) < 90,
            f"{sample.get('memory_percent', 0):.0f}% in use")
        add("Disk space", sample.get("disk_percent", 0) < 90,
            f"{sample.get('disk_free_gb', 0):.1f} GB free")

        for label, path in (("Reports directory", self.cfg.paths.reports_dir),
                            ("Captures directory", self.cfg.paths.captures_dir),
                            ("Backups directory", self.cfg.paths.backups_dir),
                            ("Logs directory", self.cfg.paths.logs_dir)):
            writable = os.path.isdir(path) and os.access(path, os.W_OK)
            add(label, writable, path,
                "Create the directory or fix its permissions." if not writable else "")

        bus = self.bus.stats()
        add("Event bus", bus.get("dropped", 0) < 100,
            f"{bus.get('published', 0)} events, {bus.get('dropped', 0)} dropped",
            "Dropped events mean a consumer is falling behind."
            if bus.get("dropped", 0) >= 100 else "")

        return rows

    def status(self) -> Dict[str, Any]:
        base = super().status()
        base.update({
            "psutil": PSUTIL_AVAILABLE,
            "samples_persisted": self._samples_persisted,
            **{k: v for k, v in self.last_sample.items()
               if k in ("cpu_percent", "memory_percent", "disk_percent")},
        })
        return base
