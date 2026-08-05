"""Dashboard aggregation.

One call, :meth:`DashboardService.snapshot`, returns everything the dashboard
renders. Assembling it in one place means the UI performs a single query cycle
per refresh instead of twenty, and every number on screen comes from the same
instant rather than drifting apart as individual widgets refresh themselves.
"""
from __future__ import annotations

import datetime as dt
import logging
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from ..core.config import AppConfig, get_config
from ..core.constants import (
    ServiceState,
    Severity,
    ThreatLevel,
    Topic,
)
from ..core.event_bus import EventBus, get_bus
from ..database.repositories import RepositoryBundle
from ..utils.formatters import human_bytes, human_count

log = logging.getLogger(__name__)


@dataclass
class DashboardSnapshot:
    """Everything the dashboard shows, captured at one moment."""

    generated_at: dt.datetime = field(default_factory=dt.datetime.now)

    # posture
    threat_level: ThreatLevel = ThreatLevel.GREEN
    threat_score: float = 0.0
    open_threats: int = 0
    critical_threats: int = 0

    # subsystem state
    services: List[Dict[str, Any]] = field(default_factory=list)
    db_status: str = "UNKNOWN"
    db_info: Dict[str, Any] = field(default_factory=dict)
    capture_status: str = "STOPPED"
    ids_status: str = "STOPPED"
    scan_status: str = "IDLE"
    simulated_subsystems: List[str] = field(default_factory=list)
    #: SQLite instead of MySQL. A storage-engine difference, not a data one.
    sqlite_fallback: bool = False
    #: Seeded demo packets still present. Generated, not observed.
    demo_rows: int = 0

    # host and system metrics
    cpu_percent: float = 0.0
    memory_percent: float = 0.0
    disk_percent: float = 0.0

    # traffic
    packets_total: int = 0
    packets_per_second: float = 0.0
    bandwidth_bps: float = 0.0
    bytes_total: int = 0
    active_flows: int = 0
    protocol_distribution: Dict[str, int] = field(default_factory=dict)
    traffic_series: List[Tuple[str, float]] = field(default_factory=list)

    # inventory
    active_hosts: int = 0
    total_hosts: int = 0
    host_risk: Dict[str, int] = field(default_factory=dict)

    # detection
    alerts_today: int = 0
    alerts_hour: int = 0
    alert_severity: Dict[str, int] = field(default_factory=dict)
    alert_timeline: List[Tuple[str, int]] = field(default_factory=list)
    top_attackers: List[Dict[str, Any]] = field(default_factory=list)
    top_targets: List[Dict[str, Any]] = field(default_factory=list)
    attack_categories: List[Dict[str, Any]] = field(default_factory=list)
    recent_alerts: List[Any] = field(default_factory=list)

    # assessment
    last_scan: Optional[Any] = None
    scans_today: int = 0
    open_vulnerabilities: int = 0
    vulnerability_severity: Dict[str, int] = field(default_factory=dict)
    recent_vulnerabilities: List[Dict[str, Any]] = field(default_factory=list)

    # threats and mitigation
    recent_threats: List[Any] = field(default_factory=list)
    threat_severity: Dict[str, int] = field(default_factory=dict)
    mitigation_coverage: Dict[str, Any] = field(default_factory=dict)

    # activity
    recent_logs: List[Any] = field(default_factory=list)
    notifications: int = 0

    # headline cards
    def cards(self) -> List[Dict[str, Any]]:
        """The status-card row at the top of the dashboard."""
        return [
            {"key": "threat_level", "label": "Threat Level",
             "value": self.threat_level.label,
             "detail": f"score {self.threat_score:.0f}/100",
             "severity": _level_severity(self.threat_level), "icon": "shield"},
            {"key": "open_threats", "label": "Open Threats",
             "value": human_count(self.open_threats),
             "detail": f"{self.critical_threats} critical",
             "severity": Severity.CRITICAL if self.critical_threats
             else (Severity.HIGH if self.open_threats else Severity.INFO),
             "icon": "alert"},
            {"key": "alerts_today", "label": "Alerts Today",
             "value": human_count(self.alerts_today),
             "detail": f"{self.alerts_hour} in the last hour",
             "severity": Severity.HIGH if self.alerts_hour > 20
             else Severity.MEDIUM if self.alerts_today else Severity.INFO,
             "icon": "bell"},
            {"key": "live_traffic", "label": "Live Traffic",
             "value": f"{self.packets_per_second:.0f} pps",
             "detail": human_bytes(self.bytes_total),
             "severity": Severity.INFO, "icon": "activity"},
            {"key": "active_hosts", "label": "Active Devices",
             "value": human_count(self.active_hosts),
             "detail": f"{self.total_hosts} known",
             "severity": Severity.INFO, "icon": "server"},
            {"key": "vulnerabilities", "label": "Open Findings",
             "value": human_count(self.open_vulnerabilities),
             "detail": f"{self.vulnerability_severity.get('CRITICAL', 0)} critical",
             "severity": Severity.CRITICAL
             if self.vulnerability_severity.get("CRITICAL") else Severity.MEDIUM,
             "icon": "bug"},
        ]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "generated_at": self.generated_at.isoformat(),
            "threat_level": str(self.threat_level),
            "threat_score": self.threat_score,
            "open_threats": self.open_threats,
            "alerts_today": self.alerts_today,
            "packets_total": self.packets_total,
            "packets_per_second": self.packets_per_second,
            "active_hosts": self.active_hosts,
            "open_vulnerabilities": self.open_vulnerabilities,
            "capture_status": self.capture_status,
            "ids_status": self.ids_status,
            "db_status": self.db_status,
            "simulated": self.simulated_subsystems,
            "sqlite_fallback": self.sqlite_fallback,
            "demo_rows": self.demo_rows,
        }


def _level_severity(level: ThreatLevel) -> Severity:
    return {
        ThreatLevel.GREEN: Severity.INFO,
        ThreatLevel.BLUE: Severity.LOW,
        ThreatLevel.YELLOW: Severity.MEDIUM,
        ThreatLevel.ORANGE: Severity.HIGH,
        ThreatLevel.RED: Severity.CRITICAL,
    }[level]


class DashboardService:
    def __init__(self, repos: RepositoryBundle, *, cfg: Optional[AppConfig] = None,
                 bus: Optional[EventBus] = None, platform: Any = None):
        self.repos = repos
        self.cfg = cfg or get_config()
        self.bus = bus or get_bus()
        self.platform = platform          # set by Platform after construction
        self._last: Optional[DashboardSnapshot] = None

    # ----------------------------------------------------------- snapshot --
    def snapshot(self) -> DashboardSnapshot:
        """Gather the whole dashboard. Individual failures degrade gracefully."""
        snap = DashboardSnapshot()
        now = dt.datetime.now()
        midnight = dt.datetime.combine(now.date(), dt.time.min)
        hour_ago = now - dt.timedelta(hours=1)

        self._collect(snap, "posture", self._posture, now)
        self._collect(snap, "services", self._services)
        self._collect(snap, "system", self._system)
        self._collect(snap, "traffic", self._traffic)
        self._collect(snap, "inventory", self._inventory, now)
        self._collect(snap, "detection", self._detection, midnight, hour_ago)
        self._collect(snap, "assessment", self._assessment, midnight)
        self._collect(snap, "threats", self._threats)
        self._collect(snap, "activity", self._activity)

        self._last = snap
        return snap

    def _collect(self, snap: DashboardSnapshot, name: str, fn, *args) -> None:
        try:
            fn(snap, *args)
        except Exception:
            log.warning("Dashboard section '%s' failed to load", name, exc_info=True)

    # ------------------------------------------------------------ sections --
    def _posture(self, snap: DashboardSnapshot, now: dt.datetime) -> None:
        snap.threat_score = self.repos.threats.risk_index()
        snap.threat_level = ThreatLevel.from_score(snap.threat_score)
        snap.open_threats = self.repos.threats.count_open()
        snap.threat_severity = self.repos.threats.severity_breakdown(open_only=True)
        snap.critical_threats = snap.threat_severity.get(str(Severity.CRITICAL), 0)

    def _services(self, snap: DashboardSnapshot) -> None:
        db_ok = self.repos.db.ping()
        snap.db_status = "CONNECTED" if db_ok else "ERROR"
        snap.db_info = self.repos.db.info()

        if self.platform is None:
            return
        snap.services = self.platform.service_statuses()
        simulated = []
        for entry in snap.services:
            if entry.get("simulated"):
                simulated.append(entry.get("display_name") or entry.get("name"))
            if entry.get("name") == "capture":
                snap.capture_status = entry.get("state", "STOPPED")
                snap.packets_total = entry.get("packets", 0)
                snap.bytes_total = entry.get("bytes", 0)
            elif entry.get("name") == "ids":
                snap.ids_status = entry.get("state", "STOPPED")
        if getattr(self.platform, "scan_engine", None) is not None:
            engine = self.platform.scan_engine
            snap.scan_status = "RUNNING" if engine.is_running else "IDLE"
            if engine.is_simulated:
                simulated.append("Vulnerability Assessment")
        # Deliberately NOT listed as simulated: SQLite is a real database
        # faithfully storing real observations. Naming it in a "simulation
        # mode" warning told operators their data was invented when only the
        # storage engine had changed -- a different, and much less alarming,
        # fact. It is reported separately.
        snap.sqlite_fallback = self.repos.db.dialect == "sqlite"
        snap.simulated_subsystems = sorted(set(simulated))

        # Seeded demo rows are the other source of generated data, and the one
        # most likely to be mistaken for the operator's own network: they are
        # already in the database before any subsystem runs.
        # Counted from capture_sessions and scans, which carry source_mode.
        # `packets` does not -- a packet inherits its capture's mode, so the
        # marker lives once on the session rather than on every row.
        snap.demo_rows = 0
        for table in ("capture_sessions", "scans", "alerts"):
            try:
                snap.demo_rows += self.repos.db.scalar(
                    f"SELECT COUNT(*) FROM {table} WHERE source_mode = %s",
                    ("SIMULATED",)) or 0
            except Exception as exc:      # pragma: no cover - defensive
                log.debug("Could not count simulated rows in %s: %s", table, exc)

    def _system(self, snap: DashboardSnapshot) -> None:
        if self.platform is not None and getattr(self.platform, "health", None):
            sample = self.platform.health.last_sample
            if sample:
                snap.cpu_percent = sample.get("cpu_percent", 0.0)
                snap.memory_percent = sample.get("memory_percent", 0.0)
                snap.disk_percent = sample.get("disk_percent", 0.0)
                return
        latest = self.repos.status.latest()
        if latest:
            snap.cpu_percent = latest.cpu_percent
            snap.memory_percent = latest.memory_percent
            snap.disk_percent = latest.disk_percent

    def _traffic(self, snap: DashboardSnapshot) -> None:
        capture = getattr(self.platform, "capture_engine", None) if self.platform else None
        if capture is not None and capture.is_running:
            stats = capture.analyzer.snapshot()
            snap.packets_per_second = stats.pps
            snap.bandwidth_bps = stats.bps
            snap.active_flows = stats.active_flows
            snap.protocol_distribution = stats.protocol_counts
            snap.packets_total = capture.analyzer.total_packets
            snap.bytes_total = capture.analyzer.total_bytes
        else:
            snap.protocol_distribution = self.repos.packets.protocol_distribution(
                since=dt.datetime.now() - dt.timedelta(hours=6))
            totals = self.repos.packets.totals(
                since=dt.datetime.now() - dt.timedelta(hours=24))
            snap.packets_total = totals.get("packets", 0)
            snap.bytes_total = totals.get("bytes", 0)

        series = self.repos.traffic.series(minutes=30, limit=180)
        snap.traffic_series = [
            (s.bucket_ts.strftime("%H:%M:%S") if s.bucket_ts else "", s.pps)
            for s in series
        ]
        if not snap.packets_per_second and series:
            snap.packets_per_second = series[-1].pps

    def _inventory(self, snap: DashboardSnapshot, now: dt.datetime) -> None:
        snap.total_hosts = self.repos.hosts.count()
        snap.active_hosts = self.repos.hosts.active_since(now - dt.timedelta(hours=24))
        snap.host_risk = self.repos.hosts.risk_breakdown()

    def _detection(self, snap: DashboardSnapshot, midnight: dt.datetime,
                   hour_ago: dt.datetime) -> None:
        snap.alerts_today = self.repos.alerts.count_since(midnight)
        snap.alerts_hour = self.repos.alerts.count_since(hour_ago)
        snap.alert_severity = self.repos.alerts.severity_breakdown(since=midnight)
        snap.alert_timeline = [
            (row["bucket"][-8:-3] if row.get("bucket") else "", int(row["total"]))
            for row in self.repos.alerts.timeline(hours=24, bucket="hour")
        ]
        snap.top_attackers = self.repos.alerts.top_attackers(limit=8, since=midnight)
        snap.top_targets = self.repos.alerts.top_targets(limit=8, since=midnight)
        snap.attack_categories = self.repos.alerts.category_breakdown(
            since=midnight, limit=10)
        snap.recent_alerts = self.repos.alerts.recent(limit=15)

    def _assessment(self, snap: DashboardSnapshot, midnight: dt.datetime) -> None:
        snap.last_scan = self.repos.scans.latest()
        snap.scans_today = self.repos.scans.count({}) and len(
            self.repos.scans.history(since=midnight, limit=200))
        snap.vulnerability_severity = self.repos.scans.vulnerability_breakdown()
        snap.open_vulnerabilities = sum(snap.vulnerability_severity.values())
        snap.recent_vulnerabilities = self.repos.scans.recent_vulnerabilities(limit=10)

    def _threats(self, snap: DashboardSnapshot) -> None:
        snap.recent_threats = self.repos.threats.top_risk(limit=10)
        if self.platform is not None and getattr(self.platform, "recommender", None):
            snap.mitigation_coverage = self.platform.recommender.coverage()

    def _activity(self, snap: DashboardSnapshot) -> None:
        snap.recent_logs = self.repos.logs.recent_activity(limit=15)
        if self.platform and getattr(self.platform, "auth", None):
            context = self.platform.auth.context
            if context and context.user_id:
                snap.notifications = self.repos.notifications.unread_count(
                    context.user_id)

    # ------------------------------------------------------------ persist --
    def record_status(self, snap: Optional[DashboardSnapshot] = None) -> None:
        """Write a health sample so the dashboard has a history to chart."""
        snap = snap or self._last or self.snapshot()
        try:
            self.repos.status.record({
                "cpu_percent": snap.cpu_percent,
                "memory_percent": snap.memory_percent,
                "disk_percent": snap.disk_percent,
                "db_status": snap.db_status,
                "capture_status": snap.capture_status,
                "ids_status": snap.ids_status,
                "scan_status": snap.scan_status,
                "packets_total": snap.packets_total,
                "packets_per_second": snap.packets_per_second,
                "alerts_today": snap.alerts_today,
                "active_hosts": snap.active_hosts,
                "open_threats": snap.open_threats,
                "threat_level": str(snap.threat_level),
                "threat_score": snap.threat_score,
            })
        except Exception:
            log.debug("Failed to record system status sample", exc_info=True)

    @property
    def last(self) -> Optional[DashboardSnapshot]:
        return self._last

    # ------------------------------------------------------------ metrics --
    def performance_metrics(self, hours: int = 24) -> Dict[str, Any]:
        """The performance-metrics panel: accuracy, latency, throughput.

        Accuracy figures come from analyst verdicts recorded against alerts and
        threats. With no verdicts recorded they are reported as unavailable
        rather than as a fabricated 100% -- a detection system that grades its
        own homework teaches the wrong lesson.
        """
        since = dt.datetime.now() - dt.timedelta(hours=hours)
        accuracy = self.repos.feedback.accuracy(since=since)
        scan_stats = self.repos.scans.statistics(since=since)
        packet_totals = self.repos.packets.totals(since=since)

        alerts = self.repos.alerts.count_since(since)
        threats = len(self.repos.threats.search(since=since, limit=1000))

        return {
            "window_hours": hours,
            "detection": {
                **accuracy,
                "has_ground_truth": accuracy["samples"] > 0,
                "note": ("Computed from analyst verdicts recorded in the threat "
                         "and alert views."
                         if accuracy["samples"] > 0 else
                         "No analyst verdicts recorded yet -- mark alerts as true "
                         "or false positives to populate these figures."),
            },
            "volume": {
                "alerts": alerts,
                "threats": threats,
                "packets_processed": packet_totals.get("packets", 0),
                "bytes_processed": packet_totals.get("bytes", 0),
                "scans": scan_stats.get("scans", 0),
                "hosts_assessed": scan_stats.get("hosts_up", 0),
                "findings": scan_stats.get("vulns", 0),
            },
            "efficiency": {
                "mean_scan_seconds": round(scan_stats.get("avg_duration", 0.0), 1),
                "alerts_per_hour": round(alerts / max(1, hours), 2),
                "threats_per_hour": round(threats / max(1, hours), 2),
                "correlation_ratio": round(threats / alerts, 3) if alerts else 0.0,
                "peak_pps": self.repos.traffic.peak_pps(minutes=hours * 60),
                "average_pps": round(self.repos.traffic.average_pps(minutes=hours * 60), 2),
            },
            "coverage": (self.platform.recommender.coverage()
                         if self.platform and getattr(self.platform, "recommender", None)
                         else {}),
        }
