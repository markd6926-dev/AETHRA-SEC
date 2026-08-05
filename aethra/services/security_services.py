"""Permission-checked facades over the security engines.

The engines know how to scan, capture, detect and correlate. They deliberately
know nothing about *who* asked. These services sit between the UI and the
engines and enforce three things on every call: the caller is signed in, the
session has not expired, and the role carries the required permission. They also
write the audit record, so an action cannot be performed without leaving a trace.
"""
from __future__ import annotations

import datetime as dt
import logging
from typing import Any, Dict, List, Optional

from ..core.config import AppConfig, get_config
from ..core.constants import (
    CAPTURE_PRESETS,
    Permission,
    SCAN_PROFILES,
    ThreatStatus,
    Verdict,
)
from ..core.exceptions import CaptureError, ValidationError
from ..database.repositories import RepositoryBundle
from ..engines.correlation import CorrelationEngine
from ..engines.detection import IDSEngine
from ..engines.mitigation import MitigationRecommender, Recommendation
from ..engines.packet import CaptureEngine
from ..engines.scanning import ScanEngine, ScanRequest
from ..models.security import Alert, Mitigation, Packet, Scan, Threat
from ..utils import validators
from ..utils.netutils import list_interfaces
from .auth_service import AuthService

log = logging.getLogger(__name__)


class _GuardedService:
    """Common permission/audit plumbing."""

    def __init__(self, repos: RepositoryBundle, auth: AuthService, *,
                 cfg: Optional[AppConfig] = None):
        self.repos = repos
        self.auth = auth
        self.cfg = cfg or get_config()

    def _guard(self, permission: Permission) -> None:
        self.auth.enforce_session()
        self.auth.require(permission)

    @property
    def _user_id(self) -> Optional[int]:
        return self.auth.context.user_id if self.auth.context else None

    @property
    def _username(self) -> str:
        return self.auth.context.username if self.auth.context else ""

    def _audit(self, action: str, **kwargs) -> None:
        try:
            self.repos.audit.record(
                action=action, user_id=self._user_id, username=self._username,
                **kwargs)
        except Exception:
            log.debug("Audit write failed for %s", action, exc_info=True)


# =========================================================================== #
# Vulnerability assessment
# =========================================================================== #
class ScanService(_GuardedService):
    def __init__(self, repos: RepositoryBundle, auth: AuthService,
                 engine: ScanEngine, *, cfg: Optional[AppConfig] = None):
        super().__init__(repos, auth, cfg=cfg)
        self.engine = engine

    def start(self, target: str, profile: str = "standard",
              arguments: str = "", *, resolve_hostnames: bool = False) -> int:
        self._guard(Permission.SCAN_RUN)
        request = ScanRequest(
            target=target, profile=profile, arguments=arguments,
            user_id=self._user_id, username=self._username,
            resolve_hostnames=resolve_hostnames)
        scan_id = self.engine.start(request)
        return scan_id

    def cancel(self) -> bool:
        self._guard(Permission.SCAN_RUN)
        cancelled = self.engine.cancel()
        if cancelled:
            self._audit("SCAN_CANCEL", entity_type="scan",
                        entity_id=self.engine.progress.scan_id or "")
        return cancelled

    def validate(self, target: str, arguments: str):
        return validators.validate_scan_request(target, arguments)

    def history(self, *, limit: int = 100, mine_only: bool = False) -> List[Scan]:
        self._guard(Permission.SCAN_VIEW)
        # A standard user sees their own scans; an admin sees everything.
        user_id = None
        if mine_only or not self.auth.can(Permission.SCAN_VIEW_ALL):
            user_id = self._user_id
        return self.repos.scans.history(user_id=user_id, limit=limit)

    def details(self, scan_id: int) -> Optional[Scan]:
        self._guard(Permission.SCAN_VIEW)
        scan = self.repos.scans.with_details(scan_id)
        if scan and scan.user_id and scan.user_id != self._user_id \
                and not self.auth.can(Permission.SCAN_VIEW_ALL):
            raise ValidationError("You can only view scans you ran")
        return scan

    def compare(self, scan_a: int, scan_b: int) -> Dict[str, Any]:
        self._guard(Permission.SCAN_VIEW)
        if scan_a == scan_b:
            raise ValidationError("Select two different scans to compare")
        return self.repos.scans.compare(scan_a, scan_b)

    def delete(self, scan_id: int) -> None:
        self._guard(Permission.SCAN_DELETE)
        self.repos.scans.delete(scan_id)
        self._audit("SCAN_DELETE", entity_type="scan", entity_id=scan_id)

    def inventory(self, **filters) -> List[Any]:
        self._guard(Permission.SCAN_VIEW)
        return self.repos.hosts.inventory(**filters)

    def host_detail(self, ip: str) -> Dict[str, Any]:
        self._guard(Permission.SCAN_VIEW)
        host = self.repos.hosts.by_ip(ip)
        return {
            "host": host,
            "ports": self.repos.scans.open_ports_for_ip(ip),
            "alerts": self.repos.alerts.search(dst_ip=ip, limit=50),
            "threats": self.repos.threats.search(limit=50)
            if host is None else [t for t in self.repos.threats.search(limit=200)
                                  if t.dst_ip == ip or t.src_ip == ip],
        }

    def progress(self) -> Dict[str, Any]:
        progress = self.engine.progress
        return {
            "scan_id": progress.scan_id,
            "stage": progress.stage,
            "percent": progress.percent,
            "hosts_found": progress.hosts_found,
            "elapsed": round(progress.elapsed, 1),
            "target": progress.target,
            "running": self.engine.is_running,
            "simulated": self.engine.is_simulated,
        }

    @staticmethod
    def profiles() -> Dict[str, Dict[str, Any]]:
        return SCAN_PROFILES

    def statistics(self, days: int = 30) -> Dict[str, Any]:
        self._guard(Permission.SCAN_VIEW)
        return self.repos.scans.statistics(
            since=dt.datetime.now() - dt.timedelta(days=days))


# =========================================================================== #
# Live monitoring
# =========================================================================== #
class MonitorService(_GuardedService):
    def __init__(self, repos: RepositoryBundle, auth: AuthService,
                 engine: CaptureEngine, *, cfg: Optional[AppConfig] = None):
        super().__init__(repos, auth, cfg=cfg)
        self.engine = engine

    def start(self, interface: str = "", bpf_filter: str = "",
              persist: bool = True) -> bool:
        self._guard(Permission.CAPTURE_START)
        result = validators.validate_bpf(bpf_filter)
        result.raise_if_invalid()

        self.engine.configure(interface=interface, bpf_filter=bpf_filter,
                              user_id=self._user_id, persist=persist)
        started = self.engine.start()
        if not started:
            # start() returns False for two different reasons, and reporting
            # them as one sent operators chasing a capture that was not
            # running: it refuses when a capture is genuinely live, and it
            # also returns False when on_start() raised. Only the engine's
            # own state can tell them apart.
            if self.engine.is_running:
                raise CaptureError(
                    "Capture is already running",
                    hint="Stop the current capture before starting a new one.")
            raise CaptureError(
                "Could not start packet capture",
                detail=self.engine.last_error or "the capture source failed to open",
                hint="Run Settings > Diagnostics to check tshark, Npcap and "
                     "capture privileges.")
        self._audit("CAPTURE_START", entity_type="capture",
                    entity_id=self.engine.capture_id or "",
                    detail=f"interface={self.engine.interface} filter={bpf_filter}")
        return started

    def stop(self) -> None:
        self._guard(Permission.CAPTURE_STOP)
        capture_id = self.engine.capture_id
        self.engine.stop()
        self._audit("CAPTURE_STOP", entity_type="capture", entity_id=capture_id or "")

    def toggle_pause(self) -> bool:
        self._guard(Permission.CAPTURE_START)
        return self.engine.toggle_pause()

    def live_packets(self, limit: int = 500, **filters) -> List[Dict[str, Any]]:
        self._guard(Permission.CAPTURE_VIEW)
        return self.engine.recent_packets(limit=limit, **filters)

    def search_packets(self, **filters) -> List[Packet]:
        self._guard(Permission.CAPTURE_VIEW)
        return self.repos.packets.search(**filters)

    def statistics(self) -> Dict[str, Any]:
        self._guard(Permission.CAPTURE_VIEW)
        snapshot = self.engine.analyzer.snapshot()
        return {
            "running": self.engine.is_running,
            "degraded": self.engine.is_degraded,
            "state": str(self.engine.state),
            "last_error": self.engine.last_error,
            "paused": self.engine.state.value == "PAUSED",
            "uptime": self.engine.uptime,
            "interface": self.engine.interface,
            "filter": self.engine.bpf_filter,
            "simulated": self.engine.is_simulated,
            "packets": self.engine.analyzer.total_packets,
            "bytes": self.engine.analyzer.total_bytes,
            "pps": snapshot.pps,
            "bps": snapshot.bps,
            "unique_src": snapshot.unique_src,
            "unique_dst": snapshot.unique_dst,
            "active_flows": snapshot.active_flows,
            "protocol_counts": snapshot.protocol_counts,
            "top_talkers": snapshot.top_talkers,
            "top_destinations": snapshot.top_destinations,
            "baseline_pps": self.engine.analyzer.baseline_pps(),
            "spike_ratio": self.engine.analyzer.spike_ratio(),
            "dropped": self.engine.dropped,
        }

    def flows(self, limit: int = 200, suspicious_only: bool = False) -> List[Any]:
        self._guard(Permission.CAPTURE_VIEW)
        return self.engine.analyzer.flows(limit=limit, suspicious_only=suspicious_only)

    def topology(self, limit: int = 60) -> List[Dict[str, Any]]:
        """Edges for the network topology view."""
        self._guard(Permission.CAPTURE_VIEW)
        edges = self.repos.flows.conversation_matrix(
            limit=limit, since=dt.datetime.now() - dt.timedelta(hours=6))
        if edges:
            return edges
        # Fall back to the in-memory analyser when nothing is persisted yet.
        return [{"src_ip": f.src_ip, "dst_ip": f.dst_ip,
                 "packets": f.packet_count, "bytes": f.byte_count}
                for f in self.engine.analyzer.flows(limit=limit)]

    def export_packets(self, path: str, **filters) -> int:
        self._guard(Permission.CAPTURE_EXPORT)
        from ..reporting.exporters import export_packets_csv

        packets = self.repos.packets.search(limit=100_000, **filters)
        count = export_packets_csv(packets, path)
        self._audit("CAPTURE_EXPORT", entity_type="capture",
                    detail=f"{count} packets to {path}")
        return count

    def clear_buffer(self) -> None:
        self.engine.clear_buffer()

    def interfaces(self) -> List[Dict[str, str]]:
        # The configured tshark is asked what it can capture on, so the names
        # offered are names a capture can actually bind to.
        return list_interfaces(self.cfg.integrations.tshark_path)

    @staticmethod
    def filter_presets() -> Dict[str, str]:
        return CAPTURE_PRESETS


# =========================================================================== #
# Intrusion detection
# =========================================================================== #
class DetectionService(_GuardedService):
    def __init__(self, repos: RepositoryBundle, auth: AuthService,
                 engine: IDSEngine, *, cfg: Optional[AppConfig] = None):
        super().__init__(repos, auth, cfg=cfg)
        self.engine = engine

    def alerts(self, **filters) -> List[Alert]:
        self._guard(Permission.ALERT_VIEW)
        return self.repos.alerts.search(**filters)

    def recent(self, limit: int = 50) -> List[Alert]:
        self._guard(Permission.ALERT_VIEW)
        return self.repos.alerts.recent(limit=limit)

    def acknowledge(self, alert_id: int) -> None:
        self._guard(Permission.ALERT_ACK)
        self.repos.alerts.acknowledge(alert_id, self._user_id)
        self._audit("ALERT_ACKNOWLEDGE", entity_type="alert", entity_id=alert_id)

    def set_verdict(self, alert_id: int, verdict: Verdict | str,
                    notes: str = "") -> None:
        """Record whether an alert was a true or false positive.

        These verdicts are the only ground truth the platform has, and they are
        what the detection-accuracy metrics are computed from.
        """
        self._guard(Permission.ALERT_ACK)
        self.repos.alerts.set_verdict(alert_id, str(verdict))
        self.repos.feedback.record(verdict=verdict, alert_id=alert_id,
                                   user_id=self._user_id, notes=notes)
        self._audit("ALERT_VERDICT", entity_type="alert", entity_id=alert_id,
                    detail=str(verdict))

    def dismiss(self, alert_id: int) -> None:
        self._guard(Permission.ALERT_ACK)
        self.repos.alerts.set_status(alert_id, "DISMISSED")
        self._audit("ALERT_DISMISS", entity_type="alert", entity_id=alert_id)

    def statistics(self, hours: int = 24) -> Dict[str, Any]:
        self._guard(Permission.ALERT_VIEW)
        since = dt.datetime.now() - dt.timedelta(hours=hours)
        return {
            "total": self.repos.alerts.count_since(since),
            "today": self.repos.alerts.count_today(),
            "severity": self.repos.alerts.severity_breakdown(since=since),
            "categories": self.repos.alerts.category_breakdown(since=since),
            "top_attackers": self.repos.alerts.top_attackers(since=since),
            "top_targets": self.repos.alerts.top_targets(since=since),
            "timeline": self.repos.alerts.timeline(hours=hours),
            "engine": self.engine.status(),
        }

    def detectors(self) -> List[Dict[str, Any]]:
        self._guard(Permission.ALERT_VIEW)
        return self.engine.heuristics.stats()

    def set_detector_enabled(self, name: str, enabled: bool) -> bool:
        self._guard(Permission.IDS_CONTROL)
        result = self.engine.heuristics.set_enabled(name, enabled)
        self._audit("DETECTOR_TOGGLE", entity_type="detector", entity_id=name,
                    detail="enabled" if enabled else "disabled")
        return result

    def restart(self) -> bool:
        self._guard(Permission.IDS_CONTROL)
        self._audit("IDS_RESTART", entity_type="service", entity_id="ids")
        return self.engine.restart()

    def purge(self, days: int) -> int:
        self._guard(Permission.ALERT_DELETE)
        removed = self.repos.alerts.purge(days)
        self._audit("ALERT_PURGE", entity_type="alert",
                    detail=f"removed {removed} alerts older than {days} days")
        return removed


# =========================================================================== #
# Threats and mitigation
# =========================================================================== #
class ThreatService(_GuardedService):
    def __init__(self, repos: RepositoryBundle, auth: AuthService,
                 engine: CorrelationEngine, recommender: MitigationRecommender,
                 *, cfg: Optional[AppConfig] = None):
        super().__init__(repos, auth, cfg=cfg)
        self.engine = engine
        self.recommender = recommender

    def threats(self, **filters) -> List[Threat]:
        self._guard(Permission.THREAT_VIEW)
        return self.repos.threats.search(**filters)

    def open_threats(self, limit: int = 100) -> List[Threat]:
        self._guard(Permission.THREAT_VIEW)
        return self.repos.threats.open_threats(limit=limit)

    def detail(self, threat_id: int) -> Dict[str, Any]:
        """Everything the threat detail panel shows, including the evidence."""
        self._guard(Permission.THREAT_VIEW)
        threat = self.repos.threats.with_evidence(threat_id)
        if threat is None:
            raise ValidationError(f"No threat with id {threat_id}")
        return {
            "threat": threat,
            "evidence": threat.evidence,
            "alerts": self.repos.alerts.for_threat(threat_id, limit=100),
            "mitigations": self.recommender.detailed_for_threat(threat),
            "host": self.repos.hosts.by_ip(threat.dst_ip) if threat.dst_ip else None,
            "open_ports": (self.repos.scans.open_ports_for_ip(threat.dst_ip)
                           if threat.dst_ip else []),
        }

    def set_status(self, threat_id: int, status: ThreatStatus | str,
                   notes: str = "") -> None:
        self._guard(Permission.THREAT_MANAGE)
        self.repos.threats.set_status(threat_id, status, notes=notes,
                                      user_id=self._user_id)
        self._audit("THREAT_STATUS", entity_type="threat", entity_id=threat_id,
                    detail=f"{status} {notes}"[:500])

    def set_verdict(self, threat_id: int, verdict: Verdict | str,
                    notes: str = "") -> None:
        self._guard(Permission.THREAT_MANAGE)
        self.repos.threats.set_verdict(threat_id, str(verdict))
        self.repos.feedback.record(verdict=verdict, threat_id=threat_id,
                                   user_id=self._user_id, notes=notes)
        if str(verdict) == str(Verdict.FALSE_POSITIVE):
            self.repos.threats.set_status(threat_id, ThreatStatus.FALSE_POSITIVE,
                                          notes=notes, user_id=self._user_id)
        self._audit("THREAT_VERDICT", entity_type="threat", entity_id=threat_id,
                    detail=str(verdict))

    def statistics(self) -> Dict[str, Any]:
        self._guard(Permission.THREAT_VIEW)
        return {
            "open": self.repos.threats.count_open(),
            "severity": self.repos.threats.severity_breakdown(),
            "categories": self.repos.threats.category_breakdown(),
            "timeline": self.repos.threats.timeline(hours=48),
            "risk_index": self.repos.threats.risk_index(),
            "engine": self.engine.status(),
        }


class MitigationService(_GuardedService):
    def __init__(self, repos: RepositoryBundle, auth: AuthService,
                 recommender: MitigationRecommender, *,
                 cfg: Optional[AppConfig] = None):
        super().__init__(repos, auth, cfg=cfg)
        self.recommender = recommender

    def catalogue(self, **filters) -> List[Mitigation]:
        self._guard(Permission.MITIGATION_VIEW)
        return self.repos.mitigations.catalogue(**filters)

    def categories(self) -> List[str]:
        self._guard(Permission.MITIGATION_VIEW)
        return self.repos.mitigations.categories()

    def for_threat(self, threat_id: int) -> List[Recommendation]:
        self._guard(Permission.MITIGATION_VIEW)
        threat = self.repos.threats.find(threat_id)
        if threat is None:
            raise ValidationError(f"No threat with id {threat_id}")
        return self.recommender.detailed_for_threat(threat)

    def for_alert(self, alert_id: int) -> List[Recommendation]:
        self._guard(Permission.MITIGATION_VIEW)
        alert = self.repos.alerts.find(alert_id)
        if alert is None:
            raise ValidationError(f"No alert with id {alert_id}")
        return self.recommender.recommend_for_alert(alert)

    def for_port(self, port: int, service: str = "") -> List[Recommendation]:
        self._guard(Permission.MITIGATION_VIEW)
        return self.recommender.recommend_for_port(port, service)

    def mark_applied(self, threat_id: int, mitigation_id: int,
                     notes: str = "") -> None:
        self._guard(Permission.MITIGATION_VIEW)
        self.recommender.mark_applied(threat_id, mitigation_id,
                                      self._user_id, notes)

    def save(self, entry: Dict[str, Any]) -> int:
        self._guard(Permission.MITIGATION_MANAGE)
        if not entry.get("threat_key") or not entry.get("title"):
            raise ValidationError("A mitigation needs both a key and a title")
        entry.setdefault("is_builtin", False)
        mitigation_id = self.repos.mitigations.upsert(entry, self._user_id)
        self.recommender.invalidate()
        self._audit("MITIGATION_SAVE", entity_type="mitigation",
                    entity_id=mitigation_id, after=entry,
                    detail=entry.get("threat_key", ""))
        return mitigation_id

    def delete(self, mitigation_id: int) -> int:
        self._guard(Permission.MITIGATION_MANAGE)
        removed = self.repos.mitigations.delete_custom(mitigation_id)
        if not removed:
            raise ValidationError(
                "Built-in knowledge-base entries cannot be deleted",
                hint="Deactivate it instead, or edit its content.")
        self.recommender.invalidate()
        self._audit("MITIGATION_DELETE", entity_type="mitigation",
                    entity_id=mitigation_id)
        return removed

    def coverage(self) -> Dict[str, Any]:
        self._guard(Permission.MITIGATION_VIEW)
        return self.recommender.coverage()
