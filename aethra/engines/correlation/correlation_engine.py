"""The threat correlation engine.

Subscribes to alerts, scans and traffic statistics; gathers the supporting
evidence each rule needs; runs the rules; and turns their conclusions into
persistent threats with narratives, evidence trails and mitigation
recommendations attached.

Deduplication matters as much as detection here. A brute-force attack lasting
ten minutes produces hundreds of alerts. Left alone that becomes hundreds of
"threats" and the analyst learns to ignore the threat list. Instead the engine
recognises the ongoing attack by its identity key and *updates* the existing
threat: bumping counts, raising severity as it escalates, extending the last-seen
time. One attack, one row, a rising risk score.
"""
from __future__ import annotations

import datetime as dt
import logging
import threading
from typing import Any, Dict, List, Optional

from ...core.config import AppConfig, get_config
from ...core.constants import (
    AttackCategory,
    Severity,
    ThreatStatus,
    Topic,
)
from ...core.event_bus import Event, EventBus, get_bus
from ...core.service import BackgroundService
from ...database.repositories import RepositoryBundle
from ...models.security import Threat
from ...utils.concurrency import Throttle
from ..mitigation.recommender import MitigationRecommender
from .rules import (
    CorrelationContext,
    CorrelationRule,
    DEFAULT_RULES,
    ThreatCandidate,
)

log = logging.getLogger(__name__)


class CorrelationEngine(BackgroundService):
    """Turns multi-source evidence into a small number of meaningful threats."""

    display_name = "Threat Correlation"
    interval = 5.0

    def __init__(self, repos: RepositoryBundle, *, cfg: Optional[AppConfig] = None,
                 bus: Optional[EventBus] = None,
                 rules: Optional[List[CorrelationRule]] = None,
                 recommender: Optional[MitigationRecommender] = None):
        super().__init__("correlation", bus=bus or get_bus())
        self.repos = repos
        self.cfg = cfg or get_config()
        self.rules = list(rules or DEFAULT_RULES)
        self.recommender = recommender or MitigationRecommender(repos)

        self.window_minutes = 15
        self.min_confidence = 40
        self._notify_throttle = Throttle(300.0)
        self._lock = threading.RLock()
        self._latest_traffic: Dict[str, Any] = {}
        self.capture_id: Optional[int] = None

        self.threats_created = 0
        self.threats_updated = 0
        self.evaluations = 0

        self._subscribed = False

    # ---------------------------------------------------------- lifecycle --
    def on_start(self) -> None:
        self._load_settings()
        if not self._subscribed:
            self.bus.subscribe(Topic.ALERT_RAISED, self._on_alert)
            self.bus.subscribe(Topic.SCAN_COMPLETED, self._on_scan)
            self.bus.subscribe(Topic.CAPTURE_STATS, self._on_traffic)
            self.bus.subscribe(Topic.CAPTURE_STARTED, self._on_capture_started)
            self._subscribed = True
        self.repos.logs.write(
            level="INFO", category="CORRELATION", source="correlation_engine",
            message=f"Correlation engine started with {len(self.rules)} rules")

    def on_stop(self) -> None:
        self.repos.logs.write(
            level="INFO", category="CORRELATION", source="correlation_engine",
            message=(f"Correlation engine stopped after {self.threats_created} new "
                     f"and {self.threats_updated} updated threats"))

    def _load_settings(self) -> None:
        try:
            self.window_minutes = int(
                self.repos.settings.get("correlation.window_minutes", 15) or 15)
            self.min_confidence = int(
                self.repos.settings.get("correlation.min_confidence", 40) or 40)
        except Exception:
            pass

    def run_cycle(self) -> None:
        """Periodic housekeeping: age out stale threats, refresh the posture."""
        if self.cycles % 12 == 0:            # once a minute at 5s interval
            self._age_out_threats()
        if self.cycles % 6 == 0:
            self.bus.publish(Topic.DASHBOARD_REFRESH, {
                "reason": "correlation_tick",
                "open_threats": self.repos.threats.count_open(),
                "risk_index": self.repos.threats.risk_index(),
            }, source="correlation")

    # ------------------------------------------------------- subscriptions --
    def _on_capture_started(self, event: Event) -> None:
        self.capture_id = event.get("capture_id")

    def _on_traffic(self, event: Event) -> None:
        if isinstance(event.payload, dict):
            self._latest_traffic = event.payload
            self.capture_id = event.payload.get("capture_id") or self.capture_id

    def _on_alert(self, event: Event) -> None:
        alert = event.payload
        if not isinstance(alert, dict):
            return
        try:
            self.evaluate_alert(alert, alert.get("id"))
        except Exception:
            log.exception("Correlation failed for alert %s", alert.get("id"))

    def _on_scan(self, event: Event) -> None:
        scan_id = event.get("scan_id")
        if not scan_id:
            return
        try:
            self.evaluate_scan(int(scan_id))
        except Exception:
            log.exception("Correlation failed for scan %s", scan_id)

    # -------------------------------------------------------- evaluation --
    def evaluate_alert(self, alert: Dict[str, Any],
                       alert_id: Optional[int] = None) -> Optional[Threat]:
        """Correlate one alert against scan and traffic evidence."""
        ctx = self._build_alert_context(alert, alert_id)
        return self._run_rules(ctx)

    def evaluate_scan(self, scan_id: int) -> List[Threat]:
        """Raise exposure threats for the critical findings in a completed scan."""
        threats: List[Threat] = []
        scan = self.repos.scans.with_details(scan_id)
        if not scan:
            return threats

        for host in scan.hosts:
            for port in host.ports:
                if port.state != "open":
                    continue
                key = _exposure_key(port.port_number)
                if not key:
                    continue
                severity = Severity.coerce(port.risk_level)
                if severity.score < Severity.HIGH.score:
                    continue

                summary = {
                    "threat_key": key,
                    "scan_id": scan_id,
                    "scan_host_id": host.id,
                    "host_id": host.host_id,
                    "ip_address": host.ip_address,
                    "port": port.port_number,
                    "service": port.service_display,
                    "severity": str(severity),
                    "title": f"{port.service_name or 'Service'} exposed on "
                             f"{host.ip_address}:{port.port_number}",
                    "description": port.recommended_action,
                }
                ctx = CorrelationContext(
                    trigger="SCAN", scan_summary=summary,
                    window_minutes=self.window_minutes,
                    capture_id=self.capture_id,
                    packet_count=self._packet_count(
                        dst_ip=host.ip_address, port=port.port_number),
                )
                threat = self._run_rules(ctx)
                if threat:
                    threats.append(threat)

            # Unsupported operating systems are a finding in their own right.
            for vuln in host.vulnerabilities:
                if vuln.vuln_key != "WEAK_SERVICE_VERSION":
                    continue
                if Severity.coerce(vuln.severity).score < Severity.HIGH.score:
                    continue
                summary = {
                    "threat_key": "WEAK_SERVICE_VERSION",
                    "scan_id": scan_id,
                    "scan_host_id": host.id,
                    "host_id": host.host_id,
                    "ip_address": host.ip_address,
                    "port": None,
                    "service": vuln.title,
                    "severity": vuln.severity,
                    "title": vuln.title,
                    "description": vuln.description,
                }
                ctx = CorrelationContext(
                    trigger="SCAN", scan_summary=summary,
                    window_minutes=self.window_minutes,
                    capture_id=self.capture_id)
                threat = self._run_rules(ctx)
                if threat:
                    threats.append(threat)

        if threats:
            log.info("Scan #%s produced %d correlated exposure threats",
                     scan_id, len(threats))
        return threats

    def _build_alert_context(self, alert: Dict[str, Any],
                             alert_id: Optional[int]) -> CorrelationContext:
        src = alert.get("src_ip") or ""
        dst = alert.get("dst_ip") or ""

        related = []
        if src:
            try:
                related = self.repos.alerts.recent_for_pair(
                    src, dst, minutes=self.window_minutes, limit=250)
            except Exception:
                related = []

        open_ports = []
        host = src_host = None
        if dst:
            try:
                open_ports = self.repos.scans.open_ports_for_ip(dst)
                host = self.repos.hosts.by_ip(dst)
            except Exception:
                pass
        if src:
            try:
                src_host = self.repos.hosts.by_ip(src)
            except Exception:
                pass

        return CorrelationContext(
            trigger="ALERT",
            alert=alert,
            alert_id=alert_id,
            related_alerts=related,
            open_ports=open_ports,
            host=host,
            src_host=src_host,
            traffic_stats=self._latest_traffic,
            packet_count=self._packet_count(src_ip=src, dst_ip=dst),
            window_minutes=self.window_minutes,
            capture_id=self.capture_id,
        )

    def _packet_count(self, *, src_ip: str = "", dst_ip: str = "",
                      port: Optional[int] = None) -> int:
        """Packets recorded for this conversation within the correlation window.

        Falls back to counting traffic involving the source alone when the
        exact pair yields nothing -- the batched packet writer may not have
        flushed the most recent second yet, and reporting zero would understate
        the traffic evidence.
        """
        since = dt.datetime.now() - dt.timedelta(minutes=self.window_minutes)
        try:
            paired = self.repos.packets.search(
                src_ip=src_ip, dst_ip=dst_ip, port=port, since=since, limit=1000)
            if paired or not src_ip:
                return len(paired)
            return len(self.repos.packets.search(
                src_ip=src_ip, since=since, limit=1000))
        except Exception:
            return 0

    # ---------------------------------------------------------- rule run --
    def _run_rules(self, ctx: CorrelationContext) -> Optional[Threat]:
        self.evaluations += 1
        best: Optional[ThreatCandidate] = None

        for rule in self.rules:
            try:
                candidate = rule.evaluate(ctx)
            except Exception:
                log.exception("Correlation rule %s failed", rule.name)
                continue
            if candidate is None:
                continue
            if candidate.confidence < self.min_confidence:
                log.debug("Rule %s below confidence threshold (%d%%)",
                          rule.name, candidate.confidence)
                continue
            # Prefer the most confident conclusion; break ties on risk.
            if best is None or (candidate.confidence, candidate.risk_score) > \
                    (best.confidence, best.risk_score):
                best = candidate

        if best is None:
            return None
        return self._commit(best)

    # ------------------------------------------------------------ commit --
    def _commit(self, candidate: ThreatCandidate) -> Optional[Threat]:
        """Create or update the threat, then attach mitigations."""
        with self._lock:
            identity = candidate.identity()
            existing = None
            try:
                existing = self._find_open(identity, candidate)
            except Exception:
                log.exception("Threat lookup failed")

            if existing is not None:
                return self._update_existing(existing, candidate)
            return self._create_new(candidate)

    def _find_open(self, identity: str,
                   candidate: ThreatCandidate) -> Optional[Threat]:
        """Locate a live threat describing the same attack."""
        recent = self.repos.threats.search(
            open_only=True,
            since=dt.datetime.now() - dt.timedelta(minutes=max(30, self.window_minutes * 2)),
            limit=200)
        for threat in recent:
            if (threat.threat_key == candidate.threat_key
                    and (threat.src_ip or "") == (candidate.src_ip or "")
                    and (threat.dst_ip or "") == (candidate.dst_ip or "")
                    and (threat.target_port or None) == (candidate.target_port or None)):
                return threat
        return None

    def _create_new(self, candidate: ThreatCandidate) -> Optional[Threat]:
        try:
            threat_id = self.repos.threats.create({
                "threat_key": candidate.threat_key,
                "title": candidate.title[:255],
                "category": str(candidate.category),
                "severity": str(candidate.severity),
                "risk_score": candidate.risk_score,
                "confidence": candidate.confidence,
                "status": str(ThreatStatus.NEW),
                "summary": candidate.summary[:2000],
                "narrative": candidate.narrative,
                "src_ip": candidate.src_ip,
                "dst_ip": candidate.dst_ip,
                "target_port": candidate.target_port,
                "protocol": candidate.protocol,
                "host_id": candidate.host_id,
                "scan_id": candidate.scan_id,
                "capture_id": candidate.capture_id,
                "correlation_rule": candidate.rule,
                "evidence_json": candidate.evidence_payload(),
                "alert_count": len(candidate.alert_ids),
                "packet_count": candidate.packet_count,
                "scan_signal": candidate.scan_signal,
                "traffic_signal": candidate.traffic_signal,
                "ids_signal": candidate.ids_signal,
            })
        except Exception:
            log.exception("Failed to create threat")
            return None

        self.threats_created += 1

        self.repos.threats.add_evidence(threat_id, [{
            "evidence_type": signal.kind,
            "ref_table": signal.ref_table,
            "ref_id": signal.ref_id,
            "weight": signal.weight,
            "description": signal.description,
            "observed_at": signal.observed_at,
        } for signal in candidate.signals])

        if candidate.alert_ids:
            self.repos.alerts.link_threat(candidate.alert_ids, threat_id)

        threat = self.repos.threats.with_evidence(threat_id)
        mitigations = self.recommender.recommend_for_threat(threat)

        self.repos.logs.write(
            level="WARNING" if candidate.severity in (Severity.CRITICAL, Severity.HIGH)
            else "INFO",
            category="CORRELATION", source="correlation_engine",
            message=f"Threat #{threat_id} raised: {candidate.title}",
            details={"rule": candidate.rule,
                     "confidence": candidate.confidence,
                     "risk_score": candidate.risk_score,
                     "signals": candidate.signal_count})

        self.bus.publish(Topic.THREAT_RAISED, {
            "threat_id": threat_id,
            "threat_key": candidate.threat_key,
            "title": candidate.title,
            "category": str(candidate.category),
            "severity": str(candidate.severity),
            "risk_score": candidate.risk_score,
            "confidence": candidate.confidence,
            "src_ip": candidate.src_ip,
            "dst_ip": candidate.dst_ip,
            "signal_count": candidate.signal_count,
            "narrative": candidate.narrative,
            "mitigation_count": len(mitigations),
        }, source="correlation")

        if mitigations:
            self.bus.publish(Topic.MITIGATION_READY, {
                "threat_id": threat_id,
                "mitigations": [m.threat_key for m in mitigations],
                "primary": mitigations[0].title,
            }, source="correlation")

        if (candidate.severity in (Severity.CRITICAL, Severity.HIGH)
                and self._notify_throttle.should_fire(candidate.identity())):
            try:
                self.repos.notifications.broadcast(
                    title=f"{candidate.severity}: {candidate.title[:100]}",
                    body=candidate.summary[:400],
                    severity=str(candidate.severity),
                    link_view="threats", link_id=threat_id)
            except Exception:
                log.debug("Notification broadcast failed")

        return threat

    def _update_existing(self, existing: Threat,
                         candidate: ThreatCandidate) -> Optional[Threat]:
        """Fold new evidence into an ongoing threat rather than duplicating it."""
        new_alerts = [a for a in candidate.alert_ids]
        severity = candidate.severity if candidate.severity.score > \
            existing.level.score else existing.level
        risk = max(existing.risk_score, candidate.risk_score)

        # An attack that keeps going is worse than one that happened once.
        escalation = min(12.0, len(new_alerts) * 0.4)
        risk = min(100.0, risk + escalation)

        payload: Dict[str, Any] = {
            "severity": str(severity),
            "risk_score": round(risk, 1),
            "confidence": max(existing.confidence, candidate.confidence),
            "last_seen": dt.datetime.now(),
            "scan_signal": existing.scan_signal or candidate.scan_signal,
            "traffic_signal": existing.traffic_signal or candidate.traffic_signal,
            "ids_signal": existing.ids_signal or candidate.ids_signal,
        }
        if candidate.narrative and len(candidate.narrative) > len(existing.narrative or ""):
            payload["narrative"] = candidate.narrative
        if candidate.packet_count > existing.packet_count:
            payload["packet_count"] = candidate.packet_count

        try:
            self.repos.threats.update_threat(existing.id, payload)
            self.repos.threats.bump(
                existing.id, alert_delta=max(0, len(new_alerts) - existing.alert_count))
            if new_alerts:
                self.repos.alerts.link_threat(new_alerts, existing.id)
            # New corroboration may unlock additional recommendations.
            if candidate.signal_count > 1:
                threat = self.repos.threats.with_evidence(existing.id)
                self.recommender.recommend_for_threat(threat)
        except Exception:
            log.exception("Failed to update threat %s", existing.id)
            return None

        self.threats_updated += 1
        self.bus.publish(Topic.THREAT_UPDATED, {
            "threat_id": existing.id,
            "title": existing.title,
            "severity": str(severity),
            "risk_score": round(risk, 1),
            "alert_count": existing.alert_count + len(new_alerts),
        }, source="correlation")
        return self.repos.threats.find(existing.id)

    # -------------------------------------------------------- maintenance --
    def _age_out_threats(self) -> None:
        """Close threats that have shown no activity for a long time.

        An attack that stopped four hours ago and was never investigated is not
        helping anyone by sitting in the NEW queue. It is moved to RESOLVED with
        a note, and the history is preserved for reporting.
        """
        cutoff = dt.datetime.now() - dt.timedelta(hours=6)
        try:
            stale = [t for t in self.repos.threats.open_threats(limit=500)
                     if t.last_seen and t.last_seen < cutoff
                     and t.level.score < Severity.HIGH.score]
            for threat in stale:
                self.repos.threats.set_status(
                    threat.id, ThreatStatus.RESOLVED,
                    notes="Automatically closed: no activity for 6 hours.")
            if stale:
                log.info("Aged out %d inactive low/medium threats", len(stale))
        except Exception:
            log.debug("Threat ageing failed", exc_info=True)

    # ------------------------------------------------------------ queries --
    def open_threats(self, limit: int = 100) -> List[Threat]:
        return self.repos.threats.open_threats(limit=limit)

    def threat_detail(self, threat_id: int) -> Optional[Threat]:
        return self.repos.threats.with_evidence(threat_id)

    def status(self) -> Dict[str, Any]:
        base = super().status()
        base.update({
            "rules": [r.name for r in self.rules],
            "threats_created": self.threats_created,
            "threats_updated": self.threats_updated,
            "evaluations": self.evaluations,
            "window_minutes": self.window_minutes,
            "min_confidence": self.min_confidence,
            "open_threats": self.repos.threats.count_open(),
        })
        return base


def _exposure_key(port: int) -> Optional[str]:
    from ..mitigation.knowledge_base import PORT_TO_KEY
    return PORT_TO_KEY.get(int(port))
