"""The scanning engine.

Owns the full lifecycle of a vulnerability assessment: validate the request,
run Nmap on a worker thread, score every finding, persist everything, and
announce the results so the correlation engine and the dashboard can react.

Only one scan runs at a time by design -- concurrent Nmap runs against the same
lab segment produce misleading results and hammer fragile equipment.
"""
from __future__ import annotations

import logging
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional

from ...core.config import AppConfig, get_config
from ...core.constants import (
    DEFAULT_SCAN_PROFILE,
    SCAN_PROFILES,
    ScanStatus,
    Severity,
    SourceMode,
    Topic,
)
from ...core.event_bus import EventBus, get_bus
from ...core.exceptions import AethraError, ScanError, ValidationError
from ...database.repositories import RepositoryBundle
from ...models.security import Scan
from ...utils import validators
from ...utils.netutils import count_targets, hostname_for
from . import risk
from .nmap_adapter import BaseNmapAdapter, build_adapter

log = logging.getLogger(__name__)


@dataclass
class ScanRequest:
    target: str
    profile: str = DEFAULT_SCAN_PROFILE
    arguments: str = ""
    user_id: Optional[int] = None
    username: str = ""
    resolve_hostnames: bool = False
    notes: str = ""

    def resolved_arguments(self) -> str:
        if self.arguments:
            return self.arguments
        return SCAN_PROFILES.get(self.profile, SCAN_PROFILES[DEFAULT_SCAN_PROFILE])["arguments"]


@dataclass
class ScanProgress:
    scan_id: Optional[int] = None
    stage: str = "idle"
    percent: float = 0.0
    hosts_found: int = 0
    started_at: float = 0.0
    target: str = ""

    @property
    def elapsed(self) -> float:
        return time.time() - self.started_at if self.started_at else 0.0


class ScanEngine:
    """Runs vulnerability assessments and persists the results."""

    def __init__(self, repos: RepositoryBundle, *, cfg: Optional[AppConfig] = None,
                 bus: Optional[EventBus] = None,
                 adapter: Optional[BaseNmapAdapter] = None):
        self.repos = repos
        self.cfg = cfg or get_config()
        self.bus = bus or get_bus()
        self._adapter = adapter
        self._thread: Optional[threading.Thread] = None
        self._lock = threading.RLock()
        self.progress = ScanProgress()
        self.last_result: Optional[Dict[str, Any]] = None

    # ------------------------------------------------------------ adapter --
    @property
    def adapter(self) -> BaseNmapAdapter:
        if self._adapter is None:
            self._adapter = build_adapter(self.cfg)
        return self._adapter

    @property
    def source_mode(self) -> SourceMode:
        return self.adapter.source_mode

    @property
    def unavailable_reason(self) -> str:
        """Why the scanner cannot run, or "" when it can.

        Non-empty means neither real nor simulated: Nmap is missing and
        simulation is switched off, so there is nothing to fall back to.
        """
        try:
            self.adapter
            return ""
        except AethraError as exc:
            return exc.message
        except Exception as exc:                 # pragma: no cover - defensive
            return str(exc)

    @property
    def is_simulated(self) -> bool:
        """Whether findings would be generated rather than observed.

        A status question, so it answers rather than raising. When the adapter
        cannot be built at all the answer is False -- an absent scanner is
        unavailable, not simulating, and reporting it as simulated would put a
        "generated data" badge on a subsystem that is producing no data at all.
        Ask :attr:`unavailable_reason` for that case.
        """
        try:
            return self.adapter.source_mode == SourceMode.SIMULATED
        except Exception:
            return False

    def availability(self) -> Dict[str, Any]:
        """Describe the scanner without ever raising.

        This is what the health monitor and the diagnostics screen call, so it
        has to survive the case it exists to report. Building the adapter
        raises when the tool is missing and simulation is disallowed -- letting
        that escape took down the health service every cycle, which is the
        wrong way round: a monitor must not die because the thing it monitors
        is broken.
        """
        info = BaseNmapAdapter.availability()
        try:
            info["mode"] = str(self.source_mode)
        except Exception as exc:
            info["mode"] = "UNAVAILABLE"
            info["error"] = getattr(exc, "message", str(exc))
        return info

    # ------------------------------------------------------------- status --
    @property
    def is_running(self) -> bool:
        return bool(self._thread and self._thread.is_alive())

    def cancel(self) -> bool:
        if not self.is_running:
            return False
        self.adapter.cancel()
        log.info("Scan cancellation requested")
        return True

    # -------------------------------------------------------------- start --
    def start(self, request: ScanRequest) -> int:
        """Validate and launch a scan. Returns the new scan id."""
        with self._lock:
            if self.is_running:
                raise ScanError(
                    "A scan is already running",
                    hint="Wait for it to finish or cancel it from the scan view.")

            arguments = request.resolved_arguments()
            result = validators.validate_scan_request(request.target, arguments)
            result.raise_if_invalid()

            scan_id = self.repos.scans.create(
                user_id=request.user_id,
                target=request.target.strip(),
                arguments=arguments,
                scan_type=request.profile,
                profile=request.profile,
                source_mode=self.source_mode,
            )
            self.progress = ScanProgress(
                scan_id=scan_id, stage="starting", percent=0.0,
                started_at=time.time(), target=request.target)

            self.repos.logs.write(
                level="INFO", category="SCAN", source="scan_engine",
                user_id=request.user_id,
                message=f"Scan #{scan_id} started against {request.target}",
                details={"arguments": arguments, "profile": request.profile,
                         "mode": str(self.source_mode)})
            self.repos.audit.record(
                action="SCAN_START", user_id=request.user_id,
                username=request.username, entity_type="scan", entity_id=scan_id,
                detail=f"target={request.target} args={arguments}")

            self.bus.publish(Topic.SCAN_STARTED, {
                "scan_id": scan_id,
                "target": request.target,
                "profile": request.profile,
                "arguments": arguments,
                "estimated_hosts": count_targets(request.target),
                "source_mode": str(self.source_mode),
            }, source="scan_engine")

            self._thread = threading.Thread(
                target=self._run, args=(scan_id, request, arguments),
                name=f"aethra-scan-{scan_id}", daemon=True)
            self._thread.start()
            return scan_id

    def run_sync(self, request: ScanRequest) -> Scan:
        """Blocking variant, used by tests and the CLI."""
        scan_id = self.start(request)
        if self._thread:
            self._thread.join()
        return self.repos.scans.with_details(scan_id)

    # ---------------------------------------------------------- execution --
    def _run(self, scan_id: int, request: ScanRequest, arguments: str) -> None:
        started = time.time()
        try:
            raw = self.adapter.scan(
                request.target, arguments,
                progress=lambda stage, pct: self._emit_progress(scan_id, stage, pct))

            if self.adapter.cancelled:
                self.repos.scans.cancel(scan_id)
                self.bus.publish(Topic.SCAN_FAILED, {
                    "scan_id": scan_id, "error": "Cancelled by operator"},
                    source="scan_engine")
                return

            summary = self._persist(scan_id, request, raw)
            duration = raw.get("duration") or (time.time() - started)

            self.repos.scans.complete(
                scan_id,
                hosts_total=summary["hosts_total"],
                hosts_up=summary["hosts_up"],
                ports_open=summary["ports_open"],
                vulns_found=summary["vulns_found"],
                max_severity=str(summary["max_severity"]),
                risk_score=summary["risk_score"],
                duration=duration,
                command_line=raw.get("command_line", ""),
                nmap_version=raw.get("nmap_version", ""),
            )

            self.repos.logs.write(
                level="INFO", category="SCAN", source="scan_engine",
                user_id=request.user_id,
                message=(f"Scan #{scan_id} completed: {summary['hosts_up']} hosts up, "
                         f"{summary['ports_open']} open ports, "
                         f"{summary['vulns_found']} findings"),
                details=summary)

            self.last_result = {**summary, "scan_id": scan_id,
                                "warning": raw.get("warning", "")}
            self.progress.stage = "complete"
            self.progress.percent = 100.0

            self.bus.publish(Topic.SCAN_COMPLETED, {
                "scan_id": scan_id,
                "target": request.target,
                "duration": duration,
                "source_mode": raw.get("source_mode"),
                "warning": raw.get("warning", ""),
                **summary,
            }, source="scan_engine")

            if summary["max_severity"] in (Severity.CRITICAL, Severity.HIGH):
                self.repos.notifications.broadcast(
                    title=f"Scan #{scan_id} found {summary['max_severity']} risk",
                    body=(f"{summary['vulns_found']} findings across "
                          f"{summary['hosts_up']} hosts on {request.target}"),
                    severity=str(summary["max_severity"]),
                    link_view="vulnerability", link_id=scan_id)

        except (ScanError, ValidationError) as exc:
            self._fail(scan_id, request, exc.user_message())
        except Exception as exc:                     # pragma: no cover - defensive
            log.exception("Scan #%s crashed", scan_id)
            self._fail(scan_id, request, str(exc))

    def _fail(self, scan_id: int, request: ScanRequest, message: str) -> None:
        self.repos.scans.fail(scan_id, message)
        self.repos.logs.write(
            level="ERROR", category="SCAN", source="scan_engine",
            user_id=request.user_id,
            message=f"Scan #{scan_id} failed: {message}")
        self.progress.stage = "failed"
        self.bus.publish(Topic.SCAN_FAILED, {
            "scan_id": scan_id, "error": message, "target": request.target},
            source="scan_engine")

    def _emit_progress(self, scan_id: int, stage: str, percent: float) -> None:
        self.progress.stage = stage
        self.progress.percent = round(percent, 1)
        self.bus.publish(Topic.SCAN_PROGRESS, {
            "scan_id": scan_id, "stage": stage, "percent": round(percent, 1),
            "elapsed": round(self.progress.elapsed, 1),
        }, source="scan_engine")

    # ------------------------------------------------------- persistence --
    def _persist(self, scan_id: int, request: ScanRequest,
                 raw: Dict[str, Any]) -> Dict[str, Any]:
        hosts = raw.get("hosts", [])
        assessments: List[risk.Assessment] = []
        total_open = 0
        total_vulns = 0
        max_severity = Severity.INFO

        for host in hosts:
            ip = host.get("ip_address", "")
            if not ip:
                continue

            hostname = host.get("hostname", "")
            if not hostname and request.resolve_hostnames:
                hostname = hostname_for(ip)

            # Score every port, then the host as a whole.
            port_rows: List[Dict[str, Any]] = []
            for port in host.get("ports", []):
                assessment = risk.assess_port(
                    port.get("port_number", 0), port.get("protocol", "tcp"),
                    port.get("service_name", ""), port.get("product", ""),
                    port.get("version", ""), port.get("state", "open"),
                    port.get("extra_info", ""))
                port_rows.append({
                    **port,
                    "risk_level": str(assessment.severity),
                    "risk_score": assessment.score,
                    "recommended_action": assessment.action,
                    "banner": port.get("script_output", ""),
                    "_assessment": assessment,
                })

            host_assessment = risk.assess_host(
                [{k: v for k, v in p.items() if not k.startswith("_")}
                 for p in port_rows],
                os_name=host.get("os_name", ""), hostname=hostname)
            assessments.append(host_assessment)

            inventory = self.repos.hosts.upsert(
                ip,
                hostname=hostname,
                mac_address=host.get("mac_address", ""),
                vendor=host.get("vendor", ""),
                os_name=host.get("os_name", ""),
                os_accuracy=host.get("os_accuracy"),
                device_type=host.get("device_type", ""),
                last_scan_id=scan_id,
            )
            self.repos.hosts.set_risk(
                inventory.id, host_assessment.score,
                str(host_assessment.severity), len(port_rows))

            scan_host_id = self.repos.scans.add_host(scan_id, {
                "host_id": inventory.id,
                "ip_address": ip,
                "hostname": hostname,
                "mac_address": host.get("mac_address", ""),
                "vendor": host.get("vendor", ""),
                "state": host.get("state", "up"),
                "latency_ms": host.get("latency_ms"),
                "os_name": host.get("os_name", ""),
                "os_accuracy": host.get("os_accuracy"),
                "open_ports": len(port_rows),
                "closed_ports": host.get("closed_ports", 0),
                "filtered_ports": host.get("filtered_ports", 0),
                "risk_score": host_assessment.score,
                "risk_level": str(host_assessment.severity),
                "recommended_action": host_assessment.action,
            })

            if port_rows:
                self.repos.scans.add_ports(
                    scan_host_id,
                    [{k: v for k, v in p.items() if not k.startswith("_")}
                     for p in port_rows])
                total_open += len(port_rows)

            # Collect findings from both the individual ports and the host.
            findings: List[Dict[str, Any]] = list(host_assessment.vulnerabilities)
            for port in port_rows:
                findings.extend(port["_assessment"].vulnerabilities)
            findings = _dedupe_findings(findings)
            if findings:
                self.repos.scans.add_vulnerabilities(
                    scan_host_id, inventory.id, findings)
                total_vulns += len(findings)

            if host_assessment.severity.score > max_severity.score:
                max_severity = host_assessment.severity

            self.bus.publish(Topic.SCAN_HOST_FOUND, {
                "scan_id": scan_id,
                "scan_host_id": scan_host_id,
                "ip_address": ip,
                "hostname": hostname,
                "os_name": host.get("os_name", ""),
                "open_ports": len(port_rows),
                "risk_level": str(host_assessment.severity),
                "risk_score": host_assessment.score,
                "threat_keys": host_assessment.threat_keys,
                "findings": len(findings),
            }, source="scan_engine")

            self.progress.hosts_found += 1

        score, severity = risk.scan_risk(assessments)
        return {
            "hosts_total": len(hosts),
            "hosts_up": sum(1 for h in hosts if h.get("state") == "up"),
            "ports_open": total_open,
            "vulns_found": total_vulns,
            "max_severity": max_severity if max_severity.score >= severity.score else severity,
            "risk_score": score,
        }

    # ----------------------------------------------------------- queries --
    def history(self, *, user_id: Optional[int] = None, limit: int = 50) -> List[Scan]:
        return self.repos.scans.history(user_id=user_id, limit=limit)

    def details(self, scan_id: int) -> Optional[Scan]:
        return self.repos.scans.with_details(scan_id)

    def compare(self, scan_a: int, scan_b: int) -> Dict[str, Any]:
        return self.repos.scans.compare(scan_a, scan_b)

    @staticmethod
    def profiles() -> Dict[str, Dict[str, Any]]:
        return SCAN_PROFILES


def _dedupe_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Collapse duplicate findings, keeping the highest-severity instance."""
    best: Dict[str, Dict[str, Any]] = {}
    for finding in findings:
        key = f"{finding.get('vuln_key')}::{finding.get('title')}"
        current = best.get(key)
        if current is None:
            best[key] = finding
            continue
        if float(finding.get("cvss_score") or 0) > float(current.get("cvss_score") or 0):
            best[key] = finding
    return list(best.values())
