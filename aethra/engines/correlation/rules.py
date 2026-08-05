"""Correlation rules.

A correlation rule looks at evidence from more than one subsystem and decides
whether together it means something that no single subsystem could establish
alone. This is the difference between a tool that shows you three lists and a
platform that tells you what is happening.

The canonical example, and the one the rules below are built around:

* the **scan** knows port 22 is open on 10.0.0.5
* the **traffic monitor** sees 400 SSH connections from one source in a minute
* **Snort** matches a brute-force signature

Any one of those is ambiguous. All three together is an active credential
attack against a confirmed-exposed service, and the confidence should say so.

Each rule returns a :class:`ThreatCandidate` describing what it concluded, how
sure it is, and which signals contributed -- so the UI can show its working.
"""
from __future__ import annotations

import datetime as dt
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from ...core.constants import AttackCategory, Severity
from ...utils.netutils import is_internal


@dataclass
class Signal:
    """One piece of evidence contributing to a threat."""

    kind: str                      # SCAN | TRAFFIC | IDS | HEURISTIC
    description: str
    weight: float = 1.0
    ref_table: str = ""
    ref_id: Optional[int] = None
    observed_at: Optional[dt.datetime] = None
    data: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ThreatCandidate:
    """A rule's conclusion, before deduplication and persistence."""

    threat_key: str
    title: str
    category: AttackCategory
    severity: Severity
    rule: str
    src_ip: str = ""
    dst_ip: str = ""
    target_port: Optional[int] = None
    protocol: str = ""
    signals: List[Signal] = field(default_factory=list)
    summary: str = ""
    narrative: str = ""
    alert_ids: List[int] = field(default_factory=list)
    host_id: Optional[int] = None
    scan_id: Optional[int] = None
    capture_id: Optional[int] = None
    packet_count: int = 0

    # ------------------------------------------------------------ signals --
    @property
    def scan_signal(self) -> bool:
        return any(s.kind == "SCAN" for s in self.signals)

    @property
    def traffic_signal(self) -> bool:
        return any(s.kind in ("TRAFFIC", "HEURISTIC") for s in self.signals)

    @property
    def ids_signal(self) -> bool:
        return any(s.kind == "IDS" for s in self.signals)

    @property
    def signal_count(self) -> int:
        return sum([self.scan_signal, self.traffic_signal, self.ids_signal])

    # ------------------------------------------------------------ scoring --
    @property
    def confidence(self) -> int:
        """0-100. Corroboration across pillars is what earns confidence.

        One subsystem saying something is a lead. Three saying it is a finding.
        """
        base = {0: 25, 1: 45, 2: 72, 3: 92}[self.signal_count]
        base += min(8, int(sum(s.weight for s in self.signals)))
        if len(self.alert_ids) >= 20:
            base += 5
        return max(5, min(99, base))

    @property
    def risk_score(self) -> float:
        """0-100, combining severity, corroboration and context."""
        score = float(self.severity.score)
        score += {0: -5, 1: 0, 2: 8, 3: 16}[self.signal_count]

        # A confirmed-open port turns "someone is knocking" into "someone is
        # knocking on a door that is actually there".
        if self.scan_signal and self.ids_signal:
            score += 6
        # Internal attackers are worse news than external ones: it means
        # something inside the perimeter is already under someone else's control.
        if self.src_ip and is_internal(self.src_ip) and self.category in (
                AttackCategory.PORT_SCAN, AttackCategory.BRUTE_FORCE,
                AttackCategory.MALWARE, AttackCategory.ARP_SPOOFING,
                AttackCategory.DATA_EXFILTRATION, AttackCategory.RECONNAISSANCE):
            score += 10
        if len(self.alert_ids) >= 50:
            score += 8
        elif len(self.alert_ids) >= 15:
            score += 4
        return round(max(0.0, min(100.0, score)), 1)

    def identity(self) -> str:
        """Deduplication key: same attack, same parties, same target."""
        return f"{self.threat_key}|{self.src_ip}|{self.dst_ip}|{self.target_port or ''}"

    def evidence_payload(self) -> Dict[str, Any]:
        return {
            "rule": self.rule,
            "signals": [
                {"kind": s.kind, "description": s.description,
                 "weight": s.weight, "data": s.data}
                for s in self.signals
            ],
            "signal_count": self.signal_count,
            "confidence": self.confidence,
            "alert_ids": self.alert_ids[:200],
        }


# =========================================================================== #
# Context passed to every rule
# =========================================================================== #
@dataclass
class CorrelationContext:
    """Everything a rule may consult, gathered once per evaluation."""

    trigger: str                                  # ALERT | SCAN | TRAFFIC
    alert: Optional[Dict[str, Any]] = None
    alert_id: Optional[int] = None
    scan_summary: Optional[Dict[str, Any]] = None
    traffic_stats: Optional[Dict[str, Any]] = None
    # Evidence looked up by the engine before rules run:
    related_alerts: List[Any] = field(default_factory=list)
    open_ports: List[Any] = field(default_factory=list)
    #: inventory entry for the *target*; may be None if never scanned
    host: Optional[Any] = None
    #: inventory entry for the *source*, kept separate so narratives never
    #: attribute one host's name or OS to the other
    src_host: Optional[Any] = None
    packet_count: int = 0
    window_minutes: int = 15
    capture_id: Optional[int] = None

    def label_for(self, ip: str) -> str:
        """Hostname for ``ip`` when we know it, otherwise the address itself."""
        for entry in (self.src_host, self.host):
            if entry is not None and getattr(entry, "ip_address", "") == ip:
                return getattr(entry, "hostname", "") or ip
        return ip or "unknown"

    def os_for(self, ip: str) -> str:
        for entry in (self.src_host, self.host):
            if entry is not None and getattr(entry, "ip_address", "") == ip:
                return getattr(entry, "os_name", "") or ""
        return ""

    def alert_category(self) -> AttackCategory:
        if not self.alert:
            return AttackCategory.UNKNOWN
        try:
            return AttackCategory(str(self.alert.get("category", "")).upper())
        except ValueError:
            return AttackCategory.UNKNOWN

    def port_is_open(self, port: Optional[int]) -> bool:
        if not port:
            return False
        return any(int(getattr(p, "port_number", 0)) == int(port)
                   for p in self.open_ports)

    def service_on(self, port: Optional[int]) -> str:
        if not port:
            return ""
        for entry in self.open_ports:
            if int(getattr(entry, "port_number", 0)) == int(port):
                return getattr(entry, "service_display", "") or \
                    getattr(entry, "service_name", "")
        return ""


# =========================================================================== #
# Rules
# =========================================================================== #
class CorrelationRule(ABC):
    name = "rule"
    description = ""

    @abstractmethod
    def evaluate(self, ctx: CorrelationContext) -> Optional[ThreatCandidate]:
        """Return a candidate when the rule's conditions are met."""

    # ---------------------------------------------------------- helpers --
    @staticmethod
    def _scan_signal(ctx: CorrelationContext, port: Optional[int]) -> Optional[Signal]:
        if not ctx.port_is_open(port):
            return None
        service = ctx.service_on(port) or "service"
        return Signal(
            kind="SCAN", weight=1.2, ref_table="ports",
            description=(f"Vulnerability scan confirmed port {port} open on "
                         f"{ctx.alert.get('dst_ip') if ctx.alert else ''} "
                         f"running {service}"),
            data={"port": port, "service": service})

    @staticmethod
    def _ids_signal(ctx: CorrelationContext, count: int) -> Signal:
        signature = (ctx.alert or {}).get("signature", "IDS alert")
        source = (ctx.alert or {}).get("source", "SNORT")
        label = "Snort" if source == "SNORT" else "the built-in detectors"
        return Signal(
            kind="IDS" if source == "SNORT" else "HEURISTIC",
            weight=1.5 if source == "SNORT" else 1.2,
            ref_table="alerts", ref_id=ctx.alert_id,
            description=(f"{label} matched '{signature}' "
                         f"{count} time(s) in the last {ctx.window_minutes} minutes"),
            data={"signature": signature, "count": count, "source": source})

    @staticmethod
    def _traffic_signal(ctx: CorrelationContext, description: str,
                        data: Optional[Dict[str, Any]] = None) -> Signal:
        return Signal(kind="TRAFFIC", weight=1.2, ref_table="packets",
                      description=description, data=data or {})


class BruteForceRule(CorrelationRule):
    """Exposed authentication service + repeated attempts + IDS confirmation."""

    name = "brute_force_correlation"
    description = ("Correlates an open authentication port, a burst of "
                   "connection attempts and brute-force signatures.")

    def evaluate(self, ctx: CorrelationContext) -> Optional[ThreatCandidate]:
        if ctx.alert_category() != AttackCategory.BRUTE_FORCE:
            return None
        alert = ctx.alert or {}
        src = alert.get("src_ip") or ""
        dst = alert.get("dst_ip") or ""
        port = alert.get("dst_port")
        attempts = len(ctx.related_alerts) or 1

        signals: List[Signal] = [self._ids_signal(ctx, attempts)]
        scan = self._scan_signal(ctx, port)
        if scan:
            signals.append(scan)
        if ctx.packet_count > 0:
            signals.append(self._traffic_signal(
                ctx,
                f"Traffic monitor recorded {ctx.packet_count} packets between "
                f"{src} and {dst} during the alert window",
                {"packets": ctx.packet_count}))

        service = ctx.service_on(port) or _service_name(port)
        severity = Severity.CRITICAL if attempts >= 25 else \
            Severity.HIGH if attempts >= 5 else Severity.MEDIUM

        candidate = ThreatCandidate(
            threat_key="BRUTE_FORCE",
            title=f"Credential brute-force against {service} on {dst}",
            category=AttackCategory.BRUTE_FORCE,
            severity=severity, rule=self.name,
            src_ip=src, dst_ip=dst, target_port=port,
            protocol=alert.get("protocol", "TCP"),
            signals=signals,
            alert_ids=[a.id for a in ctx.related_alerts if getattr(a, "id", None)],
            host_id=getattr(ctx.host, "id", None),
            capture_id=ctx.capture_id,
            packet_count=ctx.packet_count,
        )
        candidate.summary = (
            f"{attempts} brute-force alerts against {dst}:{port} from {src}"
            + (f", on a port confirmed open by scanning" if scan else ""))
        candidate.narrative = _brute_force_narrative(
            src, dst, port, service, attempts, ctx, candidate)
        return candidate


class PortScanRule(CorrelationRule):
    """Scanning activity, escalated when it comes from inside the network."""

    name = "port_scan_correlation"
    description = "Correlates scan alerts with traffic fan-out and host inventory."

    def evaluate(self, ctx: CorrelationContext) -> Optional[ThreatCandidate]:
        category = ctx.alert_category()
        if category not in (AttackCategory.PORT_SCAN, AttackCategory.RECONNAISSANCE):
            return None
        alert = ctx.alert or {}
        src = alert.get("src_ip") or ""
        dst = alert.get("dst_ip") or ""
        count = len(ctx.related_alerts) or 1

        signals = [self._ids_signal(ctx, count)]
        if ctx.packet_count:
            signals.append(self._traffic_signal(
                ctx, f"{ctx.packet_count} packets observed from {src} during the "
                     "scan window", {"packets": ctx.packet_count}))
        if ctx.open_ports:
            signals.append(Signal(
                kind="SCAN", weight=1.0, ref_table="ports",
                description=(f"AETHRA-SEC's own inventory shows {len(ctx.open_ports)} "
                             f"open port(s) on {dst} that this scan would have found"),
                data={"open_ports": [getattr(p, "port_number", 0)
                                     for p in ctx.open_ports][:20]}))

        internal = bool(src and is_internal(src))
        severity = Severity.HIGH if internal else \
            (Severity.MEDIUM if count < 10 else Severity.HIGH)

        candidate = ThreatCandidate(
            threat_key="PORT_SCAN" if category == AttackCategory.PORT_SCAN
            else "RECONNAISSANCE",
            title=(f"{'Internal' if internal else 'External'} "
                   f"{'port scan' if category == AttackCategory.PORT_SCAN else 'reconnaissance'}"
                   f" from {src}"),
            category=category, severity=severity, rule=self.name,
            src_ip=src, dst_ip=dst, target_port=alert.get("dst_port"),
            protocol=alert.get("protocol", "TCP"),
            signals=signals,
            alert_ids=[a.id for a in ctx.related_alerts if getattr(a, "id", None)],
            host_id=getattr(ctx.host, "id", None),
            capture_id=ctx.capture_id,
            packet_count=ctx.packet_count,
        )
        candidate.summary = (
            f"{count} scan alerts from {src} targeting {dst}"
            + (" -- source is inside the monitored network" if internal else ""))
        candidate.narrative = _scan_narrative(src, dst, count, internal, ctx)
        return candidate


class FloodRule(CorrelationRule):
    """Denial-of-service floods, corroborated by measured packet rate."""

    name = "flood_correlation"
    description = "Correlates flood signatures with observed traffic rates."

    FLOOD_CATEGORIES = {
        AttackCategory.SYN_FLOOD: "SYN_FLOOD",
        AttackCategory.UDP_FLOOD: "UDP_FLOOD",
        AttackCategory.ICMP_FLOOD: "ICMP_FLOOD",
        AttackCategory.HTTP_FLOOD: "HTTP_FLOOD",
        AttackCategory.DOS: "DOS",
    }

    def evaluate(self, ctx: CorrelationContext) -> Optional[ThreatCandidate]:
        category = ctx.alert_category()
        key = self.FLOOD_CATEGORIES.get(category)
        if not key:
            return None
        alert = ctx.alert or {}
        src = alert.get("src_ip") or ""
        dst = alert.get("dst_ip") or ""
        count = len(ctx.related_alerts) or 1

        signals = [self._ids_signal(ctx, count)]
        stats = ctx.traffic_stats or {}
        pps = float(stats.get("pps") or 0)
        baseline = float(stats.get("baseline_pps") or 0)
        if pps and baseline and pps > baseline:
            signals.append(self._traffic_signal(
                ctx,
                f"Measured packet rate {pps:.0f} pps against a baseline of "
                f"{baseline:.0f} pps ({pps / baseline:.1f}x normal)",
                {"pps": pps, "baseline_pps": baseline,
                 "ratio": round(pps / baseline, 2)}))
        elif ctx.packet_count:
            signals.append(self._traffic_signal(
                ctx, f"{ctx.packet_count} packets observed toward {dst} in the "
                     "alert window", {"packets": ctx.packet_count}))

        scan = self._scan_signal(ctx, alert.get("dst_port"))
        if scan:
            signals.append(scan)

        severity = Severity.CRITICAL if count >= 20 else Severity.HIGH

        candidate = ThreatCandidate(
            threat_key=key,
            title=f"{category.value.replace('_', ' ').title()} against {dst}",
            category=category, severity=severity, rule=self.name,
            src_ip=src, dst_ip=dst, target_port=alert.get("dst_port"),
            protocol=alert.get("protocol", ""),
            signals=signals,
            alert_ids=[a.id for a in ctx.related_alerts if getattr(a, "id", None)],
            host_id=getattr(ctx.host, "id", None),
            capture_id=ctx.capture_id,
            packet_count=ctx.packet_count,
        )
        candidate.summary = f"{count} flood alerts targeting {dst}"
        candidate.narrative = _flood_narrative(category, src, dst, count, stats, ctx)
        return candidate


class MalwareRule(CorrelationRule):
    """Malware / C2 indicators. Always high priority, always corroborated."""

    name = "malware_correlation"
    description = "Correlates malware signatures with outbound traffic behaviour."

    def evaluate(self, ctx: CorrelationContext) -> Optional[ThreatCandidate]:
        category = ctx.alert_category()
        if category not in (AttackCategory.MALWARE, AttackCategory.DATA_EXFILTRATION):
            return None
        alert = ctx.alert or {}
        src = alert.get("src_ip") or ""
        dst = alert.get("dst_ip") or ""
        count = len(ctx.related_alerts) or 1

        signals = [self._ids_signal(ctx, count)]
        if ctx.packet_count:
            signals.append(self._traffic_signal(
                ctx, f"{ctx.packet_count} packets between {src} and {dst} during "
                     "the detection window", {"packets": ctx.packet_count}))
        # The infected machine is the internal one. Describe whichever end of
        # the conversation we actually hold inventory for, and say which.
        infected_ip = src if is_internal(src) else (dst if is_internal(dst) else src)
        infected_entry = ctx.src_host if getattr(ctx.src_host, "ip_address", "") \
            == infected_ip else (ctx.host if getattr(ctx.host, "ip_address", "")
                                 == infected_ip else None)
        if infected_entry is not None:
            signals.append(Signal(
                kind="SCAN", weight=0.8, ref_table="hosts",
                ref_id=getattr(infected_entry, "id", None),
                description=(f"Host inventory identifies {infected_ip} as "
                             f"{getattr(infected_entry, 'hostname', '') or infected_ip} "
                             f"running "
                             f"{getattr(infected_entry, 'os_name', '') or 'an unknown OS'}"),
                data={"hostname": getattr(infected_entry, "hostname", ""),
                      "ip": infected_ip}))

        key = "MALWARE" if category == AttackCategory.MALWARE else "DATA_EXFILTRATION"
        candidate = ThreatCandidate(
            threat_key=key,
            title=(f"Malware command-and-control activity on {src}"
                   if category == AttackCategory.MALWARE
                   else f"Possible data exfiltration from {src}"),
            category=category, severity=Severity.CRITICAL, rule=self.name,
            src_ip=src, dst_ip=dst, target_port=alert.get("dst_port"),
            protocol=alert.get("protocol", ""),
            signals=signals,
            alert_ids=[a.id for a in ctx.related_alerts if getattr(a, "id", None)],
            host_id=getattr(ctx.host, "id", None),
            capture_id=ctx.capture_id,
            packet_count=ctx.packet_count,
        )
        candidate.summary = f"{count} indicators involving {src} and {dst}"
        candidate.narrative = _malware_narrative(category, src, dst, count, ctx)
        return candidate


class ExploitationRule(CorrelationRule):
    """Exploitation attempts, weighted by whether the target is actually there."""

    name = "exploitation_correlation"
    description = ("Correlates exploit signatures with the scan record of the "
                   "targeted service.")

    def evaluate(self, ctx: CorrelationContext) -> Optional[ThreatCandidate]:
        category = ctx.alert_category()
        if category not in (AttackCategory.EXPLOITATION,
                            AttackCategory.SUSPICIOUS_PAYLOAD,
                            AttackCategory.WEB_ATTACK):
            return None
        alert = ctx.alert or {}
        src = alert.get("src_ip") or ""
        dst = alert.get("dst_ip") or ""
        port = alert.get("dst_port")
        count = len(ctx.related_alerts) or 1

        signals = [self._ids_signal(ctx, count)]
        scan = self._scan_signal(ctx, port)
        if scan:
            signals.append(scan)
        if ctx.packet_count:
            signals.append(self._traffic_signal(
                ctx, f"{ctx.packet_count} packets carried the attempted payloads",
                {"packets": ctx.packet_count}))

        # An exploit aimed at a port that is not open is noise. Aimed at one
        # that is, it is an active attempt against a live service.
        severity = Severity.CRITICAL if scan else Severity.HIGH
        key = {"EXPLOITATION": "EXPLOITATION",
               "SUSPICIOUS_PAYLOAD": "SUSPICIOUS_PAYLOAD",
               "WEB_ATTACK": "WEB_ATTACK"}[category.value]

        service = ctx.service_on(port) or _service_name(port)
        candidate = ThreatCandidate(
            threat_key=key,
            title=f"Exploitation attempt against {service} on {dst}",
            category=category, severity=severity, rule=self.name,
            src_ip=src, dst_ip=dst, target_port=port,
            protocol=alert.get("protocol", "TCP"),
            signals=signals,
            alert_ids=[a.id for a in ctx.related_alerts if getattr(a, "id", None)],
            host_id=getattr(ctx.host, "id", None),
            capture_id=ctx.capture_id,
            packet_count=ctx.packet_count,
        )
        candidate.summary = (
            f"{count} exploitation attempts from {src} against {dst}:{port}"
            + (" on a confirmed-open port" if scan else ""))
        candidate.narrative = _exploit_narrative(src, dst, port, service, count,
                                                 bool(scan), ctx)
        return candidate


class ExposureRule(CorrelationRule):
    """Findings from the scan itself -- no attack needed to be a real risk.

    Triggered by scan completion rather than by an alert. The other rules
    describe what is happening to you; this one describes what you have left
    open for it to happen to.
    """

    name = "exposure_from_scan"
    description = "Raises threats for critical exposures found by scanning."

    def evaluate(self, ctx: CorrelationContext) -> Optional[ThreatCandidate]:
        if ctx.trigger != "SCAN" or not ctx.scan_summary:
            return None
        summary = ctx.scan_summary
        key = summary.get("threat_key")
        if not key:
            return None

        ip = summary.get("ip_address", "")
        port = summary.get("port")
        service = summary.get("service", "")
        severity = Severity.coerce(summary.get("severity", Severity.HIGH))

        signals = [Signal(
            kind="SCAN", weight=1.5, ref_table="scan_hosts",
            ref_id=summary.get("scan_host_id"),
            description=(f"Vulnerability scan #{summary.get('scan_id')} found "
                         f"{service or 'a service'} listening on {ip}"
                         + (f":{port}" if port else "")),
            data={k: v for k, v in summary.items() if k != "threat_key"})]

        # If we have also seen traffic to that port, the exposure is not
        # theoretical -- somebody is already using it.
        if ctx.packet_count:
            signals.append(Signal(
                kind="TRAFFIC", weight=1.0, ref_table="packets",
                description=(f"{ctx.packet_count} packets already observed to "
                             f"{ip}:{port} -- this service is actively reachable"),
                data={"packets": ctx.packet_count}))

        candidate = ThreatCandidate(
            threat_key=key,
            title=summary.get("title") or f"Exposed service on {ip}",
            category=_category_for_key(key),
            severity=severity, rule=self.name,
            dst_ip=ip, target_port=port, protocol="TCP",
            signals=signals,
            host_id=summary.get("host_id"),
            scan_id=summary.get("scan_id"),
            capture_id=ctx.capture_id,
            packet_count=ctx.packet_count,
        )
        candidate.summary = summary.get("description") or candidate.title
        candidate.narrative = _exposure_narrative(summary, ctx)
        return candidate


class AnomalyRule(CorrelationRule):
    """Catch-all so nothing detected is silently dropped."""

    name = "generic_correlation"
    description = "Raises a low-confidence threat for any uncategorised alert."

    def evaluate(self, ctx: CorrelationContext) -> Optional[ThreatCandidate]:
        if ctx.trigger != "ALERT" or not ctx.alert:
            return None
        category = ctx.alert_category()
        # Everything the specific rules handle is excluded here.
        handled = {
            AttackCategory.BRUTE_FORCE, AttackCategory.PORT_SCAN,
            AttackCategory.RECONNAISSANCE, AttackCategory.SYN_FLOOD,
            AttackCategory.UDP_FLOOD, AttackCategory.ICMP_FLOOD,
            AttackCategory.HTTP_FLOOD, AttackCategory.DOS,
            AttackCategory.MALWARE, AttackCategory.DATA_EXFILTRATION,
            AttackCategory.EXPLOITATION, AttackCategory.SUSPICIOUS_PAYLOAD,
            AttackCategory.WEB_ATTACK,
        }
        if category in handled:
            return None

        alert = ctx.alert
        severity = Severity.coerce(alert.get("severity"))
        # Only bother raising a threat if it is at least moderately serious or
        # it has happened repeatedly; otherwise the alert list is enough.
        count = len(ctx.related_alerts) or 1
        if severity.score < Severity.MEDIUM.score and count < 5:
            return None

        key = _key_for_category(category)
        candidate = ThreatCandidate(
            threat_key=key,
            title=alert.get("signature", "Suspicious activity")[:200],
            category=category, severity=severity, rule=self.name,
            src_ip=alert.get("src_ip", ""), dst_ip=alert.get("dst_ip", ""),
            target_port=alert.get("dst_port"),
            protocol=alert.get("protocol", ""),
            signals=[self._ids_signal(ctx, count)],
            alert_ids=[a.id for a in ctx.related_alerts if getattr(a, "id", None)],
            host_id=getattr(ctx.host, "id", None),
            capture_id=ctx.capture_id,
            packet_count=ctx.packet_count,
        )
        candidate.summary = (f"{count} alert(s) matching "
                             f"'{alert.get('signature', '')[:120]}'")
        candidate.narrative = (
            f"{count} alert(s) were raised for '{alert.get('signature', '')}'. "
            f"This activity did not match a specific correlation rule, so it is "
            f"recorded here for analyst review. Source: "
            f"{alert.get('src_ip') or 'unknown'}, target: "
            f"{alert.get('dst_ip') or 'unknown'}.")
        return candidate


DEFAULT_RULES: List[CorrelationRule] = [
    BruteForceRule(),
    PortScanRule(),
    FloodRule(),
    MalwareRule(),
    ExploitationRule(),
    ExposureRule(),
    AnomalyRule(),
]


# =========================================================================== #
# Narrative writers
# =========================================================================== #
def _service_name(port: Optional[int]) -> str:
    from ...core.constants import WELL_KNOWN_PORTS
    if not port:
        return "the service"
    return WELL_KNOWN_PORTS.get(int(port), f"port {port}")


def _category_for_key(key: str) -> AttackCategory:
    mapping = {
        "EXPOSED_TELNET": AttackCategory.POLICY_VIOLATION,
        "EXPOSED_FTP": AttackCategory.POLICY_VIOLATION,
        "EXPOSED_SSH": AttackCategory.POLICY_VIOLATION,
        "EXPOSED_SMB": AttackCategory.EXPLOITATION,
        "EXPOSED_RDP": AttackCategory.EXPLOITATION,
        "EXPOSED_VNC": AttackCategory.EXPLOITATION,
        "EXPOSED_DATABASE": AttackCategory.POLICY_VIOLATION,
        "CLEARTEXT_PROTOCOL": AttackCategory.POLICY_VIOLATION,
        "WEAK_SERVICE_VERSION": AttackCategory.EXPLOITATION,
    }
    return mapping.get(key, AttackCategory.POLICY_VIOLATION)


def _key_for_category(category: AttackCategory) -> str:
    from ..mitigation.knowledge_base import CATEGORY_TO_KEY
    return CATEGORY_TO_KEY.get(category, "UNKNOWN")


def _signal_sentence(candidate: ThreatCandidate) -> str:
    pillars = []
    if candidate.scan_signal:
        pillars.append("vulnerability assessment")
    if candidate.traffic_signal:
        pillars.append("live traffic monitoring")
    if candidate.ids_signal:
        pillars.append("intrusion detection")
    if len(pillars) >= 2:
        return (f"This conclusion is corroborated by {len(pillars)} independent "
                f"subsystems ({', '.join(pillars)}), giving a confidence of "
                f"{candidate.confidence}%.")
    if pillars:
        return (f"Only {pillars[0]} reported this, so confidence is limited to "
                f"{candidate.confidence}%. Corroborate before acting on it.")
    return f"Confidence: {candidate.confidence}%."


def _brute_force_narrative(src: str, dst: str, port: Optional[int], service: str,
                           attempts: int, ctx: CorrelationContext,
                           candidate: ThreatCandidate) -> str:
    lines = []
    if candidate.scan_signal:
        lines.append(
            f"The vulnerability scanner previously confirmed that port {port} "
            f"({service}) is open on {dst}. The service being attacked is real "
            f"and reachable.")
    else:
        lines.append(
            f"Port {port} on {dst} has not been confirmed open by a recent scan. "
            f"Run a scan against this host to establish whether the targeted "
            f"service actually exists.")
    if ctx.packet_count:
        lines.append(
            f"The traffic monitor recorded {ctx.packet_count} packets between "
            f"{src} and {dst} during the same window, consistent with repeated "
            f"connection attempts rather than a normal session.")
    lines.append(
        f"Intrusion detection raised {attempts} brute-force alert(s) from {src} "
        f"in the last {ctx.window_minutes} minutes. That rate is not achievable "
        f"by a person typing a password.")
    lines.append(
        "The critical question is whether any attempt SUCCEEDED. Check the "
        f"service's own authentication log on {dst} for a successful login from "
        f"{src}; the IDS cannot tell you this.")
    lines.append(_signal_sentence(candidate))
    return " ".join(lines)


def _scan_narrative(src: str, dst: str, count: int, internal: bool,
                    ctx: CorrelationContext) -> str:
    lines = [f"{count} scanning alert(s) were raised for traffic from {src}."]
    if internal:
        lines.append(
            f"{src} is inside the monitored network. An internal host scanning "
            "its own network is either an authorised assessment or a compromised "
            "machine looking for its next target -- confirm which before "
            "dismissing it. Check the AETHRA-SEC scan history first: it may be "
            "your own assessment.")
    else:
        lines.append(
            f"{src} is external. Scanning from outside is constant background "
            "noise on any reachable network, but what it finds is what gets "
            "attacked next.")
    if ctx.open_ports:
        ports = ", ".join(str(getattr(p, "port_number", "")) for p in ctx.open_ports[:8])
        lines.append(
            f"AETHRA-SEC's inventory shows {len(ctx.open_ports)} open port(s) on "
            f"{dst} ({ports}) -- this is what the scan would have discovered.")
    else:
        lines.append(
            f"No open ports are currently recorded for {dst}, so the scan may "
            "have found nothing. Run an assessment to confirm.")
    lines.append("The response is not to block the scan but to close what it finds.")
    return " ".join(lines)


def _flood_narrative(category: AttackCategory, src: str, dst: str, count: int,
                     stats: Dict[str, Any], ctx: CorrelationContext) -> str:
    label = category.value.replace("_", " ").lower()
    lines = [f"A {label} was detected against {dst}."]
    pps = float(stats.get("pps") or 0)
    baseline = float(stats.get("baseline_pps") or 0)
    if pps and baseline:
        lines.append(
            f"Measured packet rate is {pps:.0f} per second against a normal "
            f"baseline of {baseline:.0f} -- {pps / baseline:.1f} times higher "
            "than this network usually carries.")
    lines.append(f"Intrusion detection contributed {count} corroborating alert(s).")
    if not src:
        lines.append(
            "No single source address dominates, which usually means the source "
            "addresses are spoofed. Blocking by IP will not help; rate limiting "
            "upstream will.")
    else:
        lines.append(f"Traffic is concentrated from {src}, so a source block is "
                     "likely to be effective.")
    lines.append(
        "Availability attacks are frequently used as cover. Review other alerts "
        "raised during this window before concluding the flood is the whole "
        "incident.")
    return " ".join(lines)


def _malware_narrative(category: AttackCategory, src: str, dst: str, count: int,
                       ctx: CorrelationContext) -> str:
    host_label = ctx.label_for(src)
    # Avoid rendering "10.0.0.5 (10.0.0.5)" when no hostname is known.
    host_display = f"{host_label} ({src})" if host_label != src else src
    if category == AttackCategory.MALWARE:
        lines = [
            f"Command-and-control indicators were matched for traffic between "
            f"{host_display} and {dst}, {count} time(s).",
            "This is not an attempted attack -- it is evidence of an infection "
            "that is already present and communicating with an external "
            "operator.",
        ]
    else:
        lines = [
            f"An unusually large or unusual outbound transfer from "
            f"{host_display} to {dst} was detected {count} time(s).",
            "This is the stage at which a breach becomes a disclosure. Every "
            "minute the transfer continues is more data gone.",
        ]
    if ctx.packet_count:
        lines.append(f"The traffic monitor recorded {ctx.packet_count} packets on "
                     "this conversation.")
    src_os = ctx.os_for(src)
    if src_os:
        lines.append(f"The affected host ({host_label}) runs {src_os}.")
    lines.append(
        "Isolate the host from the network before doing anything else, and "
        "preserve volatile memory if you have the capability -- do not power it "
        "off. Then check whether any other host is contacting the same "
        "destination.")
    return " ".join(lines)


def _exploit_narrative(src: str, dst: str, port: Optional[int], service: str,
                       count: int, port_confirmed: bool,
                       ctx: CorrelationContext) -> str:
    lines = [f"{count} exploitation attempt(s) from {src} were directed at "
             f"{dst}:{port}."]
    if port_confirmed:
        lines.append(
            f"The vulnerability scanner confirms {service} is listening on that "
            "port, so this attack is aimed at a live service rather than a "
            "closed one. Treat it as a genuine attempt.")
    else:
        lines.append(
            f"No open service is currently recorded on {dst}:{port}. The attempt "
            "may have failed simply because there was nothing there -- but "
            "confirm with a scan rather than assuming.")
    lines.append(
        f"Establish whether {service} on {dst} is patched against the technique "
        "in the alert signature, then check that service's log for evidence the "
        "attempt succeeded: unexpected errors, new files, or new processes.")
    return " ".join(lines)


def _exposure_narrative(summary: Dict[str, Any], ctx: CorrelationContext) -> str:
    ip = summary.get("ip_address", "")
    port = summary.get("port")
    service = summary.get("service", "a service")
    lines = [
        f"Vulnerability assessment found {service} listening on {ip}"
        f"{f':{port}' if port else ''}."
    ]
    if summary.get("description"):
        lines.append(summary["description"])
    if ctx.packet_count:
        lines.append(
            f"The traffic monitor has already observed {ctx.packet_count} packets "
            "to this service, so the exposure is not theoretical -- something is "
            "using it.")
    else:
        lines.append(
            "No traffic to this service has been observed yet, which makes now "
            "the cheapest possible time to close it.")
    lines.append(
        "No attack has been detected against this yet. Acting before one arrives "
        "is the entire point of running the assessment.")
    return " ".join(lines)
