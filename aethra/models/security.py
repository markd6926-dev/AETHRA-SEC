"""Domain models for identity, inventory, scanning, traffic and threats."""
from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from ..core.constants import (
    AttackCategory,
    Permission,
    Role,
    ROLE_PERMISSIONS,
    Severity,
    ThreatStatus,
)
from ..utils.formatters import human_bytes, human_duration, truncate
from ..utils.netutils import tcp_flag_names, vendor_for_mac
from .base import BaseModel


# =========================================================================== #
# Identity
# =========================================================================== #
@dataclass
class User(BaseModel):
    id: Optional[int] = None
    username: str = ""
    email: str = ""
    full_name: str = ""
    password_hash: str = ""
    role_id: Optional[int] = None
    role_name: str = "USER"
    is_active: bool = True
    must_change_password: bool = False
    failed_attempts: int = 0
    locked_until: Optional[dt.datetime] = None
    last_login_at: Optional[dt.datetime] = None
    last_login_ip: str = ""
    password_changed_at: Optional[dt.datetime] = None
    theme: str = "dark"
    created_at: Optional[dt.datetime] = None
    updated_at: Optional[dt.datetime] = None
    created_by: Optional[int] = None

    @property
    def role(self) -> Role:
        try:
            return Role(str(self.role_name).upper())
        except ValueError:
            return Role.USER

    @property
    def is_admin(self) -> bool:
        return self.role == Role.ADMIN

    @property
    def display_name(self) -> str:
        return self.full_name or self.username

    @property
    def initials(self) -> str:
        source = self.full_name or self.username or "?"
        parts = [p for p in source.replace(".", " ").split() if p]
        if len(parts) >= 2:
            return (parts[0][0] + parts[-1][0]).upper()
        return source[:2].upper()

    @property
    def is_locked(self) -> bool:
        return bool(self.locked_until and self.locked_until > dt.datetime.now())

    def permissions(self) -> List[Permission]:
        return list(ROLE_PERMISSIONS.get(self.role, []))

    def has_permission(self, permission: Permission | str) -> bool:
        code = permission.value if isinstance(permission, Permission) else str(permission)
        return any(p.value == code for p in self.permissions())

    def to_public_dict(self) -> Dict[str, Any]:
        data = self.to_dict()
        data.pop("password_hash", None)
        data["role"] = str(self.role)
        data["is_admin"] = self.is_admin
        return data


@dataclass
class Session(BaseModel):
    id: Optional[int] = None
    user_id: Optional[int] = None
    token: str = ""
    ip_address: str = ""
    hostname: str = ""
    started_at: Optional[dt.datetime] = None
    last_seen_at: Optional[dt.datetime] = None
    expires_at: Optional[dt.datetime] = None
    ended_at: Optional[dt.datetime] = None
    end_reason: str = ""
    is_active: bool = True

    @property
    def is_expired(self) -> bool:
        return bool(self.expires_at and self.expires_at <= dt.datetime.now())

    @property
    def remaining_seconds(self) -> float:
        if not self.expires_at:
            return 0.0
        return max(0.0, (self.expires_at - dt.datetime.now()).total_seconds())


# =========================================================================== #
# Inventory and scanning
# =========================================================================== #
@dataclass
class Host(BaseModel):
    id: Optional[int] = None
    ip_address: str = ""
    mac_address: str = ""
    hostname: str = ""
    vendor: str = ""
    os_name: str = ""
    os_family: str = ""
    os_accuracy: Optional[int] = None
    device_type: str = ""
    is_gateway: bool = False
    is_monitored: bool = True
    risk_score: float = 0.0
    risk_level: str = "INFO"
    open_port_count: int = 0
    first_seen: Optional[dt.datetime] = None
    last_seen: Optional[dt.datetime] = None
    last_scan_id: Optional[int] = None
    notes: str = ""
    tags: str = ""

    @property
    def severity(self) -> Severity:
        return Severity.coerce(self.risk_level)

    @property
    def label(self) -> str:
        return self.hostname or self.ip_address

    @property
    def vendor_name(self) -> str:
        return self.vendor or vendor_for_mac(self.mac_address)

    @property
    def os_display(self) -> str:
        if not self.os_name:
            return "Unknown"
        if self.os_accuracy:
            return f"{self.os_name} ({self.os_accuracy}%)"
        return self.os_name


@dataclass
class Port(BaseModel):
    id: Optional[int] = None
    scan_host_id: Optional[int] = None
    port_number: int = 0
    protocol: str = "tcp"
    state: str = "open"
    reason: str = ""
    service_name: str = ""
    product: str = ""
    version: str = ""
    extra_info: str = ""
    cpe: str = ""
    tunnel: str = ""
    risk_level: str = "INFO"
    risk_score: float = 0.0
    recommended_action: str = ""
    banner: str = ""

    @property
    def severity(self) -> Severity:
        return Severity.coerce(self.risk_level)

    @property
    def service_display(self) -> str:
        parts = [self.service_name or "unknown"]
        if self.product:
            parts.append(self.product)
        if self.version:
            parts.append(self.version)
        return " ".join(parts)

    @property
    def label(self) -> str:
        return f"{self.port_number}/{self.protocol}"


@dataclass
class Vulnerability(BaseModel):
    id: Optional[int] = None
    scan_host_id: Optional[int] = None
    port_id: Optional[int] = None
    host_id: Optional[int] = None
    vuln_key: str = ""
    title: str = ""
    description: str = ""
    severity: str = "MEDIUM"
    cvss_score: Optional[float] = None
    cve_id: str = ""
    category: str = ""
    evidence: str = ""
    confidence: int = 70
    status: str = "OPEN"
    detected_at: Optional[dt.datetime] = None
    resolved_at: Optional[dt.datetime] = None

    @property
    def level(self) -> Severity:
        return Severity.coerce(self.severity)


@dataclass
class ScanHost(BaseModel):
    id: Optional[int] = None
    scan_id: Optional[int] = None
    host_id: Optional[int] = None
    ip_address: str = ""
    hostname: str = ""
    mac_address: str = ""
    vendor: str = ""
    state: str = "up"
    latency_ms: Optional[float] = None
    os_name: str = ""
    os_accuracy: Optional[int] = None
    open_ports: int = 0
    closed_ports: int = 0
    filtered_ports: int = 0
    risk_score: float = 0.0
    risk_level: str = "INFO"
    recommended_action: str = ""
    ports: List[Port] = field(default_factory=list)
    vulnerabilities: List[Vulnerability] = field(default_factory=list)

    @property
    def severity(self) -> Severity:
        return Severity.coerce(self.risk_level)

    @property
    def label(self) -> str:
        return self.hostname or self.ip_address

    def open_port_numbers(self) -> List[int]:
        return [p.port_number for p in self.ports if p.state == "open"]


@dataclass
class Scan(BaseModel):
    id: Optional[int] = None
    user_id: Optional[int] = None
    username: str = ""
    scan_type: str = "standard"
    profile: str = ""
    target: str = ""
    arguments: str = ""
    status: str = "QUEUED"
    source_mode: str = "REAL"
    started_at: Optional[dt.datetime] = None
    finished_at: Optional[dt.datetime] = None
    duration_seconds: float = 0.0
    hosts_total: int = 0
    hosts_up: int = 0
    ports_open: int = 0
    vulns_found: int = 0
    max_severity: str = "INFO"
    risk_score: float = 0.0
    error_message: str = ""
    command_line: str = ""
    nmap_version: str = ""
    hosts: List[ScanHost] = field(default_factory=list)

    @property
    def severity(self) -> Severity:
        return Severity.coerce(self.max_severity)

    @property
    def is_simulated(self) -> bool:
        return str(self.source_mode).upper() == "SIMULATED"

    @property
    def duration_display(self) -> str:
        return human_duration(self.duration_seconds, short=True)

    @property
    def label(self) -> str:
        return f"#{self.id} {truncate(self.target, 32)}"


# =========================================================================== #
# Traffic
# =========================================================================== #
@dataclass
class CaptureSession(BaseModel):
    id: Optional[int] = None
    user_id: Optional[int] = None
    interface: str = ""
    bpf_filter: str = ""
    status: str = "RUNNING"
    source_mode: str = "REAL"
    started_at: Optional[dt.datetime] = None
    stopped_at: Optional[dt.datetime] = None
    packets_captured: int = 0
    bytes_captured: int = 0
    packets_dropped: int = 0
    pcap_path: str = ""
    notes: str = ""

    @property
    def is_simulated(self) -> bool:
        return str(self.source_mode).upper() == "SIMULATED"

    @property
    def volume_display(self) -> str:
        return human_bytes(self.bytes_captured)


@dataclass
class Packet(BaseModel):
    id: Optional[int] = None
    capture_id: Optional[int] = None
    ts: Optional[dt.datetime] = None
    frame_number: Optional[int] = None
    src_ip: str = ""
    dst_ip: str = ""
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    protocol: str = ""
    highest_layer: str = ""
    length: int = 0
    ttl: Optional[int] = None
    tcp_flags: str = ""
    src_mac: str = ""
    dst_mac: str = ""
    info: str = ""
    is_flagged: bool = False
    flag_reason: str = ""

    @property
    def flags_display(self) -> str:
        return tcp_flag_names(self.tcp_flags)

    @property
    def src_display(self) -> str:
        return f"{self.src_ip}:{self.src_port}" if self.src_port else self.src_ip

    @property
    def dst_display(self) -> str:
        return f"{self.dst_ip}:{self.dst_port}" if self.dst_port else self.dst_ip

    def as_row(self) -> tuple:
        """Tuple in the column order used by the live packet table."""
        return (
            self.ts.strftime("%H:%M:%S.%f")[:-3] if self.ts else "",
            self.src_display, self.dst_display, self.protocol,
            str(self.length), str(self.ttl or ""), self.flags_display,
            truncate(self.info, 48),
        )


@dataclass
class Flow(BaseModel):
    id: Optional[int] = None
    capture_id: Optional[int] = None
    src_ip: str = ""
    dst_ip: str = ""
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    protocol: str = ""
    first_seen: Optional[dt.datetime] = None
    last_seen: Optional[dt.datetime] = None
    packet_count: int = 0
    byte_count: int = 0
    duration_ms: float = 0.0
    state: str = ""
    is_suspicious: bool = False

    @property
    def key(self) -> str:
        return f"{self.src_ip}:{self.src_port}->{self.dst_ip}:{self.dst_port}/{self.protocol}"

    @property
    def bandwidth_bps(self) -> float:
        seconds = max(self.duration_ms / 1000.0, 0.001)
        return (self.byte_count * 8) / seconds


@dataclass
class TrafficStat(BaseModel):
    id: Optional[int] = None
    capture_id: Optional[int] = None
    bucket_ts: Optional[dt.datetime] = None
    protocol: str = "ALL"
    packets: int = 0
    bytes: int = 0
    pps: float = 0.0
    bps: float = 0.0
    unique_src: int = 0
    unique_dst: int = 0
    tcp_packets: int = 0
    udp_packets: int = 0
    icmp_packets: int = 0
    other_packets: int = 0


# =========================================================================== #
# Detection and correlation
# =========================================================================== #
@dataclass
class Alert(BaseModel):
    id: Optional[int] = None
    source: str = "SNORT"
    source_mode: str = "REAL"
    gid: int = 1
    sid: Optional[int] = None
    rev: int = 1
    signature: str = ""
    classification: str = ""
    priority: int = 3
    severity: str = "MEDIUM"
    category: str = "UNKNOWN"
    protocol: str = ""
    src_ip: str = ""
    src_port: Optional[int] = None
    dst_ip: str = ""
    dst_port: Optional[int] = None
    ts: Optional[dt.datetime] = None
    capture_id: Optional[int] = None
    host_id: Optional[int] = None
    threat_id: Optional[int] = None
    status: str = "NEW"
    acknowledged_by: Optional[int] = None
    acknowledged_at: Optional[dt.datetime] = None
    verdict: str = ""
    raw: str = ""

    @property
    def level(self) -> Severity:
        return Severity.coerce(self.severity)

    @property
    def attack(self) -> AttackCategory:
        try:
            return AttackCategory(str(self.category).upper())
        except ValueError:
            return AttackCategory.UNKNOWN

    @property
    def rule_id(self) -> str:
        return f"{self.gid}:{self.sid}:{self.rev}" if self.sid else "-"

    @property
    def src_display(self) -> str:
        return f"{self.src_ip}:{self.src_port}" if self.src_port else self.src_ip

    @property
    def dst_display(self) -> str:
        return f"{self.dst_ip}:{self.dst_port}" if self.dst_port else self.dst_ip

    @property
    def is_simulated(self) -> bool:
        return str(self.source_mode).upper() == "SIMULATED"


@dataclass
class ThreatEvidence(BaseModel):
    id: Optional[int] = None
    threat_id: Optional[int] = None
    evidence_type: str = ""       # SCAN | TRAFFIC | IDS | HEURISTIC
    ref_table: str = ""
    ref_id: Optional[int] = None
    weight: float = 1.0
    description: str = ""
    observed_at: Optional[dt.datetime] = None


@dataclass
class Threat(BaseModel):
    id: Optional[int] = None
    threat_key: str = ""
    title: str = ""
    category: str = "UNKNOWN"
    severity: str = "MEDIUM"
    risk_score: float = 0.0
    confidence: int = 50
    status: str = "NEW"
    summary: str = ""
    narrative: str = ""
    src_ip: str = ""
    dst_ip: str = ""
    target_port: Optional[int] = None
    protocol: str = ""
    host_id: Optional[int] = None
    scan_id: Optional[int] = None
    capture_id: Optional[int] = None
    correlation_rule: str = ""
    evidence_json: Dict[str, Any] = field(default_factory=dict)
    alert_count: int = 0
    packet_count: int = 0
    scan_signal: bool = False
    traffic_signal: bool = False
    ids_signal: bool = False
    first_seen: Optional[dt.datetime] = None
    last_seen: Optional[dt.datetime] = None
    assigned_to: Optional[int] = None
    resolved_at: Optional[dt.datetime] = None
    resolution_notes: str = ""
    verdict: str = ""
    evidence: List[ThreatEvidence] = field(default_factory=list)

    @property
    def level(self) -> Severity:
        return Severity.coerce(self.severity)

    @property
    def attack(self) -> AttackCategory:
        try:
            return AttackCategory(str(self.category).upper())
        except ValueError:
            return AttackCategory.UNKNOWN

    @property
    def state(self) -> ThreatStatus:
        try:
            return ThreatStatus(str(self.status).upper())
        except ValueError:
            return ThreatStatus.NEW

    @property
    def is_open(self) -> bool:
        return self.state in (ThreatStatus.NEW, ThreatStatus.INVESTIGATING)

    @property
    def signal_count(self) -> int:
        """How many of the three pillars corroborate this threat (0-3)."""
        return sum([self.scan_signal, self.traffic_signal, self.ids_signal])

    @property
    def signal_badge(self) -> str:
        return "".join([
            "S" if self.scan_signal else "-",
            "T" if self.traffic_signal else "-",
            "I" if self.ids_signal else "-",
        ])


@dataclass
class Mitigation(BaseModel):
    id: Optional[int] = None
    threat_key: str = ""
    title: str = ""
    category: str = "UNKNOWN"
    severity: str = "MEDIUM"
    explanation: str = ""
    why_dangerous: str = ""
    immediate_action: str = ""
    long_term_fix: str = ""
    firewall_recommendation: str = ""
    monitoring_recommendation: str = ""
    verification_steps: str = ""
    reference_commands: str = ""
    reference_links: str = ""
    applies_to_ports: str = ""
    is_builtin: bool = True
    is_active: bool = True
    created_by: Optional[int] = None
    created_at: Optional[dt.datetime] = None
    updated_at: Optional[dt.datetime] = None
    relevance: float = 1.0
    applied: bool = False

    @property
    def level(self) -> Severity:
        return Severity.coerce(self.severity)

    def sections(self) -> List[tuple]:
        """Ordered (heading, body) pairs for rendering in the UI and reports."""
        return [
            ("Explanation", self.explanation),
            ("Why it is dangerous", self.why_dangerous),
            ("Immediate action", self.immediate_action),
            ("Long-term fix", self.long_term_fix),
            ("Firewall recommendation", self.firewall_recommendation),
            ("Monitoring recommendation", self.monitoring_recommendation),
            ("Verification steps", self.verification_steps),
            ("Reference commands", self.reference_commands),
        ]


# =========================================================================== #
# Operations
# =========================================================================== #
@dataclass
class LogEntry(BaseModel):
    id: Optional[int] = None
    ts: Optional[dt.datetime] = None
    level: str = "INFO"
    category: str = "SYSTEM"
    source: str = ""
    user_id: Optional[int] = None
    username: str = ""
    message: str = ""
    details_json: Dict[str, Any] = field(default_factory=dict)
    ip_address: str = ""


@dataclass
class AuditEntry(BaseModel):
    id: Optional[int] = None
    ts: Optional[dt.datetime] = None
    user_id: Optional[int] = None
    username: str = ""
    action: str = ""
    entity_type: str = ""
    entity_id: str = ""
    result: str = "SUCCESS"
    ip_address: str = ""
    before_json: Dict[str, Any] = field(default_factory=dict)
    after_json: Dict[str, Any] = field(default_factory=dict)
    detail: str = ""


@dataclass
class Report(BaseModel):
    id: Optional[int] = None
    user_id: Optional[int] = None
    username: str = ""
    title: str = ""
    report_type: str = "FULL"
    format: str = "PDF"
    file_path: str = ""
    period_start: Optional[dt.datetime] = None
    period_end: Optional[dt.datetime] = None
    generated_at: Optional[dt.datetime] = None
    size_bytes: int = 0
    checksum: str = ""
    status: str = "READY"
    summary_json: Dict[str, Any] = field(default_factory=dict)

    @property
    def size_display(self) -> str:
        return human_bytes(self.size_bytes)


@dataclass
class Notification(BaseModel):
    id: Optional[int] = None
    user_id: Optional[int] = None
    title: str = ""
    body: str = ""
    severity: str = "INFO"
    link_view: str = ""
    link_id: str = ""
    is_read: bool = False
    created_at: Optional[dt.datetime] = None

    @property
    def level(self) -> Severity:
        return Severity.coerce(self.severity)


@dataclass
class SystemStatus(BaseModel):
    id: Optional[int] = None
    ts: Optional[dt.datetime] = None
    cpu_percent: float = 0.0
    memory_percent: float = 0.0
    disk_percent: float = 0.0
    db_status: str = "UNKNOWN"
    capture_status: str = "STOPPED"
    ids_status: str = "STOPPED"
    scan_status: str = "IDLE"
    packets_total: int = 0
    packets_per_second: float = 0.0
    alerts_today: int = 0
    active_hosts: int = 0
    open_threats: int = 0
    threat_level: str = "GREEN"
    threat_score: float = 0.0
