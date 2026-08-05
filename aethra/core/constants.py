"""Shared enumerations and constant tables for AETHRA-SEC.

Everything here is deliberately dependency-free so that any layer -- database,
engine, UI -- can import it without creating a cycle.
"""
from __future__ import annotations

from enum import Enum

APP_NAME = "AETHRA-SEC"
APP_TAGLINE = (
    "Unified Automated Penetration Testing, Real-Time Traffic Analysis "
    "and Threat Mitigation"
)
APP_VERSION = "1.0.0"
APP_BUILD = "2026.08"


class StrEnum(str, Enum):
    """`str` mixin enum so values serialise straight into SQL and JSON."""

    def __str__(self) -> str:  # pragma: no cover - trivial
        return str(self.value)


# --------------------------------------------------------------------------- #
# Severity / risk
# --------------------------------------------------------------------------- #
class Severity(StrEnum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

    @property
    def score(self) -> int:
        return SEVERITY_SCORE[self]

    @classmethod
    def from_score(cls, score: float) -> "Severity":
        if score >= 85:
            return cls.CRITICAL
        if score >= 65:
            return cls.HIGH
        if score >= 40:
            return cls.MEDIUM
        if score >= 15:
            return cls.LOW
        return cls.INFO

    @classmethod
    def coerce(cls, value) -> "Severity":
        """Best-effort conversion from anything a tool might hand us."""
        if isinstance(value, cls):
            return value
        if value is None:
            return cls.INFO
        if isinstance(value, (int, float)):
            return cls.from_score(float(value))
        text = str(value).strip().upper()
        aliases = {
            "INFORMATIONAL": cls.INFO,
            "NONE": cls.INFO,
            "WARN": cls.MEDIUM,
            "WARNING": cls.MEDIUM,
            "SEVERE": cls.HIGH,
            "EMERGENCY": cls.CRITICAL,
            "1": cls.CRITICAL,   # Snort priority 1 is the most urgent
            "2": cls.HIGH,
            "3": cls.MEDIUM,
            "4": cls.LOW,
        }
        if text in aliases:
            return aliases[text]
        try:
            return cls(text)
        except ValueError:
            return cls.INFO


SEVERITY_SCORE = {
    Severity.INFO: 5,
    Severity.LOW: 25,
    Severity.MEDIUM: 50,
    Severity.HIGH: 75,
    Severity.CRITICAL: 95,
}

SEVERITY_ORDER = [
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.INFO,
]


class ThreatLevel(StrEnum):
    """Aggregate posture shown on the dashboard gauge."""

    GREEN = "GREEN"
    BLUE = "BLUE"
    YELLOW = "YELLOW"
    ORANGE = "ORANGE"
    RED = "RED"

    @classmethod
    def from_score(cls, score: float) -> "ThreatLevel":
        if score >= 85:
            return cls.RED
        if score >= 60:
            return cls.ORANGE
        if score >= 35:
            return cls.YELLOW
        if score >= 15:
            return cls.BLUE
        return cls.GREEN

    @property
    def label(self) -> str:
        return {
            ThreatLevel.GREEN: "NORMAL",
            ThreatLevel.BLUE: "GUARDED",
            ThreatLevel.YELLOW: "ELEVATED",
            ThreatLevel.ORANGE: "HIGH",
            ThreatLevel.RED: "SEVERE",
        }[self]


# --------------------------------------------------------------------------- #
# Identity
# --------------------------------------------------------------------------- #
class Role(StrEnum):
    ADMIN = "ADMIN"
    USER = "USER"


class Permission(StrEnum):
    # scanning
    SCAN_RUN = "scan.run"
    SCAN_VIEW = "scan.view"
    SCAN_VIEW_ALL = "scan.view_all"
    SCAN_DELETE = "scan.delete"
    # monitoring
    CAPTURE_START = "capture.start"
    CAPTURE_STOP = "capture.stop"
    CAPTURE_VIEW = "capture.view"
    CAPTURE_EXPORT = "capture.export"
    # detection
    ALERT_VIEW = "alert.view"
    ALERT_ACK = "alert.acknowledge"
    ALERT_DELETE = "alert.delete"
    IDS_CONTROL = "ids.control"
    # threats & mitigation
    THREAT_VIEW = "threat.view"
    THREAT_MANAGE = "threat.manage"
    MITIGATION_VIEW = "mitigation.view"
    MITIGATION_MANAGE = "mitigation.manage"
    # reporting
    REPORT_GENERATE = "report.generate"
    REPORT_VIEW = "report.view"
    REPORT_DELETE = "report.delete"
    # logs
    LOG_VIEW = "log.view"
    LOG_EXPORT = "log.export"
    LOG_DELETE = "log.delete"
    AUDIT_VIEW = "audit.view"
    # administration
    USER_MANAGE = "user.manage"
    SETTINGS_MANAGE = "settings.manage"
    SYSTEM_MAINTAIN = "system.maintain"


ROLE_PERMISSIONS = {
    Role.ADMIN: [p for p in Permission],
    Role.USER: [
        Permission.SCAN_RUN,
        Permission.SCAN_VIEW,
        Permission.CAPTURE_START,
        Permission.CAPTURE_STOP,
        Permission.CAPTURE_VIEW,
        Permission.CAPTURE_EXPORT,
        Permission.ALERT_VIEW,
        Permission.ALERT_ACK,
        Permission.THREAT_VIEW,
        Permission.MITIGATION_VIEW,
        Permission.REPORT_GENERATE,
        Permission.REPORT_VIEW,
        Permission.LOG_VIEW,
    ],
}


# --------------------------------------------------------------------------- #
# Operational status
# --------------------------------------------------------------------------- #
class ServiceState(StrEnum):
    STOPPED = "STOPPED"
    STARTING = "STARTING"
    RUNNING = "RUNNING"
    PAUSED = "PAUSED"
    STOPPING = "STOPPING"
    ERROR = "ERROR"
    UNAVAILABLE = "UNAVAILABLE"


class SourceMode(StrEnum):
    """Where a subsystem's data actually came from."""

    REAL = "REAL"
    SIMULATED = "SIMULATED"


class ScanStatus(StrEnum):
    QUEUED = "QUEUED"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"


class ThreatStatus(StrEnum):
    NEW = "NEW"
    INVESTIGATING = "INVESTIGATING"
    MITIGATED = "MITIGATED"
    RESOLVED = "RESOLVED"
    FALSE_POSITIVE = "FALSE_POSITIVE"


class AlertStatus(StrEnum):
    NEW = "NEW"
    ACKNOWLEDGED = "ACKNOWLEDGED"
    ESCALATED = "ESCALATED"
    DISMISSED = "DISMISSED"


class Verdict(StrEnum):
    """Analyst feedback used to compute detection accuracy metrics."""

    TRUE_POSITIVE = "TRUE_POSITIVE"
    FALSE_POSITIVE = "FALSE_POSITIVE"
    FALSE_NEGATIVE = "FALSE_NEGATIVE"
    TRUE_NEGATIVE = "TRUE_NEGATIVE"


# --------------------------------------------------------------------------- #
# Attack taxonomy -- shared by Snort categorisation, heuristics and the KB
# --------------------------------------------------------------------------- #
class AttackCategory(StrEnum):
    PORT_SCAN = "PORT_SCAN"
    RECONNAISSANCE = "RECONNAISSANCE"
    BRUTE_FORCE = "BRUTE_FORCE"
    SYN_FLOOD = "SYN_FLOOD"
    UDP_FLOOD = "UDP_FLOOD"
    ICMP_FLOOD = "ICMP_FLOOD"
    HTTP_FLOOD = "HTTP_FLOOD"
    DOS = "DOS"
    SUSPICIOUS_PAYLOAD = "SUSPICIOUS_PAYLOAD"
    MALWARE = "MALWARE"
    EXPLOITATION = "EXPLOITATION"
    POLICY_VIOLATION = "POLICY_VIOLATION"
    PROTOCOL_ANOMALY = "PROTOCOL_ANOMALY"
    DATA_EXFILTRATION = "DATA_EXFILTRATION"
    ARP_SPOOFING = "ARP_SPOOFING"
    DNS_TUNNELING = "DNS_TUNNELING"
    WEB_ATTACK = "WEB_ATTACK"
    UNKNOWN = "UNKNOWN"


ATTACK_LABELS = {
    AttackCategory.PORT_SCAN: "Port Scan",
    AttackCategory.RECONNAISSANCE: "Reconnaissance",
    AttackCategory.BRUTE_FORCE: "Brute Force",
    AttackCategory.SYN_FLOOD: "TCP SYN Flood",
    AttackCategory.UDP_FLOOD: "UDP Flood",
    AttackCategory.ICMP_FLOOD: "ICMP Flood",
    AttackCategory.HTTP_FLOOD: "HTTP Flood",
    AttackCategory.DOS: "Denial of Service",
    AttackCategory.SUSPICIOUS_PAYLOAD: "Suspicious Payload",
    AttackCategory.MALWARE: "Known Malware Signature",
    AttackCategory.EXPLOITATION: "Exploitation Attempt",
    AttackCategory.POLICY_VIOLATION: "Policy Violation",
    AttackCategory.PROTOCOL_ANOMALY: "Protocol Anomaly",
    AttackCategory.DATA_EXFILTRATION: "Data Exfiltration",
    AttackCategory.ARP_SPOOFING: "ARP Spoofing",
    AttackCategory.DNS_TUNNELING: "DNS Tunneling",
    AttackCategory.WEB_ATTACK: "Web Application Attack",
    AttackCategory.UNKNOWN: "Uncategorised",
}


# --------------------------------------------------------------------------- #
# Networking reference data
# --------------------------------------------------------------------------- #
PROTOCOLS = [
    "TCP", "UDP", "ICMP", "ARP", "HTTP", "HTTPS", "DNS",
    "FTP", "SSH", "SMTP", "DHCP", "TLS", "NTP", "SMB", "RDP", "OTHER",
]

WELL_KNOWN_PORTS = {
    20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp",
    53: "domain", 67: "dhcps", 68: "dhcpc", 69: "tftp", 80: "http",
    110: "pop3", 111: "rpcbind", 123: "ntp", 135: "msrpc", 137: "netbios-ns",
    139: "netbios-ssn", 143: "imap", 161: "snmp", 389: "ldap", 443: "https",
    445: "microsoft-ds", 465: "smtps", 514: "syslog", 587: "submission",
    631: "ipp", 993: "imaps", 995: "pop3s", 1080: "socks", 1433: "ms-sql-s",
    1521: "oracle", 1723: "pptp", 2049: "nfs", 3128: "squid-http",
    3306: "mysql", 3389: "ms-wbt-server", 5060: "sip", 5432: "postgresql",
    5900: "vnc", 5985: "wsman", 6379: "redis", 8000: "http-alt",
    8080: "http-proxy", 8443: "https-alt", 9200: "elasticsearch",
    27017: "mongodb",
}

# Services that should essentially never be exposed on a lab LAN edge.
HIGH_RISK_PORTS = {
    21: "Cleartext FTP credentials",
    23: "Telnet transmits credentials in the clear",
    69: "TFTP has no authentication",
    111: "rpcbind enumerates RPC services",
    135: "MSRPC endpoint mapper is a classic lateral-movement vector",
    139: "NetBIOS session service leaks host information",
    445: "SMB is the primary ransomware propagation path",
    512: "rexec permits remote command execution",
    513: "rlogin trusts hostnames",
    514: "rsh has no meaningful authentication",
    1433: "Exposed MSSQL is brute-forced constantly",
    3306: "Exposed MySQL is brute-forced constantly",
    3389: "RDP is the most attacked remote-access service",
    5432: "Exposed PostgreSQL is brute-forced constantly",
    5900: "VNC frequently runs without a password",
    6379: "Redis defaults to no authentication",
    27017: "MongoDB historically shipped unauthenticated",
}

MEDIUM_RISK_PORTS = {
    22: "SSH exposure invites credential attacks",
    25: "Open SMTP may be abused for relay",
    53: "DNS may be abused for amplification or tunneling",
    80: "Cleartext HTTP",
    161: "SNMP community strings are often left at 'public'",
    389: "Cleartext LDAP",
    8080: "Alternate HTTP port often hosts admin panels",
}


# --------------------------------------------------------------------------- #
# Event topics published on the EventBus
# --------------------------------------------------------------------------- #
class Topic(StrEnum):
    # lifecycle
    APP_READY = "app.ready"
    APP_SHUTDOWN = "app.shutdown"
    SERVICE_STATE = "service.state"
    # auth
    AUTH_LOGIN = "auth.login"
    AUTH_LOGOUT = "auth.logout"
    AUTH_FAILED = "auth.failed"
    # scanning
    SCAN_STARTED = "scan.started"
    SCAN_PROGRESS = "scan.progress"
    SCAN_HOST_FOUND = "scan.host_found"
    SCAN_COMPLETED = "scan.completed"
    SCAN_FAILED = "scan.failed"
    # capture
    CAPTURE_STARTED = "capture.started"
    CAPTURE_PACKET = "capture.packet"
    CAPTURE_STATS = "capture.stats"
    CAPTURE_STOPPED = "capture.stopped"
    # detection
    ALERT_RAISED = "alert.raised"
    IDS_STATE = "ids.state"
    # correlation / mitigation
    THREAT_RAISED = "threat.raised"
    THREAT_UPDATED = "threat.updated"
    MITIGATION_READY = "mitigation.ready"
    # misc
    HEALTH_TICK = "health.tick"
    NOTIFICATION = "notification"
    LOG_WRITTEN = "log.written"
    REPORT_READY = "report.ready"
    DASHBOARD_REFRESH = "dashboard.refresh"


# --------------------------------------------------------------------------- #
# Nmap scan profiles offered in the UI
# --------------------------------------------------------------------------- #
SCAN_PROFILES = {
    "quick": {
        "label": "Quick Scan",
        "arguments": "-T4 -F",
        "description": "Top 100 ports, fast timing. Seconds per host.",
        "needs_root": False,
    },
    "standard": {
        "label": "Standard Scan",
        "arguments": "-T4 -sV --top-ports 200",
        "description": "Top 200 ports with service/version detection.",
        "needs_root": False,
    },
    "intense": {
        "label": "Intense Scan",
        "arguments": "-T4 -A -v",
        "description": "Service, OS, script and traceroute detection.",
        "needs_root": True,
    },
    "full": {
        "label": "Full Port Scan",
        "arguments": "-T4 -p- -sV",
        "description": "All 65535 TCP ports. Slow but complete.",
        "needs_root": False,
    },
    "discovery": {
        "label": "Host Discovery",
        "arguments": "-sn",
        "description": "Ping sweep only. Builds the host inventory.",
        "needs_root": False,
    },
    "os": {
        "label": "OS Detection",
        "arguments": "-O --osscan-guess",
        "description": "TCP/IP fingerprinting for operating systems.",
        "needs_root": True,
    },
    "vuln": {
        "label": "Vulnerability Scan",
        "arguments": "-sV --script vuln",
        "description": "NSE vulnerability scripts against detected services.",
        "needs_root": False,
    },
    "udp": {
        "label": "UDP Top Ports",
        "arguments": "-sU --top-ports 50",
        "description": "Common UDP services. Requires privileges.",
        "needs_root": True,
    },
}

DEFAULT_SCAN_PROFILE = "standard"

# Capture display filters offered as one-click presets.
CAPTURE_PRESETS = {
    "All traffic": "",
    "TCP only": "tcp",
    "UDP only": "udp",
    "ICMP only": "icmp",
    "Web (80/443)": "tcp port 80 or tcp port 443",
    "DNS": "udp port 53 or tcp port 53",
    "SSH": "tcp port 22",
    "Mail": "tcp port 25 or tcp port 465 or tcp port 587",
    "ARP": "arp",
    "Non-local": "not net 127.0.0.0/8",
}

MAX_LIVE_PACKET_ROWS = 2000
MAX_LIVE_ALERT_ROWS = 500
DASHBOARD_REFRESH_SECONDS = 5
HEALTH_TICK_SECONDS = 3
