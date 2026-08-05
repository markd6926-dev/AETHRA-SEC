"""Risk scoring and vulnerability derivation from scan results.

Nmap tells you a port is open and what is listening on it. It does not tell you
whether that matters. This module supplies the judgement: it converts raw port
and service facts into a severity, a numeric score, a recommended action and --
where the evidence supports it -- a concrete vulnerability finding.

Scoring is deliberately transparent rather than clever. Every score can be
traced to a rule a student can read, which matters more in a teaching platform
than squeezing out a marginally better ranking.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from ...core.constants import (
    HIGH_RISK_PORTS,
    MEDIUM_RISK_PORTS,
    Severity,
    WELL_KNOWN_PORTS,
)
from ..mitigation.knowledge_base import PORT_TO_KEY

# Services whose mere presence is a finding, with the knowledge-base key that
# explains what to do about it.
CRITICAL_SERVICES = {
    23: ("EXPOSED_TELNET", Severity.CRITICAL, 9.0,
         "Telnet transmits credentials in clear text"),
    445: ("EXPOSED_SMB", Severity.CRITICAL, 8.5,
          "SMB is the primary ransomware propagation path"),
    139: ("EXPOSED_SMB", Severity.HIGH, 7.0,
          "NetBIOS session service leaks host and user information"),
    3389: ("EXPOSED_RDP", Severity.CRITICAL, 8.8,
           "RDP is the most attacked remote-access service"),
    21: ("EXPOSED_FTP", Severity.HIGH, 7.5,
         "FTP transmits credentials and file contents in clear text"),
    5900: ("EXPOSED_VNC", Severity.HIGH, 7.8,
           "VNC frequently runs with weak or absent authentication"),
    1433: ("EXPOSED_DATABASE", Severity.CRITICAL, 8.2,
           "Microsoft SQL Server reachable over the network"),
    3306: ("EXPOSED_DATABASE", Severity.CRITICAL, 8.2,
           "MySQL reachable over the network"),
    5432: ("EXPOSED_DATABASE", Severity.CRITICAL, 8.0,
           "PostgreSQL reachable over the network"),
    27017: ("EXPOSED_DATABASE", Severity.CRITICAL, 8.6,
            "MongoDB reachable over the network"),
    6379: ("EXPOSED_DATABASE", Severity.CRITICAL, 9.2,
           "Redis defaults to no authentication at all"),
    9200: ("EXPOSED_DATABASE", Severity.HIGH, 7.6,
           "Elasticsearch reachable over the network"),
    1521: ("EXPOSED_DATABASE", Severity.HIGH, 7.4,
           "Oracle database reachable over the network"),
    69: ("CLEARTEXT_PROTOCOL", Severity.HIGH, 7.0,
         "TFTP provides file transfer with no authentication"),
    161: ("CLEARTEXT_PROTOCOL", Severity.MEDIUM, 5.5,
          "SNMP v1/v2c community strings travel unencrypted"),
    512: ("CLEARTEXT_PROTOCOL", Severity.CRITICAL, 8.8,
          "rexec permits remote command execution over cleartext"),
    513: ("CLEARTEXT_PROTOCOL", Severity.CRITICAL, 8.8,
          "rlogin trusts hostnames for authentication"),
    514: ("CLEARTEXT_PROTOCOL", Severity.CRITICAL, 8.8,
          "rsh performs no meaningful authentication"),
}

#: Operating systems past end of support. Running these is itself a finding.
EOL_OS_PATTERNS = [
    (re.compile(r"windows\s*(xp|2000|vista|7\b|8\b|server\s*200[038])", re.I),
     Severity.CRITICAL, "Operating system is past end of support and receives no "
                        "security updates"),
    (re.compile(r"windows\s*server\s*201[26]", re.I),
     Severity.MEDIUM, "Operating system is approaching or past mainstream support"),
    (re.compile(r"ubuntu\s*(1[0-8])\.", re.I),
     Severity.HIGH, "Ubuntu release is past end of standard support"),
    (re.compile(r"centos\s*[678]?\b", re.I),
     Severity.HIGH, "CentOS is end of life; migrate to a supported rebuild"),
    (re.compile(r"debian\s*[1-9]\b", re.I),
     Severity.HIGH, "Debian release is past end of support"),
]

#: Product/version patterns with well-known problems.
VULNERABLE_VERSIONS = [
    (re.compile(r"openssh[_\s]*([1-6]\.|7\.[0-3])", re.I), Severity.HIGH, 7.5,
     "OpenSSH version has publicly known vulnerabilities", "WEAK_SERVICE_VERSION"),
    (re.compile(r"apache.*?(1\.|2\.0\.|2\.2\.|2\.4\.[0-9]\b|2\.4\.[1-4][0-9]\b)", re.I),
     Severity.HIGH, 7.2,
     "Apache httpd version has published vulnerabilities", "WEAK_SERVICE_VERSION"),
    (re.compile(r"nginx[/\s]*(0\.|1\.[0-9]\.|1\.1[0-6]\.)", re.I), Severity.MEDIUM, 6.1,
     "nginx version is outdated", "WEAK_SERVICE_VERSION"),
    (re.compile(r"vsftpd\s*2\.3\.4", re.I), Severity.CRITICAL, 10.0,
     "vsftpd 2.3.4 shipped with a backdoor granting a root shell",
     "WEAK_SERVICE_VERSION"),
    (re.compile(r"proftpd\s*1\.3\.(2|3[a-c]?)\b", re.I), Severity.CRITICAL, 9.0,
     "ProFTPD version is affected by remote code execution flaws",
     "WEAK_SERVICE_VERSION"),
    (re.compile(r"samba\s*(3\.|4\.[0-4]\.)", re.I), Severity.HIGH, 7.8,
     "Samba version is affected by remote code execution flaws",
     "WEAK_SERVICE_VERSION"),
    (re.compile(r"mysql\s*(4\.|5\.[0-5]\.)", re.I), Severity.HIGH, 7.0,
     "MySQL version is past end of support", "WEAK_SERVICE_VERSION"),
    (re.compile(r"php[/\s]*([45]\.|7\.[0-3])", re.I), Severity.HIGH, 7.4,
     "PHP version is past end of support", "WEAK_SERVICE_VERSION"),
    (re.compile(r"openssl[/\s]*(0\.9|1\.0\.1[a-f]?)\b", re.I), Severity.CRITICAL, 9.4,
     "OpenSSL version is affected by Heartbleed-era vulnerabilities",
     "WEAK_SERVICE_VERSION"),
    (re.compile(r"microsoft\s*iis[/\s]*([1-7]\.)", re.I), Severity.HIGH, 7.6,
     "IIS version is past end of support", "WEAK_SERVICE_VERSION"),
    (re.compile(r"(sql\s*server|mssql).*200[058]", re.I), Severity.CRITICAL, 8.4,
     "SQL Server version is past end of support", "WEAK_SERVICE_VERSION"),
    (re.compile(r"exim\s*4\.(8[0-9]|9[0-2])\b", re.I), Severity.CRITICAL, 9.8,
     "Exim version is affected by remote code execution flaws",
     "WEAK_SERVICE_VERSION"),
]

# Ports that carry credentials or data without encryption.
CLEARTEXT_PORTS = {21, 23, 25, 80, 110, 143, 161, 389, 512, 513, 514, 1521, 8080}


@dataclass
class Assessment:
    """The verdict on a single port or a whole host."""

    score: float = 0.0                     # 0-100
    severity: Severity = Severity.INFO
    action: str = ""
    reasons: List[str] = field(default_factory=list)
    vulnerabilities: List[Dict[str, Any]] = field(default_factory=list)
    threat_keys: List[str] = field(default_factory=list)

    def add_reason(self, text: str) -> None:
        if text and text not in self.reasons:
            self.reasons.append(text)


# --------------------------------------------------------------------------- #
# Port-level assessment
# --------------------------------------------------------------------------- #
def assess_port(port_number: int, protocol: str = "tcp", service_name: str = "",
                product: str = "", version: str = "",
                state: str = "open", extra_info: str = "") -> Assessment:
    """Score one open port and describe what to do about it."""
    result = Assessment()
    if state != "open":
        result.action = "No action required while the port is not open."
        return result

    port_number = int(port_number)
    banner = " ".join(filter(None, [product, version, extra_info])).strip()

    # 1. Base score from the port's inherent exposure.
    if port_number in CRITICAL_SERVICES:
        key, severity, cvss, why = CRITICAL_SERVICES[port_number]
        result.score = max(result.score, severity.score)
        result.severity = severity
        result.add_reason(why)
        result.threat_keys.append(key)
        result.vulnerabilities.append({
            "vuln_key": key,
            "title": f"{_service_label(port_number, service_name)} exposed on "
                     f"port {port_number}/{protocol}",
            "description": why,
            "severity": str(severity),
            "cvss_score": cvss,
            "category": "EXPOSED_SERVICE",
            "evidence": f"Port {port_number}/{protocol} open"
                        + (f", banner: {banner}" if banner else ""),
            "confidence": 90,
        })
    elif port_number in HIGH_RISK_PORTS:
        result.score = max(result.score, Severity.HIGH.score)
        result.severity = Severity.HIGH
        result.add_reason(HIGH_RISK_PORTS[port_number])
    elif port_number in MEDIUM_RISK_PORTS:
        result.score = max(result.score, Severity.MEDIUM.score)
        result.severity = Severity.MEDIUM
        result.add_reason(MEDIUM_RISK_PORTS[port_number])
    else:
        result.score = max(result.score, Severity.LOW.score)
        result.severity = Severity.LOW
        result.add_reason("Open port increases the reachable attack surface")

    # 2. Cleartext protocols.
    if port_number in CLEARTEXT_PORTS and port_number not in CRITICAL_SERVICES:
        result.score = min(100.0, result.score + 8)
        result.add_reason("Protocol does not encrypt credentials or content")
        result.threat_keys.append("CLEARTEXT_PROTOCOL")
        result.vulnerabilities.append({
            "vuln_key": "CLEARTEXT_PROTOCOL",
            "title": f"Cleartext service on port {port_number}/{protocol}",
            "description": "Traffic on this port is not encrypted. Credentials and "
                           "data are readable by anyone on the network path.",
            "severity": str(Severity.MEDIUM),
            "cvss_score": 5.3,
            "category": "ENCRYPTION",
            "evidence": f"{_service_label(port_number, service_name)} on "
                        f"{port_number}/{protocol}",
            "confidence": 80,
        })

    # 3. Version-specific findings.
    if banner:
        for pattern, severity, cvss, description, key in VULNERABLE_VERSIONS:
            if pattern.search(banner):
                result.score = max(result.score, severity.score + 5)
                if severity.score > result.severity.score:
                    result.severity = severity
                result.add_reason(description)
                result.threat_keys.append(key)
                result.vulnerabilities.append({
                    "vuln_key": key,
                    "title": f"Outdated {product or service_name or 'service'} "
                             f"on port {port_number}",
                    "description": description,
                    "severity": str(severity),
                    "cvss_score": cvss,
                    "category": "OUTDATED_SOFTWARE",
                    "evidence": f"Detected banner: {banner}",
                    "confidence": 75,
                })
                break

    # 4. Unrecognised service on a high port -- possible backdoor.
    if (port_number > 10000 and port_number not in WELL_KNOWN_PORTS
            and service_name in ("", "unknown", "tcpwrapped")):
        result.score = min(100.0, result.score + 12)
        result.add_reason("Unidentified service on a non-standard high port")
        result.threat_keys.append("PROTOCOL_ANOMALY")

    result.score = min(100.0, round(result.score, 1))
    result.severity = Severity.from_score(result.score) \
        if result.severity == Severity.INFO else result.severity
    result.action = recommended_action(port_number, protocol, service_name, result)
    return result


def _service_label(port_number: int, service_name: str) -> str:
    return (service_name or WELL_KNOWN_PORTS.get(port_number, "service")).upper()


def recommended_action(port_number: int, protocol: str, service_name: str,
                       assessment: Assessment) -> str:
    """One-line, actionable guidance for a table cell."""
    label = _service_label(port_number, service_name)
    if port_number in (23, 512, 513, 514):
        return f"Disable {label} immediately and replace with SSH."
    if port_number in (21, 69):
        return f"Replace {label} with SFTP and disable anonymous access."
    if port_number in (139, 445):
        return "Block SMB at network boundaries; confirm SMBv1 is disabled."
    if port_number == 3389:
        return "Place RDP behind a VPN, require NLA and enable MFA."
    if port_number in (1433, 3306, 5432, 6379, 27017, 9200, 1521):
        return "Bind to localhost or restrict to application servers only."
    if port_number in (5900, 5901, 5902):
        return "Tunnel VNC over SSH and require a strong password."
    if port_number == 22:
        return "Restrict SSH to admin subnets; disable password authentication."
    if port_number in (80, 8080):
        return "Redirect to HTTPS and enable HSTS."
    if port_number == 161:
        return "Upgrade to SNMPv3 and change default community strings."
    if port_number == 25:
        return "Verify the server is not an open relay; require TLS."
    if port_number == 53:
        return "Disable open recursion and restrict to internal clients."
    if assessment.severity in (Severity.CRITICAL, Severity.HIGH):
        return f"Restrict access to port {port_number}/{protocol} or disable the service."
    if assessment.severity == Severity.MEDIUM:
        return f"Confirm {label} on {port_number}/{protocol} is required, then firewall it."
    return f"Verify {label} on port {port_number}/{protocol} is intentional."


# --------------------------------------------------------------------------- #
# Host-level assessment
# --------------------------------------------------------------------------- #
def assess_host(ports: List[Dict[str, Any]], *, os_name: str = "",
                hostname: str = "") -> Assessment:
    """Aggregate port assessments plus OS-level findings into a host verdict.

    The aggregate is intentionally *not* a sum: a host with twenty low-risk
    ports is not more dangerous than one running Telnet. The worst finding
    dominates, with a modest surcharge for breadth of exposure.
    """
    result = Assessment()
    open_ports = [p for p in ports if p.get("state", "open") == "open"]

    worst = 0.0
    for port in open_ports:
        score = float(port.get("risk_score") or 0)
        if not score:
            assessment = assess_port(
                port.get("port_number", 0), port.get("protocol", "tcp"),
                port.get("service_name", ""), port.get("product", ""),
                port.get("version", ""), port.get("state", "open"),
                port.get("extra_info", ""))
            score = assessment.score
            result.vulnerabilities.extend(assessment.vulnerabilities)
            result.threat_keys.extend(assessment.threat_keys)
            for reason in assessment.reasons:
                result.add_reason(reason)
        else:
            key = PORT_TO_KEY.get(int(port.get("port_number", 0)))
            if key:
                result.threat_keys.append(key)
        worst = max(worst, score)

    breadth = min(15.0, len(open_ports) * 1.5)
    result.score = min(100.0, worst + breadth)

    if open_ports:
        result.add_reason(
            f"{len(open_ports)} open port(s) reachable on this host")

    # Operating system findings.
    if os_name:
        for pattern, severity, description in EOL_OS_PATTERNS:
            if pattern.search(os_name):
                result.score = min(100.0, max(result.score, severity.score + 5))
                result.add_reason(f"{description} ({os_name})")
                result.threat_keys.append("WEAK_SERVICE_VERSION")
                result.vulnerabilities.append({
                    "vuln_key": "WEAK_SERVICE_VERSION",
                    "title": f"Unsupported operating system: {os_name}",
                    "description": description,
                    "severity": str(severity),
                    "cvss_score": 8.0 if severity == Severity.CRITICAL else 6.5,
                    "category": "OUTDATED_SOFTWARE",
                    "evidence": f"OS fingerprint: {os_name}",
                    "confidence": 70,
                })
                break

    result.score = round(result.score, 1)
    result.severity = Severity.from_score(result.score)
    result.threat_keys = list(dict.fromkeys(result.threat_keys))
    result.action = _host_action(result, open_ports)
    return result


def _host_action(assessment: Assessment, open_ports: List[Dict[str, Any]]) -> str:
    if assessment.severity == Severity.CRITICAL:
        return ("Treat as a priority: close or restrict the critical services listed "
                "below before this host is targeted.")
    if assessment.severity == Severity.HIGH:
        return "Review every open port and firewall those without a business need."
    if assessment.severity == Severity.MEDIUM:
        return "Confirm the exposed services are required and correctly configured."
    if not open_ports:
        return "No open ports detected. Confirm the host is intentionally silent."
    return "Exposure looks reasonable. Keep the host in the scan schedule."


def scan_risk(host_assessments: List[Assessment]) -> Tuple[float, Severity]:
    """Overall score for a whole scan: worst host, nudged by how many are bad."""
    if not host_assessments:
        return 0.0, Severity.INFO
    worst = max(a.score for a in host_assessments)
    serious = sum(1 for a in host_assessments
                  if a.severity in (Severity.CRITICAL, Severity.HIGH))
    score = min(100.0, worst + min(10.0, serious * 2.0))
    return round(score, 1), Severity.from_score(score)


def summarise(assessment: Assessment, limit: int = 3) -> str:
    """Short human-readable justification for the score."""
    if not assessment.reasons:
        return "No notable exposure detected."
    reasons = assessment.reasons[:limit]
    text = "; ".join(reasons)
    if len(assessment.reasons) > limit:
        text += f" (+{len(assessment.reasons) - limit} more)"
    return text
