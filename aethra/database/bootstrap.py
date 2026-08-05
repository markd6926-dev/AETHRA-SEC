"""Database bootstrap: create the schema, seed reference data, optionally
generate a realistic demo dataset.

    python -m aethra.database.bootstrap             # schema + roles + admin + KB
    python -m aethra.database.bootstrap --seed      # ... plus demo data
    python -m aethra.database.bootstrap --reset     # drop everything first
"""
from __future__ import annotations

import argparse
import datetime as dt
import logging
import random
import sys
from typing import Any, Dict, List, Optional

from ..core.config import AppConfig, get_config
from ..core.constants import (
    ATTACK_LABELS,
    AttackCategory,
    Role,
    Severity,
    SourceMode,
    ThreatStatus,
    Verdict,
)
from ..core.logging_setup import setup_logging
from ..engines.mitigation import knowledge_base
from ..utils import crypto
from ..utils.netutils import normalise_mac
from .connection import Database, get_database
from .repositories import RepositoryBundle

log = logging.getLogger(__name__)

DEFAULT_ADMIN = ("admin", "Admin@123", "System Administrator", "admin@aethra.local")
DEFAULT_ANALYST = ("analyst", "Analyst@123", "SOC Analyst", "analyst@aethra.local")

DEFAULT_SETTINGS = [
    ("dashboard.refresh_seconds", 5, "int", "dashboard",
     "Seconds between automatic dashboard refreshes"),
    ("dashboard.show_simulated_badge", True, "bool", "dashboard",
     "Show a SIMULATED badge when a subsystem is not using real tooling"),
    ("capture.auto_start", False, "bool", "capture",
     "Begin packet capture automatically after login"),
    ("capture.persist_packets", True, "bool", "capture",
     "Write packet metadata to the database"),
    ("capture.ring_size", 5000, "int", "capture",
     "In-memory packet ring buffer size"),
    ("ids.auto_start", True, "bool", "ids",
     "Connect to the Snort alert socket automatically"),
    ("ids.heuristics_enabled", True, "bool", "ids",
     "Run the built-in heuristic detectors alongside Snort"),
    ("correlation.window_minutes", 15, "int", "correlation",
     "How far back the correlation engine looks for related signals"),
    ("correlation.min_confidence", 40, "int", "correlation",
     "Minimum confidence before a correlated threat is raised"),
    ("retention.packets_days", 7, "int", "retention",
     "Days of packet metadata to keep"),
    ("retention.logs_days", 90, "int", "retention",
     "Days of application logs to keep"),
    ("retention.alerts_days", 180, "int", "retention",
     "Days of IDS alerts to keep"),
    ("reports.default_format", "PDF", "string", "reports",
     "Default output format for generated reports"),
    ("security.session_timeout_minutes", 60, "int", "security",
     "Idle minutes before a session expires"),
    ("security.max_failed_logins", 5, "int", "security",
     "Failed attempts before an account locks"),
    ("ui.theme", "dark", "string", "ui", "Interface theme"),
    ("ui.accent", "cyan", "string", "ui", "Accent colour"),
]


# =========================================================================== #
# Core bootstrap
# =========================================================================== #
def bootstrap(cfg: Optional[AppConfig] = None, *, reset: bool = False,
              seed_demo: bool = False, quiet: bool = False) -> RepositoryBundle:
    cfg = cfg or get_config()
    db = get_database(cfg)

    if reset:
        if not quiet:
            print("Dropping existing schema ...")
        db.drop_schema()

    db.create_schema()
    repos = RepositoryBundle.build(db)

    if not quiet:
        print(f"Schema ready ({db.dialect} at {db.info()['location']})")

    created = seed_reference_data(repos, quiet=quiet)

    if seed_demo:
        seed_demo_data(repos, quiet=quiet)

    return repos


def seed_reference_data(repos: RepositoryBundle, *, quiet: bool = False) -> Dict[str, Any]:
    """Roles, permissions, default accounts, settings and the knowledge base."""
    summary: Dict[str, Any] = {}

    repos.users.ensure_roles()
    summary["roles"] = len(list(Role))

    for username, password, full_name, email in (DEFAULT_ADMIN, DEFAULT_ANALYST):
        if repos.users.by_username(username):
            continue
        role = Role.ADMIN if username == DEFAULT_ADMIN[0] else Role.USER
        repos.users.create(
            username=username,
            password_hash=crypto.hash_password(password),
            role=role, email=email, full_name=full_name,
            must_change_password=True,
        )
        if not quiet:
            print(f"  created {role} account '{username}' (password: {password})")
    summary["users"] = repos.users.count()

    for key, value, value_type, category, description in DEFAULT_SETTINGS:
        if repos.settings.get(key) is None:
            repos.settings.set(key, value, category=category,
                               description=description, value_type=value_type)
    summary["settings"] = len(DEFAULT_SETTINGS)

    kb_count = 0
    for entry in knowledge_base.entries():
        repos.mitigations.upsert(entry)
        kb_count += 1
    summary["mitigations"] = kb_count

    if not quiet:
        print(f"  seeded {kb_count} mitigation knowledge-base entries")

    repos.logs.write(level="INFO", category="SYSTEM", source="bootstrap",
                     message="Database bootstrap completed")
    return summary


# =========================================================================== #
# Demo dataset
# =========================================================================== #
DEMO_HOSTS = [
    # ip, hostname, mac, os, device type, ports
    ("192.168.10.1", "gw-core", "F0:9F:C2:1A:2B:3C", "Ubiquiti EdgeOS 2.0",
     "router", [(22, "ssh", "OpenSSH", "8.2p1"), (53, "domain", "dnsmasq", "2.80"),
                (80, "http", "lighttpd", "1.4.55"), (443, "https", "lighttpd", "1.4.55")]),
    ("192.168.10.10", "srv-files", "00:15:5D:02:11:04", "Windows Server 2019",
     "server", [(135, "msrpc", "Microsoft Windows RPC", ""),
                (139, "netbios-ssn", "Microsoft Windows netbios-ssn", ""),
                (445, "microsoft-ds", "Windows Server 2019 microsoft-ds", ""),
                (3389, "ms-wbt-server", "Microsoft Terminal Services", "")]),
    ("192.168.10.11", "srv-web", "00:0C:29:44:7A:19", "Ubuntu 22.04",
     "server", [(22, "ssh", "OpenSSH", "8.9p1"), (80, "http", "Apache httpd", "2.4.52"),
                (443, "https", "Apache httpd", "2.4.52"),
                (3306, "mysql", "MySQL", "8.0.32")]),
    ("192.168.10.12", "srv-legacy", "00:50:56:9A:11:02", "Windows Server 2008 R2",
     "server", [(21, "ftp", "Microsoft ftpd", ""), (23, "telnet", "Microsoft Telnet", ""),
                (135, "msrpc", "Microsoft Windows RPC", ""),
                (445, "microsoft-ds", "Windows Server 2008 R2 microsoft-ds", ""),
                (1433, "ms-sql-s", "Microsoft SQL Server", "2008")]),
    ("192.168.10.20", "ws-lab-01", "08:00:27:3C:5F:81", "Windows 11 Pro",
     "workstation", [(135, "msrpc", "Microsoft Windows RPC", ""),
                     (445, "microsoft-ds", "Windows 11 microsoft-ds", "")]),
    ("192.168.10.21", "ws-lab-02", "08:00:27:AA:14:9E", "Windows 10 Pro",
     "workstation", [(135, "msrpc", "Microsoft Windows RPC", ""),
                     (445, "microsoft-ds", "Windows 10 microsoft-ds", ""),
                     (5900, "vnc", "RealVNC", "5.3")]),
    ("192.168.10.30", "pi-sensor", "B8:27:EB:44:19:03", "Raspbian GNU/Linux 11",
     "iot", [(22, "ssh", "OpenSSH", "8.4p1"), (1883, "mqtt", "Mosquitto", "2.0.11")]),
    ("192.168.10.40", "printer-hp", "B4:B6:86:07:22:1D", "HP LaserJet firmware",
     "printer", [(80, "http", "HP Embedded Web Server", ""),
                 (161, "snmp", "SNMPv1", ""), (631, "ipp", "HP IPP", ""),
                 (9100, "jetdirect", "HP JetDirect", "")]),
]

DEMO_ATTACKERS = ["203.0.113.66", "198.51.100.24", "192.168.10.21", "45.83.64.19"]

DEMO_SIGNATURES = [
    (AttackCategory.PORT_SCAN, 1000001, "SCAN nmap TCP SYN scan detected",
     "Attempted Information Leak", 2, Severity.MEDIUM),
    (AttackCategory.BRUTE_FORCE, 1000002, "INDICATOR-SCAN SSH brute force login attempt",
     "Attempted Administrator Privilege Gain", 1, Severity.HIGH),
    (AttackCategory.BRUTE_FORCE, 1000003, "PROTOCOL-RDP repeated logon failure",
     "Attempted Administrator Privilege Gain", 1, Severity.HIGH),
    (AttackCategory.SYN_FLOOD, 1000004, "DOS TCP SYN flood detected",
     "Denial of Service", 1, Severity.HIGH),
    (AttackCategory.ICMP_FLOOD, 1000005, "DOS ICMP echo request flood",
     "Denial of Service", 2, Severity.MEDIUM),
    (AttackCategory.WEB_ATTACK, 1000006, "SQL injection attempt in HTTP query string",
     "Web Application Attack", 1, Severity.HIGH),
    (AttackCategory.SUSPICIOUS_PAYLOAD, 1000007,
     "SHELLCODE x86 NOOP sled detected", "Executable Code was Detected", 1,
     Severity.CRITICAL),
    (AttackCategory.RECONNAISSANCE, 1000008, "SCAN ICMP ping sweep",
     "Attempted Information Leak", 3, Severity.LOW),
    (AttackCategory.MALWARE, 1000009, "MALWARE-CNC known command and control checkin",
     "A Network Trojan was Detected", 1, Severity.CRITICAL),
    (AttackCategory.ARP_SPOOFING, 1000010, "SPOOF ARP cache poisoning attempt",
     "Attempted Denial of Service", 1, Severity.CRITICAL),
]

PROTOCOL_MIX = [
    ("TCP", 0.42), ("HTTPS", 0.18), ("DNS", 0.11), ("HTTP", 0.09),
    ("UDP", 0.07), ("ICMP", 0.04), ("ARP", 0.04), ("SSH", 0.03), ("SMTP", 0.02),
]


def seed_demo_data(repos: RepositoryBundle, *, quiet: bool = False,
                   rng: Optional[random.Random] = None) -> Dict[str, int]:
    """Populate a realistic dataset so the dashboard is meaningful on first run.

    Everything written here is stamped ``source_mode = SIMULATED`` so demo data
    is never mistaken for a real observation.
    """
    rng = rng or random.Random(20260804)
    counts: Dict[str, int] = {}
    now = dt.datetime.now()

    # ---------------------------------------------------------- inventory --
    host_ids: Dict[str, int] = {}
    for ip, hostname, mac, os_name, device_type, _ports in DEMO_HOSTS:
        host = repos.hosts.upsert(
            ip, hostname=hostname, mac_address=normalise_mac(mac),
            os_name=os_name, device_type=device_type,
            os_accuracy=rng.randint(88, 99),
            is_gateway=(device_type == "router"),
        )
        host_ids[ip] = host.id
    counts["hosts"] = len(host_ids)

    # ------------------------------------------------------------- scans --
    admin = repos.users.by_username("admin")
    analyst = repos.users.by_username("analyst")
    admin_id = admin.id if admin else None
    analyst_id = analyst.id if analyst else None

    from ..engines.scanning.risk import assess_host, assess_port  # local import

    scan_count = 0
    for days_ago, profile, arguments in (
        (6, "discovery", "-sn"),
        (4, "standard", "-T4 -sV --top-ports 200"),
        (2, "standard", "-T4 -sV --top-ports 200"),
        (0, "intense", "-T4 -A -v"),
    ):
        started = now - dt.timedelta(days=days_ago, hours=rng.randint(0, 6))
        scan_id = repos.scans.create(
            user_id=admin_id if days_ago % 2 == 0 else analyst_id,
            target="192.168.10.0/24", arguments=arguments,
            scan_type=profile, profile=profile,
            source_mode=SourceMode.SIMULATED,
        )
        repos.scans.update_row(scan_id, {"started_at": started})

        total_open = 0
        total_vulns = 0
        max_sev = Severity.INFO
        scan_risk = 0.0
        subset = DEMO_HOSTS if profile != "discovery" else DEMO_HOSTS[:6]

        for ip, hostname, mac, os_name, device_type, ports in subset:
            port_rows: List[Dict[str, Any]] = []
            port_findings: List[Dict[str, Any]] = []
            if profile != "discovery":
                for number, service, product, version in ports:
                    assessment = assess_port(number, "tcp", service, product, version)
                    port_findings.extend(assessment.vulnerabilities)
                    port_rows.append({
                        "port_number": number, "protocol": "tcp", "state": "open",
                        "reason": "syn-ack", "service_name": service,
                        "product": product, "version": version,
                        "risk_level": str(assessment.severity),
                        "risk_score": assessment.score,
                        "recommended_action": assessment.action,
                    })
            host_assessment = assess_host(port_rows, os_name=os_name)
            scan_host_id = repos.scans.add_host(scan_id, {
                "host_id": host_ids[ip], "ip_address": ip, "hostname": hostname,
                "mac_address": normalise_mac(mac), "state": "up",
                "latency_ms": round(rng.uniform(0.3, 9.5), 2),
                "os_name": os_name, "os_accuracy": rng.randint(88, 99),
                "open_ports": len(port_rows), "closed_ports": rng.randint(90, 190),
                "filtered_ports": rng.randint(0, 12),
                "risk_score": host_assessment.score,
                "risk_level": str(host_assessment.severity),
                "recommended_action": host_assessment.action,
            })
            if port_rows:
                repos.scans.add_ports(scan_host_id, port_rows)
            vulns = _dedupe(port_findings + host_assessment.vulnerabilities)
            if vulns:
                repos.scans.add_vulnerabilities(scan_host_id, host_ids[ip], vulns)
                total_vulns += len(vulns)
            total_open += len(port_rows)
            scan_risk = max(scan_risk, host_assessment.score)
            if host_assessment.severity.score > max_sev.score:
                max_sev = host_assessment.severity
            repos.hosts.set_risk(host_ids[ip], host_assessment.score,
                                 str(host_assessment.severity), len(port_rows))

        repos.scans.complete(
            scan_id, hosts_total=len(subset), hosts_up=len(subset),
            ports_open=total_open, vulns_found=total_vulns,
            max_severity=str(max_sev), risk_score=scan_risk,
            duration=rng.uniform(12, 240),
            command_line=f"nmap {arguments} 192.168.10.0/24",
            nmap_version="7.94 (simulated)",
        )
        repos.scans.update_row(scan_id, {
            "finished_at": started + dt.timedelta(seconds=rng.randint(20, 300))})
        scan_count += 1
    counts["scans"] = scan_count

    # ----------------------------------------------------------- capture --
    capture_id = repos.captures.open(
        user_id=analyst_id, interface="sim0", bpf_filter="",
        source_mode=SourceMode.SIMULATED)
    repos.captures.update_row(capture_id, {
        "started_at": now - dt.timedelta(hours=6)})

    packets: List[Dict[str, Any]] = []
    stats: List[Dict[str, Any]] = []
    total_bytes = 0
    ips = list(host_ids.keys())

    for minute in range(360, 0, -1):
        bucket = now - dt.timedelta(minutes=minute)
        # A traffic profile with a working-hours shape plus two attack spikes.
        base = 40 + 30 * abs((bucket.hour - 13) / 13.0 - 1)
        if minute in range(120, 128) or minute in range(35, 41):
            base *= rng.uniform(5.0, 9.0)          # attack windows
        pps = max(3.0, rng.gauss(base, base * 0.18))
        packet_total = int(pps * 60)
        byte_total = int(packet_total * rng.uniform(180, 900))
        total_bytes += byte_total
        stats.append({
            "bucket_ts": bucket, "protocol": "ALL",
            "packets": packet_total, "bytes": byte_total,
            "pps": round(pps, 2), "bps": round(byte_total * 8 / 60.0, 2),
            "unique_src": rng.randint(4, 22), "unique_dst": rng.randint(4, 26),
            "tcp_packets": int(packet_total * 0.62),
            "udp_packets": int(packet_total * 0.22),
            "icmp_packets": int(packet_total * 0.06),
            "other_packets": int(packet_total * 0.10),
        })

    repos.traffic.bulk_record(capture_id, stats)
    counts["traffic_stats"] = len(stats)

    for index in range(1500):
        ts = now - dt.timedelta(seconds=rng.randint(0, 21600))
        protocol = _weighted_choice(rng, PROTOCOL_MIX)
        src = rng.choice(ips + DEMO_ATTACKERS[:2])
        dst = rng.choice(ips)
        if src == dst:
            dst = rng.choice([i for i in ips if i != src])
        src_port, dst_port = _ports_for(rng, protocol)
        length = _length_for(rng, protocol)
        flagged = protocol in ("ICMP",) and rng.random() < 0.05
        packets.append({
            "capture_id": capture_id, "ts": ts, "frame_number": index + 1,
            "src_ip": src, "dst_ip": dst, "src_port": src_port,
            "dst_port": dst_port, "protocol": protocol,
            "highest_layer": protocol, "length": length,
            "ttl": rng.choice([64, 64, 64, 128, 128, 255]),
            "tcp_flags": _flags_for(rng, protocol),
            "info": f"{protocol} {src_port or ''} -> {dst_port or ''}".strip(),
            "is_flagged": flagged,
            "flag_reason": "High ICMP rate from single source" if flagged else "",
        })
    repos.packets.bulk_insert(packets)
    counts["packets"] = len(packets)

    flow_rows = []
    for _ in range(80):
        src, dst = rng.sample(ips, 2)
        protocol = _weighted_choice(rng, PROTOCOL_MIX)
        pkt = rng.randint(6, 4000)
        flow_rows.append({
            "src_ip": src, "dst_ip": dst,
            "src_port": rng.randint(32768, 60999),
            "dst_port": rng.choice([22, 53, 80, 443, 445, 3306, 3389]),
            "protocol": protocol,
            "first_seen": now - dt.timedelta(minutes=rng.randint(10, 360)),
            "last_seen": now - dt.timedelta(minutes=rng.randint(0, 9)),
            "packet_count": pkt, "byte_count": pkt * rng.randint(120, 1400),
            "duration_ms": rng.uniform(200, 900000),
            "state": rng.choice(["ESTABLISHED", "CLOSED", "ESTABLISHED"]),
            "is_suspicious": rng.random() < 0.08,
        })
    for flow in flow_rows:
        repos.flows.upsert(capture_id, flow)
    counts["flows"] = len(flow_rows)

    repos.captures.close(capture_id, packets=len(packets),
                         bytes_total=total_bytes, dropped=rng.randint(0, 40))

    # ------------------------------------------------------------ alerts --
    alerts: List[Dict[str, Any]] = []
    for _ in range(220):
        category, sid, signature, classification, priority, severity = \
            rng.choice(DEMO_SIGNATURES)
        src = rng.choice(DEMO_ATTACKERS)
        dst = rng.choice(ips)
        ts = now - dt.timedelta(minutes=rng.randint(0, 2880))
        alerts.append({
            "source": "SNORT", "source_mode": str(SourceMode.SIMULATED),
            "gid": 1, "sid": sid, "rev": 1,
            "signature": signature, "classification": classification,
            "priority": priority, "severity": str(severity),
            "category": str(category),
            "protocol": rng.choice(["TCP", "TCP", "UDP", "ICMP"]),
            "src_ip": src, "src_port": rng.randint(1024, 65535),
            "dst_ip": dst, "dst_port": rng.choice([22, 80, 443, 445, 1433, 3389]),
            "ts": ts, "capture_id": capture_id,
            "status": rng.choice(["NEW", "NEW", "NEW", "ACKNOWLEDGED"]),
            "raw": f"[**] [1:{sid}:1] {signature} [**]",
        })
    repos.alerts.bulk_add(alerts)
    counts["alerts"] = len(alerts)

    # ----------------------------------------------------------- threats --
    threat_specs = [
        ("BRUTE_FORCE", AttackCategory.BRUTE_FORCE, Severity.HIGH, 78,
         "SSH brute-force campaign against srv-web",
         "203.0.113.66", "192.168.10.11", 22, True, True, True,
         "Port 22 was confirmed open by the most recent scan. The traffic monitor "
         "recorded 412 SSH connection attempts from a single source in 4 minutes, "
         "and Snort matched a brute-force signature 38 times over the same window. "
         "All three subsystems agree: this is an active credential attack against "
         "an exposed service."),
        ("EXPOSED_TELNET", AttackCategory.POLICY_VIOLATION, Severity.CRITICAL, 92,
         "Telnet exposed on srv-legacy",
         "", "192.168.10.12", 23, True, False, False,
         "The vulnerability scan found Telnet listening on 192.168.10.12. The "
         "protocol transmits credentials in clear text and has no safe "
         "configuration. No attack traffic has been observed against it yet, which "
         "makes this the cheapest possible time to fix it."),
        ("PORT_SCAN", AttackCategory.PORT_SCAN, Severity.MEDIUM, 55,
         "Port scan from internal workstation ws-lab-02",
         "192.168.10.21", "192.168.10.0/24", None, False, True, True,
         "An internal workstation contacted 148 distinct ports across 6 hosts in "
         "under 20 seconds. Snort's scan preprocessor confirmed the pattern. An "
         "internal host scanning its own network is either an authorised assessment "
         "or a compromised machine looking for its next target."),
        ("EXPOSED_SMB", AttackCategory.EXPLOITATION, Severity.CRITICAL, 88,
         "SMB exposed on legacy Windows Server 2008 R2",
         "", "192.168.10.12", 445, True, False, True,
         "SMB is reachable on a Windows Server 2008 R2 host, an operating system "
         "that has been out of extended support since January 2020. This is the "
         "exact configuration exploited by EternalBlue-family ransomware."),
        ("SYN_FLOOD", AttackCategory.SYN_FLOOD, Severity.HIGH, 71,
         "TCP SYN flood against srv-web",
         "198.51.100.24", "192.168.10.11", 443, False, True, True,
         "Packet rate to 192.168.10.11:443 reached 1,840 SYN packets per second "
         "with almost no completed handshakes, roughly 22 times the established "
         "baseline for this segment. Snort's DoS rules fired concurrently."),
        ("MALWARE", AttackCategory.MALWARE, Severity.CRITICAL, 95,
         "Command-and-control beaconing from ws-lab-01",
         "192.168.10.20", "45.83.64.19", 443, False, True, True,
         "A workstation is making regular, low-volume outbound connections to a "
         "known command-and-control address at 60-second intervals. The regularity "
         "of the interval is the signature: human-driven traffic is never this "
         "even. Treat the host as compromised."),
        ("WEB_ATTACK", AttackCategory.WEB_ATTACK, Severity.HIGH, 68,
         "SQL injection attempts against srv-web",
         "203.0.113.66", "192.168.10.11", 80, True, True, True,
         "Repeated HTTP requests containing UNION SELECT and boolean-blind "
         "injection patterns were directed at the web application. Port 80 is "
         "confirmed open and running Apache 2.4.52."),
        ("EXPOSED_DATABASE", AttackCategory.POLICY_VIOLATION, Severity.CRITICAL, 84,
         "MySQL reachable from the workstation VLAN",
         "", "192.168.10.11", 3306, True, True, False,
         "MySQL 8.0.32 is listening on a network-reachable interface and was "
         "contacted from the workstation subnet. Database ports should never be "
         "reachable from user networks."),
        ("ICMP_FLOOD", AttackCategory.ICMP_FLOOD, Severity.MEDIUM, 48,
         "ICMP flood against the core gateway",
         "203.0.113.66", "192.168.10.1", None, False, True, True,
         "Sustained ICMP echo requests at 340 packets per second against the "
         "gateway, well above the 120 pps threshold."),
        ("ARP_SPOOFING", AttackCategory.ARP_SPOOFING, Severity.CRITICAL, 90,
         "ARP cache poisoning on the lab segment",
         "192.168.10.21", "192.168.10.1", None, False, True, True,
         "The gateway IP 192.168.10.1 was claimed by two different MAC addresses "
         "within 30 seconds. One host is attempting to place itself between the "
         "gateway and the rest of the segment."),
    ]

    threat_ids: List[int] = []
    for (key, category, severity, risk, title, src, dst, port,
         scan_sig, traffic_sig, ids_sig, narrative) in threat_specs:
        first_seen = now - dt.timedelta(hours=rng.randint(1, 40))
        threat_id = repos.threats.create({
            "threat_key": key, "title": title, "category": str(category),
            "severity": str(severity), "risk_score": float(risk),
            "confidence": min(95, 40 + 18 * sum([scan_sig, traffic_sig, ids_sig])),
            "status": str(rng.choice([ThreatStatus.NEW, ThreatStatus.NEW,
                                      ThreatStatus.INVESTIGATING])),
            "summary": title,
            "narrative": narrative,
            "src_ip": src, "dst_ip": dst, "target_port": port,
            "protocol": "TCP" if port else "ICMP",
            "host_id": host_ids.get(dst),
            "capture_id": capture_id,
            "correlation_rule": "demo_seed",
            "evidence_json": {"seeded": True, "signals": {
                "scan": scan_sig, "traffic": traffic_sig, "ids": ids_sig}},
            "alert_count": rng.randint(3, 60) if ids_sig else 0,
            "packet_count": rng.randint(200, 9000) if traffic_sig else 0,
            "scan_signal": scan_sig, "traffic_signal": traffic_sig,
            "ids_signal": ids_sig,
            "first_seen": first_seen,
            "last_seen": first_seen + dt.timedelta(minutes=rng.randint(2, 300)),
        })
        threat_ids.append(threat_id)

        evidence = []
        if scan_sig:
            evidence.append({
                "evidence_type": "SCAN", "ref_table": "ports", "weight": 1.0,
                "description": f"Vulnerability scan confirmed port {port} open on {dst}"
                if port else f"Scan identified exposure on {dst}"})
        if traffic_sig:
            evidence.append({
                "evidence_type": "TRAFFIC", "ref_table": "packets", "weight": 1.2,
                "description": "Live traffic monitor recorded an abnormal rate or "
                               "pattern matching this threat"})
        if ids_sig:
            evidence.append({
                "evidence_type": "IDS", "ref_table": "alerts", "weight": 1.5,
                "description": "Snort signature matched repeatedly during the window"})
        repos.threats.add_evidence(threat_id, evidence)

        mitigation = repos.mitigations.by_key(key)
        if mitigation:
            repos.mitigations.attach(threat_id, mitigation.id, relevance=1.0)
        generic = repos.mitigations.by_key(
            knowledge_base.CATEGORY_TO_KEY.get(category, "UNKNOWN"))
        if generic and (not mitigation or generic.id != mitigation.id):
            repos.mitigations.attach(threat_id, generic.id, relevance=0.6)

    counts["threats"] = len(threat_ids)

    # -------------------------------------------------------- feedback --
    for threat_id in threat_ids[:6]:
        repos.feedback.record(
            verdict=rng.choice([Verdict.TRUE_POSITIVE, Verdict.TRUE_POSITIVE,
                                Verdict.TRUE_POSITIVE, Verdict.FALSE_POSITIVE]),
            threat_id=threat_id, user_id=analyst_id,
            notes="Reviewed during lab exercise")
    for _ in range(4):
        repos.feedback.record(verdict=Verdict.TRUE_NEGATIVE, user_id=analyst_id,
                              notes="Benign traffic confirmed")
    counts["feedback"] = 10

    # ------------------------------------------------- logs and health --
    log_messages = [
        ("INFO", "AUTH", "Successful login", analyst_id),
        ("INFO", "SCAN", "Vulnerability scan completed on 192.168.10.0/24", admin_id),
        ("WARNING", "IDS", "Snort alert socket reconnected after timeout", None),
        ("INFO", "CAPTURE", "Packet capture started on sim0", analyst_id),
        ("ERROR", "IDS", "Malformed alert record discarded", None),
        ("WARNING", "CORRELATION", "High-severity threat raised: brute force", None),
        ("INFO", "REPORT", "Weekly security report generated", admin_id),
        ("INFO", "SYSTEM", "Retention job removed 12,400 expired packet records", None),
        ("WARNING", "SYSTEM", "Memory utilisation above 85 percent", None),
        ("INFO", "MITIGATION", "Mitigation marked applied for threat #2", admin_id),
    ]
    for index in range(90):
        level, category, message, user_id = rng.choice(log_messages)
        repos.logs.write(level=level, category=category, source="demo",
                         message=message, user_id=user_id)
    counts["logs"] = 90

    for index in range(60):
        ts = now - dt.timedelta(minutes=index * 2)
        repos.status.record({
            "ts": ts,
            "cpu_percent": round(rng.uniform(8, 62), 1),
            "memory_percent": round(rng.uniform(35, 74), 1),
            "disk_percent": round(rng.uniform(41, 58), 1),
            "db_status": "CONNECTED", "capture_status": "RUNNING",
            "ids_status": "RUNNING", "scan_status": "IDLE",
            "packets_total": 1500 + index * 120,
            "packets_per_second": round(rng.uniform(20, 260), 1),
            "alerts_today": rng.randint(8, 44),
            "active_hosts": len(host_ids),
            "open_threats": len(threat_ids),
            "threat_level": rng.choice(["YELLOW", "ORANGE", "YELLOW"]),
            "threat_score": round(rng.uniform(38, 74), 1),
        })
    counts["status_samples"] = 60

    for metric, value in (
        ("detection.precision", 91.4), ("detection.recall", 87.2),
        ("detection.f1", 89.3), ("detection.false_positive_rate", 8.6),
        ("detection.mean_time_to_detect_seconds", 4.2),
        ("monitoring.packets_processed", 1500.0),
        ("monitoring.efficiency_percent", 97.8),
        ("scanning.mean_duration_seconds", 96.5),
    ):
        repos.metrics.record(metric, value, sample_size=220)
    counts["metrics"] = 8

    repos.audit.record(action="SEED_DEMO_DATA", user_id=admin_id, username="admin",
                       entity_type="database", result="SUCCESS",
                       detail="Demo dataset generated for laboratory use")

    if not quiet:
        print("Demo dataset created:")
        for key, value in counts.items():
            print(f"  {key:<16} {value}")
    return counts


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def _dedupe(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    best: Dict[str, Dict[str, Any]] = {}
    for finding in findings:
        key = f"{finding.get('vuln_key')}::{finding.get('title')}"
        current = best.get(key)
        if current is None or float(finding.get("cvss_score") or 0) > \
                float(current.get("cvss_score") or 0):
            best[key] = finding
    return list(best.values())


def _weighted_choice(rng: random.Random, weighted: List[tuple]) -> str:
    roll = rng.random()
    cumulative = 0.0
    for value, weight in weighted:
        cumulative += weight
        if roll <= cumulative:
            return value
    return weighted[-1][0]


def _ports_for(rng: random.Random, protocol: str):
    mapping = {
        "HTTP": (rng.randint(32768, 60999), 80),
        "HTTPS": (rng.randint(32768, 60999), 443),
        "DNS": (rng.randint(32768, 60999), 53),
        "SSH": (rng.randint(32768, 60999), 22),
        "SMTP": (rng.randint(32768, 60999), 25),
    }
    if protocol in mapping:
        return mapping[protocol]
    if protocol in ("ICMP", "ARP"):
        return None, None
    return rng.randint(1024, 65535), rng.choice([80, 443, 445, 3306, 3389, 8080])


def _length_for(rng: random.Random, protocol: str) -> int:
    if protocol == "ARP":
        return 42
    if protocol == "ICMP":
        return rng.choice([74, 98, 98, 1074])
    if protocol == "DNS":
        return rng.randint(70, 220)
    return rng.choice([54, 60, 74, 128, 512, 1024, 1420, 1514])


def _flags_for(rng: random.Random, protocol: str) -> str:
    if protocol in ("ICMP", "ARP", "UDP", "DNS"):
        return ""
    return rng.choice(["SYN", "SYN,ACK", "ACK", "PSH,ACK", "PSH,ACK", "FIN,ACK", "RST"])


# --------------------------------------------------------------------------- #
def main(argv: Optional[List[str]] = None) -> int:  # pragma: no cover
    parser = argparse.ArgumentParser(description="Bootstrap the AETHRA-SEC database")
    parser.add_argument("--seed", action="store_true",
                        help="generate a realistic demo dataset")
    parser.add_argument("--reset", action="store_true",
                        help="drop all tables before creating the schema")
    parser.add_argument("--quiet", action="store_true")
    args = parser.parse_args(argv)

    cfg = get_config()
    setup_logging(cfg)
    try:
        bootstrap(cfg, reset=args.reset, seed_demo=args.seed, quiet=args.quiet)
    except Exception as exc:
        print(f"Bootstrap failed: {exc}", file=sys.stderr)
        return 1
    if not args.quiet:
        print("\nDone. Start the platform with:  python main.py")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
