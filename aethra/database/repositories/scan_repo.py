"""Scans, discovered hosts, ports and vulnerabilities."""
from __future__ import annotations

import datetime as dt
from typing import Any, Dict, List, Optional

from ...core.constants import ScanStatus, Severity, SourceMode
from ...models.security import Host, Port, Scan, ScanHost, Vulnerability
from .base import BaseRepository


class HostRepository(BaseRepository):
    """The persistent inventory -- one row per address ever seen."""

    table = "hosts"
    model = Host
    order_by = "last_seen DESC"

    def by_ip(self, ip: str) -> Optional[Host]:
        row = self.db.query_one(f"SELECT * FROM {self.t} WHERE ip_address = %s", (ip,))
        return Host.from_row(row)

    def upsert(self, ip: str, **fields) -> Host:
        """Create or refresh an inventory entry, never losing first_seen."""
        existing = self.by_ip(ip)
        now = self._now()
        payload = {k: v for k, v in fields.items() if v not in (None, "")}
        payload["last_seen"] = now
        if existing:
            # Do not overwrite a known OS/MAC with an empty result from a
            # lighter scan profile.
            self.update_row(existing.id, payload)
            return self.find(existing.id)
        payload.update({"ip_address": ip, "first_seen": now})
        new_id = self.insert_row(payload)
        return self.find(new_id)

    def touch_seen(self, ip: str) -> None:
        self.db.execute(
            f"UPDATE {self.t} SET last_seen = %s WHERE ip_address = %s", (self._now(), ip))

    def active_since(self, since: dt.datetime) -> int:
        return int(self.db.scalar(
            f"SELECT COUNT(*) AS c FROM {self.t} WHERE last_seen >= %s",
            (since,), default=0) or 0)

    def inventory(self, *, search: str = "", risk_level: str = "",
                  limit: int = 500) -> List[Host]:
        clauses, params = [], []
        if search:
            clauses.append("(ip_address LIKE %s OR hostname LIKE %s OR "
                           "mac_address LIKE %s OR vendor LIKE %s)")
            like = f"%{search.strip()}%"
            params += [like, like, like, like]
        if risk_level:
            clauses.append("risk_level = %s")
            params.append(risk_level)
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        params.append(int(limit))
        rows = self.db.query(
            f"SELECT * FROM {self.t} {where} ORDER BY last_seen DESC LIMIT %s",
            tuple(params))
        return Host.from_rows(rows)

    def risk_breakdown(self) -> Dict[str, int]:
        rows = self.db.query(
            f"SELECT risk_level AS label, COUNT(*) AS total FROM {self.t} "
            "GROUP BY risk_level")
        return {r["label"] or "INFO": int(r["total"]) for r in rows}

    def top_risky(self, limit: int = 10) -> List[Host]:
        rows = self.db.query(
            f"SELECT * FROM {self.t} WHERE risk_score > 0 "
            "ORDER BY risk_score DESC, last_seen DESC LIMIT %s", (int(limit),))
        return Host.from_rows(rows)

    def set_risk(self, host_id: int, score: float, level: str,
                 open_ports: int = 0) -> int:
        return self.update_row(host_id, {
            "risk_score": round(float(score), 2),
            "risk_level": str(level),
            "open_port_count": int(open_ports),
        })


class ScanRepository(BaseRepository):
    table = "scans"
    model = Scan
    order_by = "started_at DESC"

    # ------------------------------------------------------------ scans --
    def create(self, *, user_id: Optional[int], target: str, arguments: str,
               scan_type: str = "standard", profile: str = "",
               source_mode: SourceMode | str = SourceMode.REAL) -> int:
        return self.insert_row({
            "user_id": user_id,
            "scan_type": scan_type,
            "profile": profile or scan_type,
            "target": target,
            "arguments": arguments,
            "status": str(ScanStatus.RUNNING),
            "source_mode": str(source_mode),
            "started_at": self._now(),
        })

    def complete(self, scan_id: int, *, hosts_total: int, hosts_up: int,
                 ports_open: int, vulns_found: int, max_severity: str,
                 risk_score: float, duration: float, command_line: str = "",
                 nmap_version: str = "") -> int:
        return self.update_row(scan_id, {
            "status": str(ScanStatus.COMPLETED),
            "finished_at": self._now(),
            "duration_seconds": round(float(duration), 3),
            "hosts_total": hosts_total,
            "hosts_up": hosts_up,
            "ports_open": ports_open,
            "vulns_found": vulns_found,
            "max_severity": str(max_severity),
            "risk_score": round(float(risk_score), 2),
            "command_line": command_line[:500],
            "nmap_version": nmap_version[:32],
        })

    def fail(self, scan_id: int, message: str) -> int:
        return self.update_row(scan_id, {
            "status": str(ScanStatus.FAILED),
            "finished_at": self._now(),
            "error_message": str(message)[:500],
        })

    def cancel(self, scan_id: int) -> int:
        return self.update_row(scan_id, {
            "status": str(ScanStatus.CANCELLED), "finished_at": self._now()})

    def history(self, *, user_id: Optional[int] = None, limit: int = 100,
                status: str = "", since: Optional[dt.datetime] = None) -> List[Scan]:
        clauses, params = [], []
        if user_id is not None:
            clauses.append("s.user_id = %s")
            params.append(user_id)
        if status:
            clauses.append("s.status = %s")
            params.append(status)
        if since:
            clauses.append("s.started_at >= %s")
            params.append(since)
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        params.append(int(limit))
        rows = self.db.query(
            f"SELECT s.*, u.username FROM {self.t} s "
            f"LEFT JOIN {self.q('users')} u ON u.id = s.user_id "
            f"{where} ORDER BY s.started_at DESC LIMIT %s", tuple(params))
        return Scan.from_rows(rows)

    def latest(self) -> Optional[Scan]:
        rows = self.history(limit=1)
        return rows[0] if rows else None

    def running(self) -> List[Scan]:
        return Scan.from_rows(self.db.query(
            f"SELECT * FROM {self.t} WHERE status = %s", (str(ScanStatus.RUNNING),)))

    def with_details(self, scan_id: int) -> Optional[Scan]:
        """Load a scan plus its hosts, ports and vulnerabilities."""
        scan = self.find(scan_id)
        if not scan:
            return None
        scan.hosts = self.hosts_for(scan_id)
        return scan

    # ------------------------------------------------------ scan hosts --
    def add_host(self, scan_id: int, data: Dict[str, Any]) -> int:
        payload = dict(data)
        payload["scan_id"] = scan_id
        return self.db.insert(
            f"INSERT INTO {self.q('scan_hosts')} "
            "(scan_id, host_id, ip_address, hostname, mac_address, vendor, state, "
            " latency_ms, os_name, os_accuracy, open_ports, closed_ports, "
            " filtered_ports, risk_score, risk_level, recommended_action) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
            (
                scan_id, payload.get("host_id"), payload.get("ip_address", ""),
                payload.get("hostname", ""), payload.get("mac_address", ""),
                payload.get("vendor", ""), payload.get("state", "up"),
                payload.get("latency_ms"), payload.get("os_name", ""),
                payload.get("os_accuracy"), payload.get("open_ports", 0),
                payload.get("closed_ports", 0), payload.get("filtered_ports", 0),
                payload.get("risk_score", 0), payload.get("risk_level", "INFO"),
                str(payload.get("recommended_action", ""))[:500],
            ))

    def hosts_for(self, scan_id: int, *, with_ports: bool = True) -> List[ScanHost]:
        rows = self.db.query(
            f"SELECT * FROM {self.q('scan_hosts')} WHERE scan_id = %s "
            "ORDER BY risk_score DESC, ip_address ASC", (scan_id,))
        hosts = ScanHost.from_rows(rows)
        if with_ports and hosts:
            for host in hosts:
                host.ports = self.ports_for(host.id)
                host.vulnerabilities = self.vulns_for_scan_host(host.id)
        return hosts

    def scan_host(self, scan_host_id: int) -> Optional[ScanHost]:
        row = self.db.query_one(
            f"SELECT * FROM {self.q('scan_hosts')} WHERE id = %s", (scan_host_id,))
        host = ScanHost.from_row(row)
        if host:
            host.ports = self.ports_for(host.id)
            host.vulnerabilities = self.vulns_for_scan_host(host.id)
        return host

    # ----------------------------------------------------------- ports --
    def add_ports(self, scan_host_id: int, ports: List[Dict[str, Any]]) -> int:
        if not ports:
            return 0
        rows = [(
            scan_host_id, int(p.get("port_number", 0)), p.get("protocol", "tcp"),
            p.get("state", "open"), p.get("reason", ""), p.get("service_name", ""),
            p.get("product", ""), p.get("version", ""), p.get("extra_info", ""),
            p.get("cpe", ""), p.get("tunnel", ""), p.get("risk_level", "INFO"),
            float(p.get("risk_score", 0)), str(p.get("recommended_action", ""))[:500],
            str(p.get("banner", ""))[:2000],
        ) for p in ports]
        return self.db.executemany(
            f"INSERT INTO {self.q('ports')} "
            "(scan_host_id, port_number, protocol, state, reason, service_name, "
            " product, version, extra_info, cpe, tunnel, risk_level, risk_score, "
            " recommended_action, banner) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
            rows)

    def ports_for(self, scan_host_id: int, *, open_only: bool = False) -> List[Port]:
        sql = f"SELECT * FROM {self.q('ports')} WHERE scan_host_id = %s"
        params: List[Any] = [scan_host_id]
        if open_only:
            sql += " AND state = 'open'"
        sql += " ORDER BY port_number ASC"
        return Port.from_rows(self.db.query(sql, tuple(params)))

    def open_ports_for_ip(self, ip: str, limit: int = 50) -> List[Port]:
        """Latest known open ports for an address -- used by correlation."""
        rows = self.db.query(
            f"SELECT p.* FROM {self.q('ports')} p "
            f"JOIN {self.q('scan_hosts')} sh ON sh.id = p.scan_host_id "
            "WHERE sh.ip_address = %s AND p.state = 'open' "
            "ORDER BY sh.id DESC, p.port_number ASC LIMIT %s", (ip, int(limit)))
        seen, unique = set(), []
        for port in Port.from_rows(rows):
            key = (port.port_number, port.protocol)
            if key not in seen:
                seen.add(key)
                unique.append(port)
        return unique

    def top_services(self, limit: int = 10) -> List[Dict[str, Any]]:
        return self.db.query(
            f"SELECT service_name AS label, COUNT(*) AS total FROM {self.q('ports')} "
            "WHERE state = 'open' AND service_name <> '' "
            "GROUP BY service_name ORDER BY total DESC LIMIT %s", (int(limit),))

    def top_open_ports(self, limit: int = 10) -> List[Dict[str, Any]]:
        return self.db.query(
            f"SELECT port_number AS label, COUNT(*) AS total FROM {self.q('ports')} "
            "WHERE state = 'open' GROUP BY port_number ORDER BY total DESC LIMIT %s",
            (int(limit),))

    # ------------------------------------------------ vulnerabilities --
    def add_vulnerabilities(self, scan_host_id: int, host_id: Optional[int],
                            vulns: List[Dict[str, Any]]) -> int:
        if not vulns:
            return 0
        rows = [(
            scan_host_id, v.get("port_id"), host_id, v.get("vuln_key", "")[:96],
            v.get("title", "")[:255], v.get("description", ""),
            str(v.get("severity", "MEDIUM")), v.get("cvss_score"),
            v.get("cve_id", "")[:32], v.get("category", "")[:48],
            str(v.get("evidence", ""))[:2000], int(v.get("confidence", 70)),
            "OPEN", self._now(),
        ) for v in vulns]
        return self.db.executemany(
            f"INSERT INTO {self.q('vulnerabilities')} "
            "(scan_host_id, port_id, host_id, vuln_key, title, description, severity, "
            " cvss_score, cve_id, category, evidence, confidence, status, detected_at) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)", rows)

    def vulns_for_scan_host(self, scan_host_id: int) -> List[Vulnerability]:
        return Vulnerability.from_rows(self.db.query(
            f"SELECT * FROM {self.q('vulnerabilities')} WHERE scan_host_id = %s "
            "ORDER BY cvss_score DESC, id ASC", (scan_host_id,)))

    def vulns_for_scan(self, scan_id: int) -> List[Vulnerability]:
        return Vulnerability.from_rows(self.db.query(
            f"SELECT v.* FROM {self.q('vulnerabilities')} v "
            f"JOIN {self.q('scan_hosts')} sh ON sh.id = v.scan_host_id "
            "WHERE sh.scan_id = %s ORDER BY v.cvss_score DESC", (scan_id,)))

    def recent_vulnerabilities(self, limit: int = 20,
                               severity: str = "") -> List[Dict[str, Any]]:
        clause = "WHERE v.status = 'OPEN'"
        params: List[Any] = []
        if severity:
            clause += " AND v.severity = %s"
            params.append(severity)
        params.append(int(limit))
        return self.db.query(
            f"SELECT v.*, sh.ip_address, sh.hostname FROM {self.q('vulnerabilities')} v "
            f"LEFT JOIN {self.q('scan_hosts')} sh ON sh.id = v.scan_host_id "
            f"{clause} ORDER BY v.detected_at DESC, v.cvss_score DESC LIMIT %s",
            tuple(params))

    def vulnerability_breakdown(self) -> Dict[str, int]:
        rows = self.db.query(
            f"SELECT severity AS label, COUNT(*) AS total "
            f"FROM {self.q('vulnerabilities')} WHERE status = 'OPEN' GROUP BY severity")
        breakdown = {str(s): 0 for s in Severity}
        for row in rows:
            breakdown[str(row["label"] or "INFO")] = int(row["total"])
        return breakdown

    def resolve_vulnerability(self, vuln_id: int) -> int:
        return self.db.execute(
            f"UPDATE {self.q('vulnerabilities')} SET status = 'RESOLVED', "
            "resolved_at = %s WHERE id = %s", (self._now(), vuln_id))

    # --------------------------------------------------------- compare --
    def compare(self, scan_a: int, scan_b: int) -> Dict[str, Any]:
        """Diff two scans: which hosts and ports appeared or disappeared."""
        def snapshot(scan_id: int) -> Dict[str, set]:
            rows = self.db.query(
                f"SELECT sh.ip_address, p.port_number, p.protocol, p.state, p.service_name "
                f"FROM {self.q('scan_hosts')} sh "
                f"LEFT JOIN {self.q('ports')} p ON p.scan_host_id = sh.id "
                "WHERE sh.scan_id = %s", (scan_id,))
            hosts, ports = set(), set()
            for row in rows:
                hosts.add(row["ip_address"])
                if row["port_number"] and row["state"] == "open":
                    ports.add((row["ip_address"], int(row["port_number"]),
                               row["protocol"], row["service_name"] or ""))
            return {"hosts": hosts, "ports": ports}

        a, b = snapshot(scan_a), snapshot(scan_b)
        return {
            "scan_a": scan_a,
            "scan_b": scan_b,
            "hosts_added": sorted(b["hosts"] - a["hosts"]),
            "hosts_removed": sorted(a["hosts"] - b["hosts"]),
            "hosts_common": sorted(a["hosts"] & b["hosts"]),
            "ports_opened": sorted(b["ports"] - a["ports"]),
            "ports_closed": sorted(a["ports"] - b["ports"]),
        }

    def statistics(self, since: Optional[dt.datetime] = None) -> Dict[str, Any]:
        clause, params = ("WHERE started_at >= %s", (since,)) if since else ("", ())
        row = self.db.query_one(
            f"SELECT COUNT(*) AS scans, COALESCE(SUM(hosts_up), 0) AS hosts_up, "
            "COALESCE(SUM(ports_open), 0) AS ports_open, "
            "COALESCE(SUM(vulns_found), 0) AS vulns, "
            "COALESCE(AVG(duration_seconds), 0) AS avg_duration "
            f"FROM {self.t} {clause}", params)
        return {k: (float(v) if k == "avg_duration" else int(v or 0))
                for k, v in (row or {}).items()}
