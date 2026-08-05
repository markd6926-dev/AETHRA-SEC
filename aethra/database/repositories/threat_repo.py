"""Alerts, correlated threats, evidence and the mitigation knowledge base."""
from __future__ import annotations

import datetime as dt
from typing import Any, Dict, List, Optional

from ...core.constants import AlertStatus, Severity, ThreatStatus
from ...models.security import Alert, Mitigation, Threat, ThreatEvidence
from ...utils.formatters import safe_json
from .base import BaseRepository


class AlertRepository(BaseRepository):
    table = "alerts"
    model = Alert
    order_by = "ts DESC"

    COLUMNS = ("source", "source_mode", "gid", "sid", "rev", "signature",
               "classification", "priority", "severity", "category", "protocol",
               "src_ip", "src_port", "dst_ip", "dst_port", "ts", "capture_id",
               "host_id", "status", "raw")

    def add(self, alert: Dict[str, Any]) -> int:
        payload = {c: alert.get(c) for c in self.COLUMNS}
        payload["ts"] = alert.get("ts") or self._now()
        payload["status"] = alert.get("status") or str(AlertStatus.NEW)
        payload["source"] = alert.get("source") or "SNORT"
        payload["severity"] = str(alert.get("severity") or Severity.MEDIUM)
        payload["raw"] = str(alert.get("raw") or "")[:4000]
        columns = ", ".join(self.q(c) for c in self.COLUMNS)
        placeholders = ", ".join(["%s"] * len(self.COLUMNS))
        return self.db.insert(
            f"INSERT INTO {self.t} ({columns}) VALUES ({placeholders})",
            tuple(payload[c] for c in self.COLUMNS))

    def bulk_add(self, alerts: List[Dict[str, Any]]) -> int:
        if not alerts:
            return 0
        rows = []
        for alert in alerts:
            payload = {c: alert.get(c) for c in self.COLUMNS}
            payload["ts"] = alert.get("ts") or self._now()
            payload["status"] = alert.get("status") or str(AlertStatus.NEW)
            payload["raw"] = str(alert.get("raw") or "")[:4000]
            rows.append(tuple(payload[c] for c in self.COLUMNS))
        columns = ", ".join(self.q(c) for c in self.COLUMNS)
        placeholders = ", ".join(["%s"] * len(self.COLUMNS))
        return self.db.executemany(
            f"INSERT INTO {self.t} ({columns}) VALUES ({placeholders})", rows)

    def search(self, *, severity: str = "", category: str = "", status: str = "",
               src_ip: str = "", dst_ip: str = "", text: str = "",
               source: str = "", since: Optional[dt.datetime] = None,
               until: Optional[dt.datetime] = None,
               limit: int = 200, offset: int = 0) -> List[Alert]:
        clauses: List[str] = []
        params: List[Any] = []
        for column, value in (("severity", severity), ("category", category),
                              ("status", status), ("src_ip", src_ip),
                              ("dst_ip", dst_ip), ("source", source)):
            if value:
                clauses.append(f"{self.q(column)} = %s")
                params.append(value)
        if text:
            clauses.append("(signature LIKE %s OR classification LIKE %s)")
            like = f"%{text.strip()}%"
            params += [like, like]
        if since:
            clauses.append("ts >= %s")
            params.append(since)
        if until:
            clauses.append("ts <= %s")
            params.append(until)
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        params += [int(limit), int(offset)]
        return Alert.from_rows(self.db.query(
            f"SELECT * FROM {self.t} {where} ORDER BY ts DESC, id DESC "
            "LIMIT %s OFFSET %s", tuple(params)))

    def recent(self, limit: int = 25) -> List[Alert]:
        return Alert.from_rows(self.db.query(
            f"SELECT * FROM {self.t} ORDER BY ts DESC LIMIT %s", (int(limit),)))

    def count_since(self, since: dt.datetime, severity: str = "") -> int:
        clause = "WHERE ts >= %s"
        params: List[Any] = [since]
        if severity:
            clause += " AND severity = %s"
            params.append(severity)
        return int(self.db.scalar(
            f"SELECT COUNT(*) AS c FROM {self.t} {clause}", tuple(params), default=0) or 0)

    def count_today(self) -> int:
        midnight = dt.datetime.combine(dt.date.today(), dt.time.min)
        return self.count_since(midnight)

    def severity_breakdown(self, since: Optional[dt.datetime] = None) -> Dict[str, int]:
        clause, params = ("WHERE ts >= %s", (since,)) if since else ("", ())
        rows = self.db.query(
            f"SELECT severity AS label, COUNT(*) AS total FROM {self.t} {clause} "
            "GROUP BY severity", params)
        breakdown = {str(s): 0 for s in Severity}
        for row in rows:
            breakdown[str(row["label"] or "INFO")] = int(row["total"])
        return breakdown

    def category_breakdown(self, since: Optional[dt.datetime] = None,
                           limit: int = 12) -> List[Dict[str, Any]]:
        return self.group_count("category", since=since, limit=limit, time_column="ts")

    def top_attackers(self, limit: int = 10,
                      since: Optional[dt.datetime] = None) -> List[Dict[str, Any]]:
        clause, params = ("WHERE ts >= %s AND src_ip <> ''", [since]) \
            if since else ("WHERE src_ip <> ''", [])
        params.append(int(limit))
        return self.db.query(
            f"SELECT src_ip AS label, COUNT(*) AS total, MAX(severity) AS severity "
            f"FROM {self.t} {clause} GROUP BY src_ip ORDER BY total DESC LIMIT %s",
            tuple(params))

    def top_targets(self, limit: int = 10,
                    since: Optional[dt.datetime] = None) -> List[Dict[str, Any]]:
        clause, params = ("WHERE ts >= %s AND dst_ip <> ''", [since]) \
            if since else ("WHERE dst_ip <> ''", [])
        params.append(int(limit))
        return self.db.query(
            f"SELECT dst_ip AS label, COUNT(*) AS total FROM {self.t} {clause} "
            "GROUP BY dst_ip ORDER BY total DESC LIMIT %s", tuple(params))

    def timeline(self, hours: int = 24, bucket: str = "hour") -> List[Dict[str, Any]]:
        since = self._now() - dt.timedelta(hours=int(hours))
        return self.time_series(since=since, bucket=bucket, time_column="ts")

    def acknowledge(self, alert_id: int, user_id: Optional[int]) -> int:
        return self.update_row(alert_id, {
            "status": str(AlertStatus.ACKNOWLEDGED),
            "acknowledged_by": user_id,
            "acknowledged_at": self._now(),
        })

    def set_status(self, alert_id: int, status: str) -> int:
        return self.update_row(alert_id, {"status": status})

    def set_verdict(self, alert_id: int, verdict: str) -> int:
        return self.update_row(alert_id, {"verdict": verdict})

    def link_threat(self, alert_ids: List[int], threat_id: int) -> int:
        if not alert_ids:
            return 0
        placeholders = ", ".join(["%s"] * len(alert_ids))
        return self.db.execute(
            f"UPDATE {self.t} SET threat_id = %s WHERE id IN ({placeholders})",
            (threat_id, *alert_ids))

    def for_threat(self, threat_id: int, limit: int = 100) -> List[Alert]:
        return Alert.from_rows(self.db.query(
            f"SELECT * FROM {self.t} WHERE threat_id = %s ORDER BY ts DESC LIMIT %s",
            (threat_id, int(limit))))

    def recent_for_pair(self, src_ip: str, dst_ip: str = "",
                        minutes: int = 15, limit: int = 100) -> List[Alert]:
        since = self._now() - dt.timedelta(minutes=int(minutes))
        clauses, params = ["ts >= %s", "src_ip = %s"], [since, src_ip]
        if dst_ip:
            clauses.append("dst_ip = %s")
            params.append(dst_ip)
        params.append(int(limit))
        return Alert.from_rows(self.db.query(
            f"SELECT * FROM {self.t} WHERE {' AND '.join(clauses)} "
            "ORDER BY ts DESC LIMIT %s", tuple(params)))

    def purge(self, days: int) -> int:
        return self.purge_older_than(days, "ts")


class ThreatRepository(BaseRepository):
    table = "threats"
    model = Threat
    order_by = "last_seen DESC"

    def open_by_key(self, threat_key: str,
                    within_minutes: int = 30) -> Optional[Threat]:
        """Find a live threat with the same key so we update instead of duplicate."""
        cutoff = self._now() - dt.timedelta(minutes=int(within_minutes))
        row = self.db.query_one(
            f"SELECT * FROM {self.t} WHERE threat_key = %s AND last_seen >= %s "
            "AND status IN ('NEW', 'INVESTIGATING') ORDER BY last_seen DESC LIMIT 1",
            (threat_key, cutoff))
        return Threat.from_row(row)

    def create(self, data: Dict[str, Any]) -> int:
        payload = dict(data)
        payload["evidence_json"] = safe_json(payload.get("evidence_json") or {})
        payload.setdefault("first_seen", self._now())
        payload.setdefault("last_seen", self._now())
        for flag in ("scan_signal", "traffic_signal", "ids_signal"):
            payload[flag] = 1 if payload.get(flag) else 0
        payload.pop("evidence", None)
        return self.insert_row(payload)

    def update_threat(self, threat_id: int, data: Dict[str, Any]) -> int:
        payload = dict(data)
        if "evidence_json" in payload:
            payload["evidence_json"] = safe_json(payload["evidence_json"])
        for flag in ("scan_signal", "traffic_signal", "ids_signal"):
            if flag in payload:
                payload[flag] = 1 if payload[flag] else 0
        payload.pop("evidence", None)
        payload["last_seen"] = payload.get("last_seen") or self._now()
        return self.update_row(threat_id, payload)

    def bump(self, threat_id: int, *, alert_delta: int = 0, packet_delta: int = 0,
             risk_score: Optional[float] = None, severity: str = "") -> int:
        sets = ["last_seen = %s", "alert_count = alert_count + %s",
                "packet_count = packet_count + %s"]
        params: List[Any] = [self._now(), int(alert_delta), int(packet_delta)]
        if risk_score is not None:
            sets.append("risk_score = %s")
            params.append(round(float(risk_score), 2))
        if severity:
            sets.append("severity = %s")
            params.append(severity)
        params.append(threat_id)
        return self.db.execute(
            f"UPDATE {self.t} SET {', '.join(sets)} WHERE id = %s", tuple(params))

    def search(self, *, status: str = "", severity: str = "", category: str = "",
               src_ip: str = "", text: str = "", open_only: bool = False,
               since: Optional[dt.datetime] = None,
               limit: int = 200, offset: int = 0) -> List[Threat]:
        clauses: List[str] = []
        params: List[Any] = []
        for column, value in (("status", status), ("severity", severity),
                              ("category", category), ("src_ip", src_ip)):
            if value:
                clauses.append(f"{self.q(column)} = %s")
                params.append(value)
        if open_only:
            clauses.append("status IN ('NEW', 'INVESTIGATING')")
        if text:
            clauses.append("(title LIKE %s OR summary LIKE %s)")
            like = f"%{text.strip()}%"
            params += [like, like]
        if since:
            clauses.append("last_seen >= %s")
            params.append(since)
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        params += [int(limit), int(offset)]
        return Threat.from_rows(self.db.query(
            f"SELECT * FROM {self.t} {where} "
            "ORDER BY risk_score DESC, last_seen DESC LIMIT %s OFFSET %s",
            tuple(params)))

    def open_threats(self, limit: int = 100) -> List[Threat]:
        return self.search(open_only=True, limit=limit)

    def count_open(self) -> int:
        return int(self.db.scalar(
            f"SELECT COUNT(*) AS c FROM {self.t} "
            "WHERE status IN ('NEW', 'INVESTIGATING')", default=0) or 0)

    def with_evidence(self, threat_id: int) -> Optional[Threat]:
        threat = self.find(threat_id)
        if threat:
            threat.evidence = self.evidence_for(threat_id)
        return threat

    def severity_breakdown(self, *, open_only: bool = True) -> Dict[str, int]:
        clause = "WHERE status IN ('NEW', 'INVESTIGATING')" if open_only else ""
        rows = self.db.query(
            f"SELECT severity AS label, COUNT(*) AS total FROM {self.t} {clause} "
            "GROUP BY severity")
        breakdown = {str(s): 0 for s in Severity}
        for row in rows:
            breakdown[str(row["label"] or "INFO")] = int(row["total"])
        return breakdown

    def category_breakdown(self, limit: int = 12) -> List[Dict[str, Any]]:
        return self.group_count("category", limit=limit, time_column="last_seen")

    def set_status(self, threat_id: int, status: ThreatStatus | str,
                   *, notes: str = "", user_id: Optional[int] = None) -> int:
        data: Dict[str, Any] = {"status": str(status)}
        if str(status) in (str(ThreatStatus.RESOLVED), str(ThreatStatus.MITIGATED),
                           str(ThreatStatus.FALSE_POSITIVE)):
            data["resolved_at"] = self._now()
        if notes:
            data["resolution_notes"] = notes
        if user_id:
            data["assigned_to"] = user_id
        return self.update_row(threat_id, data)

    def set_verdict(self, threat_id: int, verdict: str) -> int:
        return self.update_row(threat_id, {"verdict": verdict})

    def top_risk(self, limit: int = 10) -> List[Threat]:
        return Threat.from_rows(self.db.query(
            f"SELECT * FROM {self.t} WHERE status IN ('NEW', 'INVESTIGATING') "
            "ORDER BY risk_score DESC LIMIT %s", (int(limit),)))

    def risk_index(self) -> float:
        """Weighted aggregate of open threats, 0-100, for the posture gauge."""
        rows = self.db.query(
            f"SELECT severity, COUNT(*) AS total FROM {self.t} "
            "WHERE status IN ('NEW', 'INVESTIGATING') GROUP BY severity")
        weights = {"CRITICAL": 30.0, "HIGH": 15.0, "MEDIUM": 6.0, "LOW": 2.0, "INFO": 0.5}
        score = sum(weights.get(str(r["severity"]).upper(), 1.0) * int(r["total"])
                    for r in rows)
        return min(100.0, score)

    def timeline(self, hours: int = 24, bucket: str = "hour") -> List[Dict[str, Any]]:
        since = self._now() - dt.timedelta(hours=int(hours))
        return self.time_series(since=since, bucket=bucket, time_column="first_seen")

    # --------------------------------------------------------- evidence --
    def add_evidence(self, threat_id: int, items: List[Dict[str, Any]]) -> int:
        if not items:
            return 0
        rows = [(
            threat_id, str(i.get("evidence_type", ""))[:24],
            str(i.get("ref_table", ""))[:32], i.get("ref_id"),
            float(i.get("weight", 1.0)), str(i.get("description", ""))[:500],
            i.get("observed_at") or self._now(),
        ) for i in items]
        return self.db.executemany(
            f"INSERT INTO {self.q('threat_evidence')} "
            "(threat_id, evidence_type, ref_table, ref_id, weight, description, observed_at) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s)", rows)

    def evidence_for(self, threat_id: int, limit: int = 100) -> List[ThreatEvidence]:
        return ThreatEvidence.from_rows(self.db.query(
            f"SELECT * FROM {self.q('threat_evidence')} WHERE threat_id = %s "
            "ORDER BY observed_at DESC LIMIT %s", (threat_id, int(limit))))


class MitigationRepository(BaseRepository):
    table = "mitigations"
    model = Mitigation
    order_by = "severity DESC, title ASC"

    FIELDS = ("threat_key", "title", "category", "severity", "explanation",
              "why_dangerous", "immediate_action", "long_term_fix",
              "firewall_recommendation", "monitoring_recommendation",
              "verification_steps", "reference_commands", "reference_links",
              "applies_to_ports", "is_builtin", "is_active")

    def by_key(self, threat_key: str) -> Optional[Mitigation]:
        row = self.db.query_one(
            f"SELECT * FROM {self.t} WHERE threat_key = %s", (threat_key,))
        return Mitigation.from_row(row)

    def upsert(self, entry: Dict[str, Any], user_id: Optional[int] = None) -> int:
        payload = {f: entry.get(f) for f in self.FIELDS}
        payload["is_builtin"] = 1 if entry.get("is_builtin", True) else 0
        payload["is_active"] = 1 if entry.get("is_active", True) else 0
        existing = self.by_key(str(payload["threat_key"]))
        if existing:
            payload["updated_at"] = self._now()
            self.update_row(existing.id, payload)
            return existing.id
        payload["created_by"] = user_id
        payload["created_at"] = self._now()
        payload["updated_at"] = self._now()
        return self.insert_row(payload)

    def catalogue(self, *, search: str = "", category: str = "",
                  severity: str = "", limit: int = 300) -> List[Mitigation]:
        clauses, params = ["is_active = 1"], []
        if search:
            clauses.append("(title LIKE %s OR explanation LIKE %s OR threat_key LIKE %s)")
            like = f"%{search.strip()}%"
            params += [like, like, like]
        if category:
            clauses.append("category = %s")
            params.append(category)
        if severity:
            clauses.append("severity = %s")
            params.append(severity)
        params.append(int(limit))
        return Mitigation.from_rows(self.db.query(
            f"SELECT * FROM {self.t} WHERE {' AND '.join(clauses)} "
            "ORDER BY title ASC LIMIT %s", tuple(params)))

    def categories(self) -> List[str]:
        rows = self.db.query(
            f"SELECT DISTINCT category FROM {self.t} WHERE is_active = 1 "
            "ORDER BY category ASC")
        return [r["category"] for r in rows if r.get("category")]

    def delete_custom(self, mitigation_id: int) -> int:
        return self.db.execute(
            f"DELETE FROM {self.t} WHERE id = %s AND is_builtin = 0", (mitigation_id,))

    # ------------------------------------------------ threat linkage --
    def attach(self, threat_id: int, mitigation_id: int,
               relevance: float = 1.0) -> int:
        existing = self.db.query_one(
            f"SELECT id FROM {self.q('threat_mitigations')} "
            "WHERE threat_id = %s AND mitigation_id = %s", (threat_id, mitigation_id))
        if existing:
            return int(existing["id"])
        return self.db.insert(
            f"INSERT INTO {self.q('threat_mitigations')} "
            "(threat_id, mitigation_id, relevance, created_at) VALUES (%s, %s, %s, %s)",
            (threat_id, mitigation_id, round(float(relevance), 3), self._now()))

    def for_threat(self, threat_id: int) -> List[Mitigation]:
        rows = self.db.query(
            f"SELECT m.*, tm.relevance, tm.applied FROM {self.t} m "
            f"JOIN {self.q('threat_mitigations')} tm ON tm.mitigation_id = m.id "
            "WHERE tm.threat_id = %s ORDER BY tm.relevance DESC", (threat_id,))
        return Mitigation.from_rows(rows)

    def mark_applied(self, threat_id: int, mitigation_id: int,
                     user_id: Optional[int], notes: str = "") -> int:
        return self.db.execute(
            f"UPDATE {self.q('threat_mitigations')} SET applied = 1, applied_by = %s, "
            "applied_at = %s, notes = %s WHERE threat_id = %s AND mitigation_id = %s",
            (user_id, self._now(), notes[:1000], threat_id, mitigation_id))

    def applied_count(self, since: Optional[dt.datetime] = None) -> int:
        clause, params = ("WHERE applied = 1 AND applied_at >= %s", (since,)) \
            if since else ("WHERE applied = 1", ())
        return int(self.db.scalar(
            f"SELECT COUNT(*) AS c FROM {self.q('threat_mitigations')} {clause}",
            params, default=0) or 0)
