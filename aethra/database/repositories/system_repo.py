"""Logs, audit trail, reports, settings, health samples, metrics, notifications."""
from __future__ import annotations

import datetime as dt
from typing import Any, Dict, List, Optional

from ...core.constants import Verdict
from ...models.security import (
    AuditEntry,
    LogEntry,
    Notification,
    Report,
    SystemStatus,
)
from ...utils.formatters import safe_json
from .base import BaseRepository


class LogRepository(BaseRepository):
    table = "logs"
    model = LogEntry
    order_by = "ts DESC"

    def write(self, *, level: str, message: str, category: str = "SYSTEM",
              source: str = "", user_id: Optional[int] = None,
              details: Optional[Dict[str, Any]] = None,
              ip_address: str = "") -> int:
        return self.insert_row({
            "ts": self._now(),
            "level": str(level).upper()[:12],
            "category": str(category).upper()[:32],
            "source": str(source)[:96],
            "user_id": user_id,
            "message": str(message)[:1024],
            "details_json": safe_json(details or {}),
            "ip_address": ip_address,
        })

    def info(self, message: str, **kw) -> int:
        return self.write(level="INFO", message=message, **kw)

    def warning(self, message: str, **kw) -> int:
        return self.write(level="WARNING", message=message, **kw)

    def error(self, message: str, **kw) -> int:
        return self.write(level="ERROR", message=message, **kw)

    def search(self, *, level: str = "", category: str = "", text: str = "",
               user_id: Optional[int] = None, since: Optional[dt.datetime] = None,
               until: Optional[dt.datetime] = None,
               limit: int = 300, offset: int = 0) -> List[LogEntry]:
        clauses: List[str] = []
        params: List[Any] = []
        if level:
            clauses.append("l.level = %s")
            params.append(level.upper())
        if category:
            clauses.append("l.category = %s")
            params.append(category.upper())
        if user_id is not None:
            clauses.append("l.user_id = %s")
            params.append(user_id)
        if text:
            clauses.append("(l.message LIKE %s OR l.source LIKE %s)")
            like = f"%{text.strip()}%"
            params += [like, like]
        if since:
            clauses.append("l.ts >= %s")
            params.append(since)
        if until:
            clauses.append("l.ts <= %s")
            params.append(until)
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        params += [int(limit), int(offset)]
        return LogEntry.from_rows(self.db.query(
            f"SELECT l.*, u.username FROM {self.t} l "
            f"LEFT JOIN {self.q('users')} u ON u.id = l.user_id "
            f"{where} ORDER BY l.ts DESC LIMIT %s OFFSET %s", tuple(params)))

    def level_breakdown(self, since: Optional[dt.datetime] = None) -> Dict[str, int]:
        clause, params = ("WHERE ts >= %s", (since,)) if since else ("", ())
        rows = self.db.query(
            f"SELECT level AS label, COUNT(*) AS total FROM {self.t} {clause} "
            "GROUP BY level", params)
        return {r["label"]: int(r["total"]) for r in rows}

    def recent_activity(self, limit: int = 20) -> List[LogEntry]:
        return LogEntry.from_rows(self.db.query(
            f"SELECT l.*, u.username FROM {self.t} l "
            f"LEFT JOIN {self.q('users')} u ON u.id = l.user_id "
            "ORDER BY l.ts DESC LIMIT %s", (int(limit),)))

    def purge(self, days: int) -> int:
        return self.purge_older_than(days, "ts")


class AuditRepository(BaseRepository):
    table = "audit_logs"
    model = AuditEntry
    order_by = "ts DESC"

    def record(self, *, action: str, user_id: Optional[int] = None,
               username: str = "", entity_type: str = "", entity_id: Any = "",
               result: str = "SUCCESS", ip_address: str = "",
               before: Optional[Dict[str, Any]] = None,
               after: Optional[Dict[str, Any]] = None,
               detail: str = "") -> int:
        return self.insert_row({
            "ts": self._now(),
            "user_id": user_id,
            "username": str(username)[:32],
            "action": str(action)[:64],
            "entity_type": str(entity_type)[:32],
            "entity_id": str(entity_id)[:64],
            "result": str(result)[:16],
            "ip_address": ip_address,
            "before_json": safe_json(before or {}),
            "after_json": safe_json(after or {}),
            "detail": str(detail)[:512],
        })

    def search(self, *, action: str = "", user_id: Optional[int] = None,
               entity_type: str = "", since: Optional[dt.datetime] = None,
               text: str = "", limit: int = 300, offset: int = 0) -> List[AuditEntry]:
        clauses: List[str] = []
        params: List[Any] = []
        if action:
            clauses.append("action = %s")
            params.append(action)
        if user_id is not None:
            clauses.append("user_id = %s")
            params.append(user_id)
        if entity_type:
            clauses.append("entity_type = %s")
            params.append(entity_type)
        if since:
            clauses.append("ts >= %s")
            params.append(since)
        if text:
            clauses.append("(action LIKE %s OR detail LIKE %s OR username LIKE %s)")
            like = f"%{text.strip()}%"
            params += [like, like, like]
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        params += [int(limit), int(offset)]
        return AuditEntry.from_rows(self.db.query(
            f"SELECT * FROM {self.t} {where} ORDER BY ts DESC LIMIT %s OFFSET %s",
            tuple(params)))

    def actions(self) -> List[str]:
        rows = self.db.query(f"SELECT DISTINCT action FROM {self.t} ORDER BY action")
        return [r["action"] for r in rows if r.get("action")]


class ReportRepository(BaseRepository):
    table = "reports"
    model = Report
    order_by = "generated_at DESC"

    def record(self, *, user_id: Optional[int], title: str, report_type: str,
               fmt: str, file_path: str, period_start: Optional[dt.datetime],
               period_end: Optional[dt.datetime], size_bytes: int = 0,
               checksum: str = "", summary: Optional[Dict[str, Any]] = None) -> int:
        return self.insert_row({
            "user_id": user_id,
            "title": str(title)[:255],
            "report_type": report_type,
            "format": fmt,
            "file_path": str(file_path)[:512],
            "period_start": period_start,
            "period_end": period_end,
            "generated_at": self._now(),
            "size_bytes": int(size_bytes),
            "checksum": checksum[:64],
            "status": "READY",
            "summary_json": safe_json(summary or {}),
        })

    def history(self, *, user_id: Optional[int] = None,
                limit: int = 100) -> List[Report]:
        clause, params = ("WHERE r.user_id = %s", [user_id]) if user_id else ("", [])
        params.append(int(limit))
        return Report.from_rows(self.db.query(
            f"SELECT r.*, u.username FROM {self.t} r "
            f"LEFT JOIN {self.q('users')} u ON u.id = r.user_id "
            f"{clause} ORDER BY r.generated_at DESC LIMIT %s", tuple(params)))


class SettingsRepository(BaseRepository):
    table = "settings"
    order_by = "category ASC, setting_key ASC"

    def get(self, key: str, default: Any = None) -> Any:
        row = self.db.query_one(
            f"SELECT setting_value, value_type FROM {self.t} WHERE setting_key = %s",
            (key,))
        if not row:
            return default
        return _cast(row["setting_value"], row.get("value_type") or "string", default)

    def set(self, key: str, value: Any, *, category: str = "general",
            description: str = "", value_type: str = "",
            user_id: Optional[int] = None, sensitive: bool = False) -> int:
        value_type = value_type or _infer_type(value)
        stored = safe_json(value) if value_type == "json" else str(value)
        existing = self.db.query_one(
            f"SELECT id FROM {self.t} WHERE setting_key = %s", (key,))
        if existing:
            return self.update_row(int(existing["id"]), {
                "setting_value": stored,
                "value_type": value_type,
                "updated_by": user_id,
                "updated_at": self._now(),
            })
        return self.insert_row({
            "setting_key": key,
            "setting_value": stored,
            "value_type": value_type,
            "category": category,
            "description": description[:255],
            "is_sensitive": 1 if sensitive else 0,
            "updated_by": user_id,
            "updated_at": self._now(),
        })

    def all_settings(self, category: str = "") -> List[Dict[str, Any]]:
        clause, params = ("WHERE category = %s", (category,)) if category else ("", ())
        rows = self.db.query(
            f"SELECT * FROM {self.t} {clause} ORDER BY category, setting_key", params)
        for row in rows:
            if row.get("is_sensitive"):
                row["setting_value"] = "********"
        return rows

    def as_dict(self, category: str = "") -> Dict[str, Any]:
        clause, params = ("WHERE category = %s", (category,)) if category else ("", ())
        rows = self.db.query(
            f"SELECT setting_key, setting_value, value_type FROM {self.t} {clause}",
            params)
        return {r["setting_key"]: _cast(r["setting_value"], r["value_type"], None)
                for r in rows}


def _infer_type(value: Any) -> str:
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, int):
        return "int"
    if isinstance(value, float):
        return "float"
    if isinstance(value, (dict, list)):
        return "json"
    return "string"


def _cast(raw: Any, value_type: str, default: Any) -> Any:
    if raw is None:
        return default
    try:
        if value_type == "bool":
            return str(raw).strip().lower() in ("1", "true", "yes", "on")
        if value_type == "int":
            return int(raw)
        if value_type == "float":
            return float(raw)
        if value_type == "json":
            from ...utils.formatters import load_json
            return load_json(raw, default)
    except (TypeError, ValueError):
        return default
    return raw


class SystemStatusRepository(BaseRepository):
    table = "system_status"
    model = SystemStatus
    order_by = "ts DESC"

    def record(self, sample: Dict[str, Any]) -> int:
        payload = dict(sample)
        payload["ts"] = payload.get("ts") or self._now()
        return self.insert_row(payload)

    def latest(self) -> Optional[SystemStatus]:
        row = self.db.query_one(f"SELECT * FROM {self.t} ORDER BY ts DESC LIMIT 1")
        return SystemStatus.from_row(row)

    def series(self, minutes: int = 30, limit: int = 400) -> List[SystemStatus]:
        since = self._now() - dt.timedelta(minutes=int(minutes))
        rows = self.db.query(
            f"SELECT * FROM {self.t} WHERE ts >= %s ORDER BY ts DESC LIMIT %s",
            (since, int(limit)))
        return list(reversed(SystemStatus.from_rows(rows)))

    def purge(self, days: int) -> int:
        return self.purge_older_than(days, "ts")


class MetricRepository(BaseRepository):
    table = "metrics"
    order_by = "ts DESC"

    def record(self, key: str, value: float, *, dimension: str = "",
               window_start: Optional[dt.datetime] = None,
               window_end: Optional[dt.datetime] = None,
               sample_size: int = 0) -> int:
        return self.insert_row({
            "ts": self._now(),
            "metric_key": key[:64],
            "metric_value": float(value),
            "dimension": dimension[:64],
            "window_start": window_start,
            "window_end": window_end,
            "sample_size": int(sample_size),
        })

    def latest(self, key: str, dimension: str = "") -> Optional[Dict[str, Any]]:
        clause, params = "WHERE metric_key = %s", [key]
        if dimension:
            clause += " AND dimension = %s"
            params.append(dimension)
        return self.db.query_one(
            f"SELECT * FROM {self.t} {clause} ORDER BY ts DESC LIMIT 1", tuple(params))

    def series(self, key: str, hours: int = 24, limit: int = 300) -> List[Dict[str, Any]]:
        since = self._now() - dt.timedelta(hours=int(hours))
        return list(reversed(self.db.query(
            f"SELECT * FROM {self.t} WHERE metric_key = %s AND ts >= %s "
            "ORDER BY ts DESC LIMIT %s", (key, since, int(limit)))))

    def snapshot(self) -> Dict[str, float]:
        """Latest value of every metric key."""
        rows = self.db.query(
            f"SELECT m.metric_key, m.metric_value FROM {self.t} m "
            f"JOIN (SELECT metric_key, MAX(ts) AS max_ts FROM {self.t} "
            "GROUP BY metric_key) latest "
            "ON latest.metric_key = m.metric_key AND latest.max_ts = m.ts")
        return {r["metric_key"]: float(r["metric_value"]) for r in rows}


class FeedbackRepository(BaseRepository):
    """Analyst verdicts -- the ground truth behind the accuracy metrics."""

    table = "detection_feedback"
    order_by = "ts DESC"

    def record(self, *, verdict: Verdict | str, alert_id: Optional[int] = None,
               threat_id: Optional[int] = None, user_id: Optional[int] = None,
               notes: str = "") -> int:
        return self.insert_row({
            "alert_id": alert_id,
            "threat_id": threat_id,
            "verdict": str(verdict),
            "user_id": user_id,
            "notes": notes[:512],
            "ts": self._now(),
        })

    def tally(self, since: Optional[dt.datetime] = None) -> Dict[str, int]:
        clause, params = ("WHERE ts >= %s", (since,)) if since else ("", ())
        rows = self.db.query(
            f"SELECT verdict AS label, COUNT(*) AS total FROM {self.t} {clause} "
            "GROUP BY verdict", params)
        tally = {str(v): 0 for v in Verdict}
        for row in rows:
            tally[str(row["label"])] = int(row["total"])
        return tally

    def accuracy(self, since: Optional[dt.datetime] = None) -> Dict[str, float]:
        """Precision, recall, F1 and false-positive rate from analyst verdicts."""
        tally = self.tally(since)
        tp = tally.get(str(Verdict.TRUE_POSITIVE), 0)
        fp = tally.get(str(Verdict.FALSE_POSITIVE), 0)
        fn = tally.get(str(Verdict.FALSE_NEGATIVE), 0)
        tn = tally.get(str(Verdict.TRUE_NEGATIVE), 0)
        total = tp + fp + fn + tn
        precision = tp / (tp + fp) if (tp + fp) else 0.0
        recall = tp / (tp + fn) if (tp + fn) else 0.0
        f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
        return {
            "true_positive": tp, "false_positive": fp,
            "false_negative": fn, "true_negative": tn,
            "samples": total,
            "precision": round(precision * 100, 2),
            "recall": round(recall * 100, 2),
            "f1": round(f1 * 100, 2),
            "accuracy": round(((tp + tn) / total * 100) if total else 0.0, 2),
            "false_positive_rate": round((fp / (fp + tn) * 100) if (fp + tn) else 0.0, 2),
        }


class NotificationRepository(BaseRepository):
    table = "notifications"
    model = Notification
    order_by = "created_at DESC"

    def push(self, *, user_id: Optional[int], title: str, body: str = "",
             severity: str = "INFO", link_view: str = "",
             link_id: Any = "") -> int:
        return self.insert_row({
            "user_id": user_id,
            "title": str(title)[:128],
            "body": str(body)[:512],
            "severity": severity,
            "link_view": str(link_view)[:32],
            "link_id": str(link_id)[:64],
            "is_read": 0,
            "created_at": self._now(),
        })

    def broadcast(self, *, title: str, body: str = "", severity: str = "INFO",
                  link_view: str = "", link_id: Any = "") -> int:
        users = self.db.query(f"SELECT id FROM {self.q('users')} WHERE is_active = 1")
        for user in users:
            self.push(user_id=int(user["id"]), title=title, body=body,
                      severity=severity, link_view=link_view, link_id=link_id)
        return len(users)

    def unread(self, user_id: int, limit: int = 50) -> List[Notification]:
        return Notification.from_rows(self.db.query(
            f"SELECT * FROM {self.t} WHERE user_id = %s AND is_read = 0 "
            "ORDER BY created_at DESC LIMIT %s", (user_id, int(limit))))

    def unread_count(self, user_id: int) -> int:
        return int(self.db.scalar(
            f"SELECT COUNT(*) AS c FROM {self.t} WHERE user_id = %s AND is_read = 0",
            (user_id,), default=0) or 0)

    def recent(self, user_id: int, limit: int = 50) -> List[Notification]:
        return Notification.from_rows(self.db.query(
            f"SELECT * FROM {self.t} WHERE user_id = %s "
            "ORDER BY created_at DESC LIMIT %s", (user_id, int(limit))))

    def mark_read(self, notification_id: int) -> int:
        return self.update_row(notification_id, {"is_read": 1})

    def mark_all_read(self, user_id: int) -> int:
        return self.db.execute(
            f"UPDATE {self.t} SET is_read = 1 WHERE user_id = %s AND is_read = 0",
            (user_id,))
