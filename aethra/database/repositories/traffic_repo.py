"""Capture sessions, packet metadata, flows and per-second rollups."""
from __future__ import annotations

import datetime as dt
from typing import Any, Dict, List, Optional

from ...core.constants import SourceMode
from ...models.security import CaptureSession, Flow, Packet, TrafficStat
from .base import BaseRepository


class CaptureRepository(BaseRepository):
    table = "capture_sessions"
    model = CaptureSession
    order_by = "started_at DESC"

    def open(self, *, user_id: Optional[int], interface: str, bpf_filter: str = "",
             source_mode: SourceMode | str = SourceMode.REAL) -> int:
        return self.insert_row({
            "user_id": user_id,
            "interface": interface,
            "bpf_filter": bpf_filter,
            "status": "RUNNING",
            "source_mode": str(source_mode),
            "started_at": self._now(),
        })

    def close(self, capture_id: int, *, packets: int, bytes_total: int,
              dropped: int = 0) -> int:
        return self.update_row(capture_id, {
            "status": "STOPPED",
            "stopped_at": self._now(),
            "packets_captured": int(packets),
            "bytes_captured": int(bytes_total),
            "packets_dropped": int(dropped),
        })

    def update_counters(self, capture_id: int, packets: int, bytes_total: int) -> int:
        return self.update_row(capture_id, {
            "packets_captured": int(packets), "bytes_captured": int(bytes_total)})

    def active(self) -> Optional[CaptureSession]:
        row = self.db.query_one(
            f"SELECT * FROM {self.t} WHERE status = 'RUNNING' "
            "ORDER BY started_at DESC LIMIT 1")
        return CaptureSession.from_row(row)

    def close_orphans(self) -> int:
        """Mark sessions left RUNNING by a crash as stopped on next start-up."""
        return self.db.execute(
            f"UPDATE {self.t} SET status = 'INTERRUPTED', stopped_at = %s "
            "WHERE status = 'RUNNING'", (self._now(),))

    def recent(self, limit: int = 25) -> List[CaptureSession]:
        return CaptureSession.from_rows(self.db.query(
            f"SELECT * FROM {self.t} ORDER BY started_at DESC LIMIT %s", (int(limit),)))


class PacketRepository(BaseRepository):
    table = "packets"
    model = Packet
    order_by = "ts DESC"

    COLUMNS = ("capture_id", "ts", "frame_number", "src_ip", "dst_ip", "src_port",
               "dst_port", "protocol", "highest_layer", "length", "ttl",
               "tcp_flags", "src_mac", "dst_mac", "info", "is_flagged", "flag_reason")

    def bulk_insert(self, packets: List[Dict[str, Any]]) -> int:
        """Batched insert -- the capture engine buffers and calls this."""
        if not packets:
            return 0
        rows = [tuple(
            1 if (col == "is_flagged" and p.get(col)) else
            (0 if col == "is_flagged" else p.get(col))
            for col in self.COLUMNS
        ) for p in packets]
        placeholders = ", ".join(["%s"] * len(self.COLUMNS))
        columns = ", ".join(self.q(c) for c in self.COLUMNS)
        return self.db.executemany(
            f"INSERT INTO {self.t} ({columns}) VALUES ({placeholders})", rows)

    def search(self, *, capture_id: Optional[int] = None, src_ip: str = "",
               dst_ip: str = "", protocol: str = "", port: Optional[int] = None,
               text: str = "", flagged_only: bool = False,
               since: Optional[dt.datetime] = None, until: Optional[dt.datetime] = None,
               limit: int = 500, offset: int = 0) -> List[Packet]:
        clauses: List[str] = []
        params: List[Any] = []
        if capture_id:
            clauses.append("capture_id = %s")
            params.append(capture_id)
        if src_ip:
            clauses.append("src_ip = %s")
            params.append(src_ip)
        if dst_ip:
            clauses.append("dst_ip = %s")
            params.append(dst_ip)
        if protocol:
            clauses.append("protocol = %s")
            params.append(protocol.upper())
        if port:
            clauses.append("(src_port = %s OR dst_port = %s)")
            params += [int(port), int(port)]
        if text:
            clauses.append("(info LIKE %s OR src_ip LIKE %s OR dst_ip LIKE %s)")
            like = f"%{text.strip()}%"
            params += [like, like, like]
        if flagged_only:
            clauses.append("is_flagged = 1")
        if since:
            clauses.append("ts >= %s")
            params.append(since)
        if until:
            clauses.append("ts <= %s")
            params.append(until)
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        params += [int(limit), int(offset)]
        return Packet.from_rows(self.db.query(
            f"SELECT * FROM {self.t} {where} ORDER BY ts DESC, id DESC "
            "LIMIT %s OFFSET %s", tuple(params)))

    def protocol_distribution(self, *, capture_id: Optional[int] = None,
                              since: Optional[dt.datetime] = None) -> Dict[str, int]:
        clauses, params = [], []
        if capture_id:
            clauses.append("capture_id = %s")
            params.append(capture_id)
        if since:
            clauses.append("ts >= %s")
            params.append(since)
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        rows = self.db.query(
            f"SELECT protocol AS label, COUNT(*) AS total FROM {self.t} {where} "
            "GROUP BY protocol ORDER BY total DESC LIMIT 20", tuple(params))
        return {(r["label"] or "OTHER"): int(r["total"]) for r in rows}

    def top_talkers(self, *, column: str = "src_ip", limit: int = 10,
                    since: Optional[dt.datetime] = None) -> List[Dict[str, Any]]:
        if column not in ("src_ip", "dst_ip"):
            column = "src_ip"
        clause, params = ("WHERE ts >= %s", [since]) if since else ("", [])
        params.append(int(limit))
        return self.db.query(
            f"SELECT {self.q(column)} AS label, COUNT(*) AS total, "
            f"COALESCE(SUM(length), 0) AS bytes FROM {self.t} {clause} "
            f"GROUP BY {self.q(column)} ORDER BY total DESC LIMIT %s", tuple(params))

    def totals(self, *, capture_id: Optional[int] = None,
               since: Optional[dt.datetime] = None) -> Dict[str, int]:
        clauses, params = [], []
        if capture_id:
            clauses.append("capture_id = %s")
            params.append(capture_id)
        if since:
            clauses.append("ts >= %s")
            params.append(since)
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        row = self.db.query_one(
            f"SELECT COUNT(*) AS packets, COALESCE(SUM(length), 0) AS bytes, "
            "COUNT(DISTINCT src_ip) AS sources, COUNT(DISTINCT dst_ip) AS destinations "
            f"FROM {self.t} {where}", tuple(params))
        return {k: int(v or 0) for k, v in (row or {}).items()}

    def flagged(self, limit: int = 100) -> List[Packet]:
        return Packet.from_rows(self.db.query(
            f"SELECT * FROM {self.t} WHERE is_flagged = 1 "
            "ORDER BY ts DESC LIMIT %s", (int(limit),)))

    def purge(self, days: int) -> int:
        return self.purge_older_than(days, "ts")


class FlowRepository(BaseRepository):
    table = "flows"
    model = Flow
    order_by = "last_seen DESC"

    def upsert(self, capture_id: int, flow: Dict[str, Any]) -> int:
        existing = self.db.query_one(
            f"SELECT id FROM {self.t} WHERE capture_id = %s AND src_ip = %s "
            "AND dst_ip = %s AND src_port = %s AND dst_port = %s AND protocol = %s",
            (capture_id, flow.get("src_ip"), flow.get("dst_ip"),
             flow.get("src_port"), flow.get("dst_port"), flow.get("protocol")))
        if existing:
            self.update_row(int(existing["id"]), {
                "last_seen": flow.get("last_seen") or self._now(),
                "packet_count": int(flow.get("packet_count", 0)),
                "byte_count": int(flow.get("byte_count", 0)),
                "duration_ms": float(flow.get("duration_ms", 0)),
                "state": flow.get("state", ""),
                "is_suspicious": 1 if flow.get("is_suspicious") else 0,
            })
            return int(existing["id"])
        payload = dict(flow)
        payload["capture_id"] = capture_id
        payload["is_suspicious"] = 1 if flow.get("is_suspicious") else 0
        payload.setdefault("first_seen", self._now())
        payload.setdefault("last_seen", self._now())
        return self.insert_row(payload)

    def bulk_upsert(self, capture_id: int, flows: List[Dict[str, Any]]) -> int:
        return sum(1 for f in flows if self.upsert(capture_id, f))

    def top_flows(self, *, capture_id: Optional[int] = None,
                  limit: int = 20) -> List[Flow]:
        clause, params = ("WHERE capture_id = %s", [capture_id]) if capture_id else ("", [])
        params.append(int(limit))
        return Flow.from_rows(self.db.query(
            f"SELECT * FROM {self.t} {clause} "
            "ORDER BY byte_count DESC LIMIT %s", tuple(params)))

    def suspicious(self, limit: int = 50) -> List[Flow]:
        return Flow.from_rows(self.db.query(
            f"SELECT * FROM {self.t} WHERE is_suspicious = 1 "
            "ORDER BY last_seen DESC LIMIT %s", (int(limit),)))

    def conversation_matrix(self, limit: int = 60,
                            since: Optional[dt.datetime] = None) -> List[Dict[str, Any]]:
        """Edges for the network topology view."""
        clause, params = ("WHERE last_seen >= %s", [since]) if since else ("", [])
        params.append(int(limit))
        return self.db.query(
            f"SELECT src_ip, dst_ip, COALESCE(SUM(packet_count), 0) AS packets, "
            f"COALESCE(SUM(byte_count), 0) AS bytes FROM {self.t} {clause} "
            "GROUP BY src_ip, dst_ip ORDER BY bytes DESC LIMIT %s", tuple(params))


class TrafficStatRepository(BaseRepository):
    table = "traffic_stats"
    model = TrafficStat
    order_by = "bucket_ts DESC"

    def record(self, capture_id: Optional[int], stat: Dict[str, Any]) -> int:
        payload = dict(stat)
        payload["capture_id"] = capture_id
        payload.setdefault("bucket_ts", self._now())
        return self.insert_row(payload)

    def bulk_record(self, capture_id: Optional[int],
                    stats: List[Dict[str, Any]]) -> int:
        rows = []
        for stat in stats:
            payload = dict(stat)
            payload["capture_id"] = capture_id
            payload.setdefault("bucket_ts", self._now())
            rows.append(payload)
        return self.insert_many(rows)

    def series(self, *, minutes: int = 30, capture_id: Optional[int] = None,
               limit: int = 600) -> List[TrafficStat]:
        since = self._now() - dt.timedelta(minutes=int(minutes))
        clauses, params = ["bucket_ts >= %s"], [since]
        if capture_id:
            clauses.append("capture_id = %s")
            params.append(capture_id)
        params.append(int(limit))
        rows = self.db.query(
            f"SELECT * FROM {self.t} WHERE {' AND '.join(clauses)} "
            "ORDER BY bucket_ts DESC LIMIT %s", tuple(params))
        return list(reversed(TrafficStat.from_rows(rows)))

    def peak_pps(self, minutes: int = 60) -> float:
        since = self._now() - dt.timedelta(minutes=int(minutes))
        return float(self.db.scalar(
            f"SELECT COALESCE(MAX(pps), 0) AS peak FROM {self.t} WHERE bucket_ts >= %s",
            (since,), default=0) or 0)

    def average_pps(self, minutes: int = 60) -> float:
        since = self._now() - dt.timedelta(minutes=int(minutes))
        return float(self.db.scalar(
            f"SELECT COALESCE(AVG(pps), 0) AS avg_pps FROM {self.t} WHERE bucket_ts >= %s",
            (since,), default=0) or 0)

    def purge(self, days: int) -> int:
        return self.purge_older_than(days, "bucket_ts")
