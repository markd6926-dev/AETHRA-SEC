"""Repository base class.

Repositories are the only code allowed to write SQL. Services and engines talk
to repositories; the UI talks to services. That single rule is what keeps the
data access testable and the SQL auditable.
"""
from __future__ import annotations

import datetime as dt
import logging
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple, Type

from ...core.exceptions import RecordNotFound
from ...models.base import BaseModel
from ..connection import Database

log = logging.getLogger(__name__)


class BaseRepository:
    table: str = ""
    model: Optional[Type[BaseModel]] = None
    order_by: str = "id DESC"

    def __init__(self, db: Database):
        self.db = db

    # ----------------------------------------------------------- helpers --
    def q(self, identifier: str) -> str:
        return self.db.quote(identifier)

    @property
    def t(self) -> str:
        return self.q(self.table)

    def _hydrate(self, row: Optional[Dict[str, Any]]):
        if row is None:
            return None
        return self.model.from_row(row) if self.model else row

    def _hydrate_all(self, rows: Iterable[Dict[str, Any]]) -> List[Any]:
        if self.model:
            return self.model.from_rows(rows)
        return list(rows)

    @staticmethod
    def _now() -> dt.datetime:
        return dt.datetime.now()

    # -------------------------------------------------------------- reads --
    def find(self, record_id: int):
        row = self.db.query_one(f"SELECT * FROM {self.t} WHERE id = %s", (record_id,))
        return self._hydrate(row)

    def find_or_fail(self, record_id: int):
        record = self.find(record_id)
        if record is None:
            raise RecordNotFound(f"No {self.table} row with id {record_id}")
        return record

    def all(self, limit: int = 500, offset: int = 0) -> List[Any]:
        rows = self.db.query(
            f"SELECT * FROM {self.t} ORDER BY {self.order_by} LIMIT %s OFFSET %s",
            (int(limit), int(offset)),
        )
        return self._hydrate_all(rows)

    def where(self, conditions: Dict[str, Any], *, limit: int = 500,
              offset: int = 0, order_by: Optional[str] = None) -> List[Any]:
        clause, params = self._build_where(conditions)
        sql = (f"SELECT * FROM {self.t} {clause} "
               f"ORDER BY {order_by or self.order_by} LIMIT %s OFFSET %s")
        rows = self.db.query(sql, (*params, int(limit), int(offset)))
        return self._hydrate_all(rows)

    def first(self, conditions: Dict[str, Any], order_by: Optional[str] = None):
        results = self.where(conditions, limit=1, order_by=order_by)
        return results[0] if results else None

    def count(self, conditions: Optional[Dict[str, Any]] = None) -> int:
        clause, params = self._build_where(conditions or {})
        return int(self.db.scalar(
            f"SELECT COUNT(*) AS c FROM {self.t} {clause}", params, default=0) or 0)

    def exists(self, conditions: Dict[str, Any]) -> bool:
        return self.count(conditions) > 0

    def _build_where(self, conditions: Dict[str, Any]) -> Tuple[str, Tuple]:
        if not conditions:
            return "", ()
        parts: List[str] = []
        params: List[Any] = []
        for column, value in conditions.items():
            col = self.q(column)
            if value is None:
                parts.append(f"{col} IS NULL")
            elif isinstance(value, (list, tuple, set)):
                values = list(value)
                if not values:
                    parts.append("1 = 0")
                    continue
                placeholders = ", ".join(["%s"] * len(values))
                parts.append(f"{col} IN ({placeholders})")
                params.extend(values)
            elif isinstance(value, tuple) and len(value) == 2:  # pragma: no cover
                parts.append(f"{col} BETWEEN %s AND %s")
                params.extend(value)
            else:
                parts.append(f"{col} = %s")
                params.append(value)
        return "WHERE " + " AND ".join(parts), tuple(params)

    # ------------------------------------------------------------- writes --
    def insert_row(self, data: Dict[str, Any]) -> int:
        data = {k: v for k, v in data.items() if v is not None or k in self._nullable_keys()}
        if not data:
            raise ValueError("Nothing to insert")
        columns = ", ".join(self.q(c) for c in data)
        placeholders = ", ".join(["%s"] * len(data))
        sql = f"INSERT INTO {self.t} ({columns}) VALUES ({placeholders})"
        return self.db.insert(sql, tuple(data.values()))

    def insert_many(self, rows: Sequence[Dict[str, Any]]) -> int:
        rows = [r for r in rows if r]
        if not rows:
            return 0
        columns = list(rows[0].keys())
        col_sql = ", ".join(self.q(c) for c in columns)
        placeholders = ", ".join(["%s"] * len(columns))
        sql = f"INSERT INTO {self.t} ({col_sql}) VALUES ({placeholders})"
        return self.db.executemany(sql, [tuple(r.get(c) for c in columns) for r in rows])

    def update_row(self, record_id: int, data: Dict[str, Any]) -> int:
        if not data:
            return 0
        assignments = ", ".join(f"{self.q(c)} = %s" for c in data)
        sql = f"UPDATE {self.t} SET {assignments} WHERE id = %s"
        return self.db.execute(sql, (*data.values(), record_id))

    def update_where(self, conditions: Dict[str, Any], data: Dict[str, Any]) -> int:
        if not data:
            return 0
        clause, params = self._build_where(conditions)
        assignments = ", ".join(f"{self.q(c)} = %s" for c in data)
        return self.db.execute(
            f"UPDATE {self.t} SET {assignments} {clause}",
            (*data.values(), *params),
        )

    def delete(self, record_id: int) -> int:
        return self.db.execute(f"DELETE FROM {self.t} WHERE id = %s", (record_id,))

    def delete_where(self, conditions: Dict[str, Any]) -> int:
        clause, params = self._build_where(conditions)
        if not clause:
            raise ValueError("Refusing to delete every row without conditions")
        return self.db.execute(f"DELETE FROM {self.t} {clause}", params)

    def truncate(self) -> int:
        return self.db.execute(f"DELETE FROM {self.t}")

    def purge_older_than(self, days: int, column: str = "ts") -> int:
        cutoff = self._now() - dt.timedelta(days=int(days))
        return self.db.execute(
            f"DELETE FROM {self.t} WHERE {self.q(column)} < %s", (cutoff,))

    def _nullable_keys(self) -> set:
        """Columns whose explicit NULL is meaningful (overridable)."""
        return set()

    # ------------------------------------------------------- aggregation --
    def group_count(self, column: str, *, conditions: Optional[Dict[str, Any]] = None,
                    limit: int = 10, since: Optional[dt.datetime] = None,
                    time_column: str = "ts") -> List[Dict[str, Any]]:
        clause, params = self._build_where(conditions or {})
        params = list(params)
        if since is not None:
            joiner = "AND" if clause else "WHERE"
            clause = f"{clause} {joiner} {self.q(time_column)} >= %s"
            params.append(since)
        col = self.q(column)
        sql = (f"SELECT {col} AS label, COUNT(*) AS total FROM {self.t} {clause} "
               f"GROUP BY {col} ORDER BY total DESC LIMIT %s")
        params.append(int(limit))
        return self.db.query(sql, tuple(params))

    def time_series(self, *, since: dt.datetime, bucket: str = "hour",
                    time_column: str = "ts",
                    conditions: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        """Bucketed counts for the timeline charts."""
        clause, params = self._build_where(conditions or {})
        joiner = "AND" if clause else "WHERE"
        clause = f"{clause} {joiner} {self.q(time_column)} >= %s"
        params = (*params, since)

        col = self.q(time_column)
        if self.db.dialect == "mysql":
            fmt = {"minute": "%%Y-%%m-%%d %%H:%%i:00",
                   "hour": "%%Y-%%m-%%d %%H:00:00",
                   "day": "%%Y-%%m-%%d"}.get(bucket, "%%Y-%%m-%%d %%H:00:00")
            expr = f"DATE_FORMAT({col}, '{fmt}')"
        else:
            fmt = {"minute": "%Y-%m-%d %H:%M:00",
                   "hour": "%Y-%m-%d %H:00:00",
                   "day": "%Y-%m-%d"}.get(bucket, "%Y-%m-%d %H:00:00")
            expr = f"strftime('{fmt}', {col})"
        sql = (f"SELECT {expr} AS bucket, COUNT(*) AS total FROM {self.t} "
               f"{clause} GROUP BY bucket ORDER BY bucket ASC")
        return self.db.query(sql, params)
