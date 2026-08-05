"""Database access layer.

One :class:`Database` facade sits in front of two drivers:

* **MySQL** (``mysql-connector-python``) -- the production target, pooled.
* **SQLite** (stdlib) -- the fallback so the platform runs with zero install.

Repositories are written once, against a single SQL flavour, using ``%s``
placeholders. :meth:`Database.execute` rewrites placeholders and a small set of
function names for SQLite. Anything more exotic than that belongs in the
repository as a dialect branch, not hidden in here.

Connections are thread-local: every engine thread gets its own, which is what
both drivers require.
"""
from __future__ import annotations

import logging
import os
import re
import sqlite3
import threading
import time
from contextlib import contextmanager
from datetime import date, datetime
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from ..core.config import AppConfig, get_config
from ..core.exceptions import ConnectionFailed, DatabaseError, SchemaError
from . import schema as schema_mod

log = logging.getLogger(__name__)

try:  # pragma: no cover - environment dependent
    import mysql.connector
    from mysql.connector import pooling as mysql_pooling

    MYSQL_AVAILABLE = True
except Exception:  # pragma: no cover
    mysql = None
    mysql_pooling = None
    MYSQL_AVAILABLE = False

MYSQL = schema_mod.MYSQL
SQLITE = schema_mod.SQLITE

# MySQL functions that need a different spelling under SQLite.
_SQLITE_FUNCTION_MAP = [
    (re.compile(r"\bNOW\(\)", re.I), "CURRENT_TIMESTAMP"),
    (re.compile(r"\bUTC_TIMESTAMP\(\)", re.I), "CURRENT_TIMESTAMP"),
    (re.compile(r"\bIFNULL\(", re.I), "IFNULL("),
    (re.compile(r"\bCURDATE\(\)", re.I), "DATE('now')"),
    (re.compile(r"\bDATE\(([^)]+)\)", re.I), r"DATE(\1)"),
]


def _sqlite_row_factory(cursor: sqlite3.Cursor, row: Tuple) -> Dict[str, Any]:
    return {col[0]: row[idx] for idx, col in enumerate(cursor.description)}


class Database:
    """Thread-safe database facade."""

    def __init__(self, cfg: Optional[AppConfig] = None):
        self.cfg = cfg or get_config()
        self.dialect: str = SQLITE
        self._local = threading.local()
        self._pool = None
        self._lock = threading.RLock()
        self._sqlite_write_lock = threading.RLock()
        self.connected = False
        self.last_error = ""
        self.fallback_reason = ""
        self.queries = 0
        self.slow_queries = 0
        self.slow_query_ms = 500

    # ------------------------------------------------------------ connect --
    def connect(self) -> str:
        """Establish connectivity and return the dialect actually in use."""
        requested = (self.cfg.database.driver or "auto").lower()

        if requested in ("mysql", "auto"):
            if self._try_mysql():
                self.dialect = MYSQL
                self.connected = True
                log.info("Connected to MySQL at %s:%s/%s",
                         self.cfg.database.host, self.cfg.database.port,
                         self.cfg.database.database)
                if self.cfg.database.auto_create:
                    self.create_schema()
                return self.dialect
            if requested == "mysql":
                raise ConnectionFailed(
                    "Could not connect to MySQL",
                    detail=self.last_error,
                    hint="Check [database] settings, or set driver = auto to fall "
                         "back to the bundled SQLite store.",
                )
            self.fallback_reason = self.last_error or "MySQL unavailable"
            log.warning("MySQL unavailable (%s) -- falling back to SQLite",
                        self.fallback_reason)

        self._init_sqlite()
        self.dialect = SQLITE
        self.connected = True
        log.info("Using SQLite store at %s", self.cfg.database.sqlite_path)
        if self.cfg.database.auto_create:
            self.create_schema()
        return self.dialect

    def _try_mysql(self) -> bool:
        if not MYSQL_AVAILABLE:
            self.last_error = "mysql-connector-python is not installed"
            return False
        db = self.cfg.database
        base = dict(
            host=db.host, port=db.port, user=db.user, password=db.password,
            connection_timeout=db.connect_timeout, charset="utf8mb4",
            collation="utf8mb4_unicode_ci", autocommit=False,
            use_pure=True,
        )
        try:
            # Ensure the database exists before pooling against it.
            bootstrap = mysql.connector.connect(**base)
            cursor = bootstrap.cursor()
            cursor.execute(
                f"CREATE DATABASE IF NOT EXISTS `{db.database}` "
                "CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci"
            )
            bootstrap.commit()
            cursor.close()
            bootstrap.close()

            self._pool = mysql_pooling.MySQLConnectionPool(
                pool_name="aethra_pool",
                pool_size=max(2, min(db.pool_size, 32)),
                pool_reset_session=True,
                database=db.database,
                **base,
            )
            probe = self._pool.get_connection()
            probe.close()
            return True
        except Exception as exc:
            self.last_error = str(exc)
            self._pool = None
            return False

    def _init_sqlite(self) -> None:
        path = self.cfg.database.sqlite_path
        directory = os.path.dirname(path)
        if directory:
            os.makedirs(directory, exist_ok=True)

    # -------------------------------------------------------- connections --
    def _connection(self):
        conn = getattr(self._local, "conn", None)
        if conn is not None:
            if self.dialect == MYSQL:
                try:
                    conn.ping(reconnect=True, attempts=2, delay=1)
                    return conn
                except Exception:
                    try:
                        conn.close()
                    except Exception:
                        pass
                    self._local.conn = None
            else:
                return conn

        if self.dialect == MYSQL:
            if self._pool is None:
                raise ConnectionFailed("MySQL pool is not initialised")
            conn = self._pool.get_connection()
        else:
            conn = sqlite3.connect(
                self.cfg.database.sqlite_path,
                timeout=20.0,
                detect_types=0,
                check_same_thread=False,
            )
            conn.row_factory = _sqlite_row_factory
            conn.execute("PRAGMA foreign_keys = ON")
            conn.execute("PRAGMA journal_mode = WAL")
            conn.execute("PRAGMA synchronous = NORMAL")
            conn.execute("PRAGMA busy_timeout = 15000")
        self._local.conn = conn
        return conn

    def close_thread_connection(self) -> None:
        conn = getattr(self._local, "conn", None)
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
            self._local.conn = None

    def close(self) -> None:
        self.close_thread_connection()
        self.connected = False

    # ------------------------------------------------------- translation --
    def translate(self, sql: str) -> str:
        if self.dialect == MYSQL:
            return sql
        # placeholders: %s -> ?  (leave %% escapes alone)
        translated = re.sub(r"(?<!%)%s", "?", sql).replace("%%", "%")
        for pattern, replacement in _SQLITE_FUNCTION_MAP:
            translated = pattern.sub(replacement, translated)
        translated = translated.replace("`", '"')
        translated = re.sub(r"\bINSERT IGNORE INTO\b", "INSERT OR IGNORE INTO", translated,
                            flags=re.I)
        translated = re.sub(r"\bON DUPLICATE KEY UPDATE\b.*$", "", translated,
                            flags=re.I | re.S)
        return translated

    @staticmethod
    def _adapt(params: Optional[Sequence[Any]], dialect: str) -> Optional[Sequence[Any]]:
        if params is None:
            return None
        out = []
        for value in params:
            if isinstance(value, bool):
                out.append(1 if value else 0)
            elif dialect == SQLITE and isinstance(value, datetime):
                out.append(value.strftime("%Y-%m-%d %H:%M:%S"))
            elif dialect == SQLITE and isinstance(value, date):
                out.append(value.strftime("%Y-%m-%d"))
            elif hasattr(value, "value") and hasattr(value, "name"):
                out.append(str(value.value))     # Enum
            else:
                out.append(value)
        return out

    # ------------------------------------------------------------ queries --
    def query(self, sql: str, params: Optional[Sequence[Any]] = None) -> List[Dict[str, Any]]:
        started = time.perf_counter()
        conn = self._connection()
        translated = self.translate(sql)
        adapted = self._adapt(params, self.dialect)
        try:
            if self.dialect == MYSQL:
                cursor = conn.cursor(dictionary=True)
            else:
                cursor = conn.cursor()
            try:
                cursor.execute(translated, adapted or ())
                rows = cursor.fetchall() or []
            finally:
                cursor.close()
        except Exception as exc:
            raise DatabaseError("Query failed", detail=f"{exc}\nSQL: {translated}") from exc
        finally:
            self._record_timing(started, translated)
        return [dict(r) for r in rows]

    def query_one(self, sql: str, params: Optional[Sequence[Any]] = None) -> Optional[Dict[str, Any]]:
        rows = self.query(sql, params)
        return rows[0] if rows else None

    def scalar(self, sql: str, params: Optional[Sequence[Any]] = None, default: Any = None) -> Any:
        row = self.query_one(sql, params)
        if not row:
            return default
        value = next(iter(row.values()), default)
        return default if value is None else value

    def execute(self, sql: str, params: Optional[Sequence[Any]] = None,
                *, commit: bool = True) -> int:
        """Run a write statement. Returns affected row count."""
        started = time.perf_counter()
        conn = self._connection()
        translated = self.translate(sql)
        adapted = self._adapt(params, self.dialect)
        lock = self._sqlite_write_lock if self.dialect == SQLITE else _NULL_LOCK
        try:
            with lock:
                cursor = conn.cursor()
                try:
                    cursor.execute(translated, adapted or ())
                    affected = cursor.rowcount
                finally:
                    cursor.close()
                if commit:
                    conn.commit()
            return affected
        except Exception as exc:
            try:
                conn.rollback()
            except Exception:
                pass
            raise DatabaseError("Statement failed", detail=f"{exc}\nSQL: {translated}") from exc
        finally:
            self._record_timing(started, translated)

    def insert(self, sql: str, params: Optional[Sequence[Any]] = None,
               *, commit: bool = True) -> int:
        """Run an INSERT and return the new primary key."""
        started = time.perf_counter()
        conn = self._connection()
        translated = self.translate(sql)
        adapted = self._adapt(params, self.dialect)
        lock = self._sqlite_write_lock if self.dialect == SQLITE else _NULL_LOCK
        try:
            with lock:
                cursor = conn.cursor()
                try:
                    cursor.execute(translated, adapted or ())
                    new_id = cursor.lastrowid
                finally:
                    cursor.close()
                if commit:
                    conn.commit()
            return int(new_id or 0)
        except Exception as exc:
            try:
                conn.rollback()
            except Exception:
                pass
            raise DatabaseError("Insert failed", detail=f"{exc}\nSQL: {translated}") from exc
        finally:
            self._record_timing(started, translated)

    def executemany(self, sql: str, seq: Iterable[Sequence[Any]],
                    *, commit: bool = True) -> int:
        rows = [self._adapt(p, self.dialect) for p in seq]
        if not rows:
            return 0
        conn = self._connection()
        translated = self.translate(sql)
        lock = self._sqlite_write_lock if self.dialect == SQLITE else _NULL_LOCK
        try:
            with lock:
                cursor = conn.cursor()
                try:
                    cursor.executemany(translated, rows)
                    affected = cursor.rowcount
                finally:
                    cursor.close()
                if commit:
                    conn.commit()
            return affected if affected and affected > 0 else len(rows)
        except Exception as exc:
            try:
                conn.rollback()
            except Exception:
                pass
            raise DatabaseError("Batch insert failed",
                                detail=f"{exc}\nSQL: {translated}") from exc

    @contextmanager
    def transaction(self):
        """Group several writes into one atomic unit."""
        conn = self._connection()
        try:
            if self.dialect == MYSQL:
                conn.start_transaction()
            yield self
            conn.commit()
        except Exception:
            try:
                conn.rollback()
            except Exception:
                pass
            raise

    def _record_timing(self, started: float, sql: str) -> None:
        self.queries += 1
        elapsed_ms = (time.perf_counter() - started) * 1000
        if elapsed_ms > self.slow_query_ms:
            self.slow_queries += 1
            log.warning("Slow query (%.0f ms): %s", elapsed_ms, sql[:160])

    # ------------------------------------------------------------- schema --
    def create_schema(self) -> None:
        try:
            for statement in schema_mod.statements(self.dialect):
                self.execute(statement)
            log.debug("Schema verified (%s)", self.dialect)
        except DatabaseError as exc:
            raise SchemaError("Failed to create schema", detail=exc.detail) from exc

    def drop_schema(self) -> None:
        for statement in schema_mod.drop_statements(self.dialect):
            try:
                self.execute(statement)
            except DatabaseError:
                log.debug("Ignoring drop failure for: %s", statement)

    def table_exists(self, name: str) -> bool:
        try:
            if self.dialect == MYSQL:
                row = self.query_one(
                    "SELECT COUNT(*) AS c FROM information_schema.tables "
                    "WHERE table_schema = %s AND table_name = %s",
                    (self.cfg.database.database, name),
                )
            else:
                row = self.query_one(
                    "SELECT COUNT(*) AS c FROM sqlite_master "
                    "WHERE type='table' AND name = %s",
                    (name,),
                )
            return bool(row and row.get("c"))
        except DatabaseError:
            return False

    def table_counts(self) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        for table in schema_mod.TABLES:
            try:
                counts[table.name] = int(self.scalar(
                    f"SELECT COUNT(*) AS c FROM {self.quote(table.name)}", default=0) or 0)
            except DatabaseError:
                counts[table.name] = -1
        return counts

    def quote(self, identifier: str) -> str:
        return f"`{identifier}`" if self.dialect == MYSQL else f'"{identifier}"'

    # -------------------------------------------------------------- admin --
    def ping(self) -> bool:
        try:
            self.scalar("SELECT 1 AS ok")
            return True
        except Exception as exc:
            self.last_error = str(exc)
            return False

    def size_bytes(self) -> int:
        try:
            if self.dialect == SQLITE:
                return os.path.getsize(self.cfg.database.sqlite_path)
            return int(self.scalar(
                "SELECT COALESCE(SUM(data_length + index_length), 0) AS bytes "
                "FROM information_schema.tables WHERE table_schema = %s",
                (self.cfg.database.database,), default=0) or 0)
        except Exception:
            return 0

    def info(self) -> Dict[str, Any]:
        version = ""
        try:
            version = str(self.scalar(
                "SELECT sqlite_version() AS v" if self.dialect == SQLITE
                else "SELECT VERSION() AS v", default=""))
        except Exception:
            pass
        return {
            "dialect": self.dialect,
            "connected": self.connected,
            "version": version,
            "location": (self.cfg.database.sqlite_path if self.dialect == SQLITE
                         else f"{self.cfg.database.host}:{self.cfg.database.port}"
                              f"/{self.cfg.database.database}"),
            "size_bytes": self.size_bytes(),
            "queries": self.queries,
            "slow_queries": self.slow_queries,
            "fallback_reason": self.fallback_reason,
            "last_error": self.last_error,
        }

    def vacuum(self) -> None:
        if self.dialect == SQLITE:
            self.execute("VACUUM")
        else:
            for table in schema_mod.TABLES:
                try:
                    self.execute(f"OPTIMIZE TABLE `{table.name}`")
                except DatabaseError:
                    pass


class _NullLock:
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


_NULL_LOCK = _NullLock()


# --------------------------------------------------------------------------- #
# Process-wide instance
# --------------------------------------------------------------------------- #
_db: Optional[Database] = None


def get_database(cfg: Optional[AppConfig] = None, *, connect: bool = True) -> Database:
    global _db
    if _db is None:
        _db = Database(cfg)
        if connect:
            _db.connect()
    return _db


def set_database(db: Database) -> Database:
    global _db
    _db = db
    return _db


def reset_database() -> None:
    global _db
    if _db is not None:
        _db.close()
    _db = None
