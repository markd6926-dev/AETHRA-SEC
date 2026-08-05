"""Logs, settings, notifications, and database backup/restore."""
from __future__ import annotations

import datetime as dt
import logging
import os
import shutil
import sqlite3
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..core.config import AppConfig, get_config
from ..core.constants import Permission
from ..core.exceptions import AethraError, ValidationError
from ..database.repositories import RepositoryBundle
from ..models.security import AuditEntry, LogEntry, Notification
from ..utils import crypto, validators
from ..utils.formatters import human_bytes, timestamp_slug
from .auth_service import AuthService
from .security_services import _GuardedService

log = logging.getLogger(__name__)


class LogService(_GuardedService):
    """Search, filter and export the application log and the audit trail."""

    LEVELS = ["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]
    CATEGORIES = ["SYSTEM", "AUTH", "SCAN", "CAPTURE", "IDS", "CORRELATION",
                  "MITIGATION", "REPORT", "DATABASE"]

    def search(self, **filters) -> List[LogEntry]:
        self._guard(Permission.LOG_VIEW)
        # A standard user only sees their own activity plus system-level entries.
        if not self.auth.can(Permission.AUDIT_VIEW) and "user_id" not in filters:
            filters["user_id"] = self._user_id
        return self.repos.logs.search(**filters)

    def audit(self, **filters) -> List[AuditEntry]:
        self._guard(Permission.AUDIT_VIEW)
        return self.repos.audit.search(**filters)

    def audit_actions(self) -> List[str]:
        self._guard(Permission.AUDIT_VIEW)
        return self.repos.audit.actions()

    def breakdown(self, hours: int = 24) -> Dict[str, int]:
        self._guard(Permission.LOG_VIEW)
        return self.repos.logs.level_breakdown(
            since=dt.datetime.now() - dt.timedelta(hours=hours))

    def export(self, path: str, *, audit: bool = False, **filters) -> int:
        self._guard(Permission.LOG_EXPORT)
        from ..reporting.exporters import export_audit_csv, export_logs_csv

        if audit:
            self.auth.require(Permission.AUDIT_VIEW)
            rows = self.repos.audit.search(limit=100_000, **filters)
            count = export_audit_csv(rows, path)
        else:
            rows = self.repos.logs.search(limit=100_000, **filters)
            count = export_logs_csv(rows, path)

        self._audit("LOG_EXPORT", entity_type="logs",
                    detail=f"{count} rows to {path}")
        return count

    def purge(self, days: int) -> int:
        self._guard(Permission.LOG_DELETE)
        validators.validate_retention(days).raise_if_invalid()
        removed = self.repos.logs.purge(days)
        # The audit trail is deliberately never purged from here: an operator
        # being able to delete the record of their own actions would defeat it.
        self._audit("LOG_PURGE", entity_type="logs",
                    detail=f"removed {removed} log entries older than {days} days")
        return removed


class SettingsService(_GuardedService):
    """Reads and writes both database-backed settings and the ini file."""

    def all(self, category: str = "") -> List[Dict[str, Any]]:
        self._guard(Permission.SETTINGS_MANAGE)
        return self.repos.settings.all_settings(category)

    def get(self, key: str, default: Any = None) -> Any:
        return self.repos.settings.get(key, default)

    def set(self, key: str, value: Any, *, category: str = "general",
            description: str = "") -> None:
        self._guard(Permission.SETTINGS_MANAGE)
        before = self.repos.settings.get(key)
        self.repos.settings.set(key, value, category=category,
                                description=description, user_id=self._user_id)
        self._audit("SETTING_CHANGE", entity_type="setting", entity_id=key,
                    before={"value": before}, after={"value": value})

    def set_many(self, values: Dict[str, Any], category: str = "general") -> int:
        self._guard(Permission.SETTINGS_MANAGE)
        for key, value in values.items():
            self.set(key, value, category=category)
        return len(values)

    def config_view(self) -> Dict[str, Any]:
        """The ini configuration, with secrets masked."""
        self._guard(Permission.SETTINGS_MANAGE)
        return self.cfg.to_dict()

    def save_config(self, section: str, values: Dict[str, Any]) -> None:
        """Update a section of ``config/settings.ini``.

        Changes to integration and database settings take effect on restart --
        the UI says so rather than silently doing nothing.
        """
        self._guard(Permission.SETTINGS_MANAGE)
        target = getattr(self.cfg, section, None)
        if target is None:
            raise ValidationError(f"Unknown configuration section '{section}'")
        before = {k: getattr(target, k) for k in values if hasattr(target, k)}
        for key, value in values.items():
            if not hasattr(target, key):
                continue
            current = getattr(target, key)
            try:
                if isinstance(current, bool):
                    setattr(target, key, str(value).strip().lower()
                            in ("1", "true", "yes", "on"))
                elif isinstance(current, int):
                    setattr(target, key, int(value))
                elif isinstance(current, float):
                    setattr(target, key, float(value))
                else:
                    setattr(target, key, str(value))
            except (TypeError, ValueError) as exc:
                raise ValidationError(
                    f"Invalid value for {section}.{key}: {value}") from exc
        path = self.cfg.save()
        self._audit("CONFIG_SAVE", entity_type="config", entity_id=section,
                    before=before, after=values, detail=str(path))

    def theme_for_user(self) -> str:
        user = self.auth.current_user
        return (user.theme if user and user.theme else self.cfg.ui.theme) or "dark"

    def set_theme(self, theme: str) -> None:
        self.auth.enforce_session()
        user = self.auth.current_user
        if user:
            self.repos.users.update_profile(user.id, theme=theme)
            user.theme = theme


class NotificationService(_GuardedService):
    def unread(self, limit: int = 50) -> List[Notification]:
        if not self._user_id:
            return []
        return self.repos.notifications.unread(self._user_id, limit)

    def recent(self, limit: int = 50) -> List[Notification]:
        if not self._user_id:
            return []
        return self.repos.notifications.recent(self._user_id, limit)

    def unread_count(self) -> int:
        return self.repos.notifications.unread_count(self._user_id) \
            if self._user_id else 0

    def mark_read(self, notification_id: int) -> None:
        self.repos.notifications.mark_read(notification_id)

    def mark_all_read(self) -> int:
        return self.repos.notifications.mark_all_read(self._user_id) \
            if self._user_id else 0

    def push(self, title: str, body: str = "", severity: str = "INFO",
             link_view: str = "", link_id: Any = "") -> None:
        if self._user_id:
            self.repos.notifications.push(
                user_id=self._user_id, title=title, body=body,
                severity=severity, link_view=link_view, link_id=link_id)


class BackupService(_GuardedService):
    """Database backup and restore.

    SQLite is copied with the online backup API, which is consistent while the
    application keeps running. MySQL is dumped with ``mysqldump`` when it is on
    PATH; if it is not, the operator is told exactly what to install rather than
    being handed a silently truncated file.
    """

    def backup(self, note: str = "") -> Dict[str, Any]:
        self._guard(Permission.SYSTEM_MAINTAIN)
        backups = Path(self.cfg.paths.backups_dir)
        backups.mkdir(parents=True, exist_ok=True)
        stamp = timestamp_slug()

        if self.repos.db.dialect == "sqlite":
            target = backups / f"aethra_backup_{stamp}.sqlite3"
            self._backup_sqlite(target)
        else:
            target = backups / f"aethra_backup_{stamp}.sql"
            self._backup_mysql(target)

        size = target.stat().st_size if target.exists() else 0
        checksum = crypto.file_checksum(str(target)) if target.exists() else ""

        self.repos.logs.write(
            level="INFO", category="DATABASE", source="backup_service",
            user_id=self._user_id,
            message=f"Database backup created: {target.name} ({human_bytes(size)})")
        self._audit("DATABASE_BACKUP", entity_type="database",
                    entity_id=target.name,
                    detail=f"{human_bytes(size)} checksum={checksum[:16]} {note}")

        return {"path": str(target), "size": size, "size_display": human_bytes(size),
                "checksum": checksum, "created_at": dt.datetime.now(),
                "dialect": self.repos.db.dialect}

    def _backup_sqlite(self, target: Path) -> None:
        source_path = self.cfg.database.sqlite_path
        if not os.path.exists(source_path):
            raise AethraError("The SQLite database file does not exist",
                              detail=source_path)
        source = sqlite3.connect(source_path)
        destination = sqlite3.connect(str(target))
        try:
            with destination:
                source.backup(destination)
        finally:
            source.close()
            destination.close()

    def _backup_mysql(self, target: Path) -> None:
        dump = shutil.which("mysqldump")
        if not dump:
            raise AethraError(
                "mysqldump was not found",
                detail="A consistent MySQL backup requires the MySQL client tools.",
                hint="Install MySQL client tools and ensure mysqldump is on PATH, "
                     "or back the database up from your usual DBA tooling.")
        db = self.cfg.database
        command = [dump, f"--host={db.host}", f"--port={db.port}",
                   f"--user={db.user}", "--single-transaction",
                   "--routines", "--events", db.database]
        env = dict(os.environ)
        if db.password:
            # Passed via the environment so it never appears in the process list.
            env["MYSQL_PWD"] = db.password
        with open(target, "w", encoding="utf-8") as handle:
            process = subprocess.run(
                command, stdout=handle, stderr=subprocess.PIPE, env=env,
                text=True, timeout=1800,
                creationflags=(0x08000000 if sys.platform.startswith("win") else 0))
        if process.returncode != 0:
            raise AethraError("mysqldump failed",
                              detail=(process.stderr or "")[:500])

    def restore(self, path: str) -> Dict[str, Any]:
        self._guard(Permission.SYSTEM_MAINTAIN)
        source = Path(path)
        if not source.is_file():
            raise ValidationError(f"Backup file not found: {path}")

        # Restoring replaces live data, so the current state is preserved first.
        safety = self.backup(note="pre-restore safety copy")

        if self.repos.db.dialect == "sqlite":
            self._restore_sqlite(source)
        else:
            self._restore_mysql(source)

        self.repos.logs.write(
            level="WARNING", category="DATABASE", source="backup_service",
            user_id=self._user_id,
            message=f"Database restored from {source.name}")
        self._audit("DATABASE_RESTORE", entity_type="database",
                    entity_id=source.name,
                    detail=f"safety copy at {safety['path']}")
        return {"restored_from": str(source), "safety_copy": safety["path"],
                "restart_required": True}

    def _restore_sqlite(self, source: Path) -> None:
        target = Path(self.cfg.database.sqlite_path)
        self.repos.db.close()
        shutil.copy2(source, target)

    def _restore_mysql(self, source: Path) -> None:
        client = shutil.which("mysql")
        if not client:
            raise AethraError(
                "The mysql client was not found",
                hint="Install MySQL client tools to restore from a dump file.")
        db = self.cfg.database
        env = dict(os.environ)
        if db.password:
            env["MYSQL_PWD"] = db.password
        with open(source, "r", encoding="utf-8") as handle:
            process = subprocess.run(
                [client, f"--host={db.host}", f"--port={db.port}",
                 f"--user={db.user}", db.database],
                stdin=handle, stderr=subprocess.PIPE, env=env, text=True,
                timeout=3600,
                creationflags=(0x08000000 if sys.platform.startswith("win") else 0))
        if process.returncode != 0:
            raise AethraError("Restore failed", detail=(process.stderr or "")[:500])

    def list_backups(self) -> List[Dict[str, Any]]:
        self._guard(Permission.SYSTEM_MAINTAIN)
        backups = Path(self.cfg.paths.backups_dir)
        if not backups.is_dir():
            return []
        rows = []
        for entry in sorted(backups.glob("aethra_backup_*"), reverse=True):
            try:
                stat = entry.stat()
                rows.append({
                    "name": entry.name,
                    "path": str(entry),
                    "size": stat.st_size,
                    "size_display": human_bytes(stat.st_size),
                    "created_at": dt.datetime.fromtimestamp(stat.st_mtime),
                })
            except OSError:
                continue
        return rows

    def delete_backup(self, path: str) -> None:
        self._guard(Permission.SYSTEM_MAINTAIN)
        target = Path(path)
        backups = Path(self.cfg.paths.backups_dir).resolve()
        # Refuse to delete anything outside the backups directory, whatever the
        # caller passes in.
        if not str(target.resolve()).startswith(str(backups)):
            raise ValidationError("Refusing to delete a file outside the backup directory")
        if target.is_file():
            target.unlink()
            self._audit("BACKUP_DELETE", entity_type="backup", entity_id=target.name)

    def vacuum(self) -> None:
        self._guard(Permission.SYSTEM_MAINTAIN)
        self.repos.db.vacuum()
        self._audit("DATABASE_VACUUM", entity_type="database")

    def table_counts(self) -> Dict[str, int]:
        self._guard(Permission.SYSTEM_MAINTAIN)
        return self.repos.db.table_counts()
