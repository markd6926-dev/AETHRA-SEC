"""Logging configuration.

Three sinks:

* rotating file  -- ``data/logs/aethra.log``, full DEBUG detail
* console        -- INFO and above, colourised on capable terminals
* database       -- via :class:`DatabaseLogHandler`, attached once the DB is up

The database handler is deliberately non-fatal: if the DB is unreachable the
record is dropped rather than raising inside the logging machinery (which would
turn a database outage into an application crash).
"""
from __future__ import annotations

import logging
import logging.handlers
import os
import sys
import threading
from pathlib import Path
from typing import Any, Optional

from .config import AppConfig, get_config

_CONFIGURED = False

_COLORS = {
    "DEBUG": "\033[38;5;245m",
    "INFO": "\033[38;5;39m",
    "WARNING": "\033[38;5;214m",
    "ERROR": "\033[38;5;203m",
    "CRITICAL": "\033[48;5;196m\033[38;5;231m",
}
_RESET = "\033[0m"


class ColorFormatter(logging.Formatter):
    def __init__(self, fmt: str, use_color: bool = True):
        super().__init__(fmt, datefmt="%H:%M:%S")
        self.use_color = use_color

    def format(self, record: logging.LogRecord) -> str:
        text = super().format(record)
        if self.use_color:
            color = _COLORS.get(record.levelname)
            if color:
                return f"{color}{text}{_RESET}"
        return text


class DatabaseLogHandler(logging.Handler):
    """Writes WARNING+ records into the ``logs`` table.

    Attached by :func:`attach_database_handler` after the repositories exist.
    A re-entrancy guard stops a logging call inside the repository from looping
    back into this handler.
    """

    def __init__(self, log_repo: Any, level: int = logging.WARNING):
        super().__init__(level)
        self.log_repo = log_repo
        self._local = threading.local()

    def emit(self, record: logging.LogRecord) -> None:
        if getattr(self._local, "busy", False):
            return
        self._local.busy = True
        try:
            self.log_repo.write(
                level=record.levelname,
                category=getattr(record, "category", "SYSTEM"),
                source=record.name,
                message=record.getMessage(),
                details={
                    "module": record.module,
                    "line": record.lineno,
                    "thread": record.threadName,
                    "exception": self.format(record) if record.exc_info else None,
                },
                user_id=getattr(record, "user_id", None),
            )
        except Exception:
            pass  # never let logging break the application
        finally:
            self._local.busy = False


def setup_logging(cfg: Optional[AppConfig] = None, *, force: bool = False) -> logging.Logger:
    global _CONFIGURED
    cfg = cfg or get_config()
    root = logging.getLogger()
    if _CONFIGURED and not force:
        return root

    for handler in list(root.handlers):
        root.removeHandler(handler)

    root.setLevel(logging.DEBUG)

    log_dir = Path(cfg.paths.logs_dir)
    log_dir.mkdir(parents=True, exist_ok=True)
    file_handler = logging.handlers.RotatingFileHandler(
        log_dir / "aethra.log",
        maxBytes=cfg.logging.max_bytes,
        backupCount=cfg.logging.backup_count,
        encoding="utf-8",
    )
    file_handler.setLevel(getattr(logging, cfg.logging.file_level.upper(), logging.DEBUG))
    file_handler.setFormatter(logging.Formatter(
        "%(asctime)s | %(levelname)-8s | %(name)-34s | %(threadName)-16s | %(message)s"
    ))
    root.addHandler(file_handler)

    if cfg.logging.to_console:
        console = logging.StreamHandler(sys.stdout)
        console.setLevel(getattr(logging, cfg.logging.level.upper(), logging.INFO))
        use_color = hasattr(sys.stdout, "isatty") and sys.stdout.isatty() \
            and os.environ.get("NO_COLOR") is None
        console.setFormatter(ColorFormatter(
            "%(asctime)s %(levelname)-8s %(name)-28s %(message)s", use_color=use_color
        ))
        root.addHandler(console)

    # Third-party chatter that adds nothing in a SOC console.
    for noisy in ("matplotlib", "PIL", "asyncio", "urllib3", "pyshark"):
        logging.getLogger(noisy).setLevel(logging.WARNING)

    _CONFIGURED = True
    return root


def attach_database_handler(log_repo: Any, level: int = logging.WARNING) -> DatabaseLogHandler:
    handler = DatabaseLogHandler(log_repo, level=level)
    logging.getLogger().addHandler(handler)
    return handler


def get_logger(name: str) -> logging.Logger:
    return logging.getLogger(name)
