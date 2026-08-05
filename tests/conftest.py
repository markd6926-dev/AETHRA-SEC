"""Shared pytest fixtures.

Every test runs against a fresh SQLite database in a temporary directory and
with all three integrations forced into simulation mode, so the suite never
touches a real network, never needs privileges, and never depends on Nmap,
Wireshark, Snort or MySQL being installed.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from aethra.core.config import AppConfig, set_config           # noqa: E402
from aethra.core.event_bus import EventBus, set_bus            # noqa: E402
from aethra.database.bootstrap import bootstrap, seed_demo_data  # noqa: E402
from aethra.database.connection import Database, reset_database, set_database  # noqa: E402
from aethra.database.repositories import RepositoryBundle      # noqa: E402


@pytest.fixture
def config(tmp_path) -> AppConfig:
    cfg = AppConfig()
    cfg.database.driver = "sqlite"
    cfg.database.sqlite_path = str(tmp_path / "test.sqlite3")
    cfg.database.auto_create = True

    cfg.integrations.nmap_mode = "simulated"
    cfg.integrations.capture_mode = "simulated"
    cfg.integrations.snort_mode = "simulated"

    cfg.paths.data_dir = str(tmp_path)
    cfg.paths.reports_dir = str(tmp_path / "reports")
    cfg.paths.captures_dir = str(tmp_path / "captures")
    cfg.paths.backups_dir = str(tmp_path / "backups")
    cfg.paths.logs_dir = str(tmp_path / "logs")

    cfg.logging.to_console = False
    cfg.security.hash_rounds = 4          # keep the suite fast
    cfg.ensure_directories()

    set_config(cfg)
    return cfg


@pytest.fixture
def bus() -> EventBus:
    return set_bus(EventBus())


@pytest.fixture
def db(config) -> Database:
    reset_database()
    database = Database(config)
    database.connect()
    set_database(database)
    yield database
    database.close()
    reset_database()


@pytest.fixture
def repos(db) -> RepositoryBundle:
    bundle = RepositoryBundle.build(db)
    from aethra.database.bootstrap import seed_reference_data

    seed_reference_data(bundle, quiet=True)
    return bundle


@pytest.fixture
def seeded(repos) -> RepositoryBundle:
    """Repositories populated with the deterministic demo dataset."""
    seed_demo_data(repos, quiet=True)
    return repos


@pytest.fixture
def platform(config, bus, db):
    from aethra.services.platform import Platform

    instance = Platform(cfg=config, bus=bus, db=db)
    from aethra.database.bootstrap import seed_reference_data

    seed_reference_data(instance.repos, quiet=True)
    yield instance
    try:
        instance.shutdown()
    except Exception:
        pass


@pytest.fixture
def admin(platform):
    """A signed-in administrator session."""
    platform.auth.login("admin", "Admin@123")
    return platform.auth.context
