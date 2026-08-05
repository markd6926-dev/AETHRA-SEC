"""Configuration loading for AETHRA-SEC.

Precedence, lowest to highest:

    built-in defaults  <  config/settings.ini  <  environment variables

Environment variables use the pattern ``AETHRA_<SECTION>_<KEY>`` -- for example
``AETHRA_DATABASE_PASSWORD`` overrides ``[database] password``. That lets a lab
administrator keep credentials out of the checked-in ini file.
"""
from __future__ import annotations

import configparser
import os
from dataclasses import dataclass, field, fields, is_dataclass
from pathlib import Path
from typing import Any, Dict

PROJECT_ROOT = Path(__file__).resolve().parents[2]
CONFIG_DIR = PROJECT_ROOT / "config"
DATA_DIR = PROJECT_ROOT / "data"
DEFAULT_CONFIG_PATH = CONFIG_DIR / "settings.ini"
EXAMPLE_CONFIG_PATH = CONFIG_DIR / "settings.example.ini"

_TRUE = {"1", "true", "yes", "on", "enabled"}
_FALSE = {"0", "false", "no", "off", "disabled"}


def _to_bool(value: Any, default: bool = False) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return default
    text = str(value).strip().lower()
    if text in _TRUE:
        return True
    if text in _FALSE:
        return False
    return default


@dataclass
class DatabaseConfig:
    driver: str = "auto"            # auto | mysql | sqlite
    host: str = "127.0.0.1"
    port: int = 3306
    user: str = "aethra"
    password: str = ""
    database: str = "aethra_sec"
    pool_size: int = 8
    connect_timeout: int = 8
    sqlite_path: str = str(DATA_DIR / "aethra.sqlite3")
    auto_create: bool = True        # create schema on first connect


@dataclass
class IntegrationConfig:
    nmap_mode: str = "auto"         # auto | real | simulated
    nmap_path: str = ""             # empty -> search PATH
    default_target: str = "192.168.1.0/24"
    default_profile: str = "standard"
    scan_timeout: int = 900

    capture_mode: str = "auto"
    capture_interface: str = ""     # empty -> first usable interface
    tshark_path: str = ""
    capture_bpf: str = ""
    capture_ring_size: int = 5000
    capture_persist_every: int = 50   # batch size for packet inserts

    snort_mode: str = "auto"
    snort_socket: str = r"\\.\pipe\snort_alert"   # Windows named pipe
    snort_unix_socket: str = "/var/log/snort/snort_alert"
    snort_alert_file: str = ""      # optional alert_fast log to tail
    snort_reconnect_seconds: int = 10
    heuristics_enabled: bool = True


@dataclass
class SecurityConfig:
    password_min_length: int = 10
    password_require_mixed_case: bool = True
    password_require_digit: bool = True
    password_require_symbol: bool = True
    max_failed_logins: int = 5
    lockout_minutes: int = 15
    session_timeout_minutes: int = 60
    idle_warning_minutes: int = 55
    hash_rounds: int = 12
    allow_simulated_mode: bool = True


@dataclass
class UIConfig:
    theme: str = "dark"             # dark | light | system
    accent: str = "cyan"            # cyan | amber | violet | emerald
    dashboard_refresh_seconds: int = 5
    packet_view_rows: int = 500
    animations: bool = True
    start_maximized: bool = True
    window_width: int = 1600
    window_height: int = 950
    font_family: str = "Segoe UI"
    font_scale: float = 1.0


@dataclass
class PathsConfig:
    data_dir: str = str(DATA_DIR)
    reports_dir: str = str(DATA_DIR / "reports")
    captures_dir: str = str(DATA_DIR / "captures")
    backups_dir: str = str(DATA_DIR / "backups")
    logs_dir: str = str(DATA_DIR / "logs")


@dataclass
class LoggingConfig:
    level: str = "INFO"
    file_level: str = "DEBUG"
    max_bytes: int = 5_000_000
    backup_count: int = 5
    to_console: bool = True
    db_logging: bool = True


@dataclass
class MonitoringConfig:
    """Thresholds used by the heuristic detectors and the health monitor."""

    port_scan_unique_ports: int = 15
    port_scan_window_seconds: int = 10
    syn_flood_pps: int = 200
    udp_flood_pps: int = 300
    icmp_flood_pps: int = 120
    http_flood_rpm: int = 600
    brute_force_attempts: int = 8
    brute_force_window_seconds: int = 60
    traffic_spike_multiplier: float = 4.0
    baseline_window_seconds: int = 300
    cpu_warning_percent: float = 85.0
    memory_warning_percent: float = 85.0
    disk_warning_percent: float = 90.0
    retention_days_packets: int = 7
    retention_days_logs: int = 90


@dataclass
class AppConfig:
    database: DatabaseConfig = field(default_factory=DatabaseConfig)
    integrations: IntegrationConfig = field(default_factory=IntegrationConfig)
    security: SecurityConfig = field(default_factory=SecurityConfig)
    ui: UIConfig = field(default_factory=UIConfig)
    paths: PathsConfig = field(default_factory=PathsConfig)
    logging: LoggingConfig = field(default_factory=LoggingConfig)
    monitoring: MonitoringConfig = field(default_factory=MonitoringConfig)
    source_path: str = ""

    # ---------------------------------------------------------------- load --
    @classmethod
    def load(cls, path: str | os.PathLike | None = None) -> "AppConfig":
        cfg = cls()
        ini_path = Path(path) if path else DEFAULT_CONFIG_PATH
        if not ini_path.exists() and EXAMPLE_CONFIG_PATH.exists():
            ini_path = EXAMPLE_CONFIG_PATH
        if ini_path.exists():
            parser = configparser.ConfigParser(inline_comment_prefixes=(";", "#"))
            parser.read(ini_path, encoding="utf-8")
            cfg._apply_ini(parser)
            cfg.source_path = str(ini_path)
        cfg._apply_env(os.environ)
        cfg.ensure_directories()
        return cfg

    def _apply_ini(self, parser: configparser.ConfigParser) -> None:
        for section_field in fields(self):
            section = section_field.name
            value = getattr(self, section)
            if not is_dataclass(value) or not parser.has_section(section):
                continue
            for key, raw in parser.items(section):
                _assign(value, key, raw)

    def _apply_env(self, environ) -> None:
        for section_field in fields(self):
            section = section_field.name
            value = getattr(self, section)
            if not is_dataclass(value):
                continue
            for sub in fields(value):
                env_key = f"AETHRA_{section.upper()}_{sub.name.upper()}"
                if env_key in environ:
                    _assign(value, sub.name, environ[env_key])

    # ----------------------------------------------------------- utilities --
    def ensure_directories(self) -> None:
        for attr in ("data_dir", "reports_dir", "captures_dir", "backups_dir", "logs_dir"):
            Path(getattr(self.paths, attr)).mkdir(parents=True, exist_ok=True)
        Path(self.database.sqlite_path).parent.mkdir(parents=True, exist_ok=True)

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {}
        for section_field in fields(self):
            value = getattr(self, section_field.name)
            if is_dataclass(value):
                out[section_field.name] = {
                    f.name: getattr(value, f.name) for f in fields(value)
                }
            else:
                out[section_field.name] = value
        # never surface secrets through the settings UI or a report
        out.get("database", {})["password"] = "********"
        return out

    def save(self, path: str | os.PathLike | None = None) -> Path:
        """Persist the current values back to an ini file."""
        target = Path(path) if path else DEFAULT_CONFIG_PATH
        target.parent.mkdir(parents=True, exist_ok=True)
        parser = configparser.ConfigParser()
        for section_field in fields(self):
            value = getattr(self, section_field.name)
            if not is_dataclass(value):
                continue
            parser[section_field.name] = {
                f.name: str(getattr(value, f.name)) for f in fields(value)
            }
        with open(target, "w", encoding="utf-8") as handle:
            parser.write(handle)
        self.source_path = str(target)
        return target


def _assign(obj: Any, key: str, raw: Any) -> None:
    """Coerce ``raw`` to the declared type of ``obj.key`` and assign it."""
    key = key.strip().lower()
    declared = {f.name: f.type for f in fields(obj)}
    if key not in declared:
        return
    current = getattr(obj, key)
    try:
        if isinstance(current, bool):
            setattr(obj, key, _to_bool(raw, current))
        elif isinstance(current, int):
            setattr(obj, key, int(str(raw).strip()))
        elif isinstance(current, float):
            setattr(obj, key, float(str(raw).strip()))
        else:
            setattr(obj, key, str(raw).strip())
    except (TypeError, ValueError):
        # A malformed entry must never stop the platform from starting; the
        # built-in default stands and the validator surfaces it later.
        pass


# --------------------------------------------------------------------------- #
# Process-wide singleton
# --------------------------------------------------------------------------- #
_config: AppConfig | None = None


def get_config() -> AppConfig:
    global _config
    if _config is None:
        _config = AppConfig.load()
    return _config


def set_config(cfg: AppConfig) -> AppConfig:
    global _config
    _config = cfg
    return _config


def reload_config(path: str | os.PathLike | None = None) -> AppConfig:
    return set_config(AppConfig.load(path))
