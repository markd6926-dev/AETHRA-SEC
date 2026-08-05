"""Display formatting helpers shared by the UI and the report generators."""
from __future__ import annotations

import datetime as dt
import json
import math
import re
from typing import Any, Iterable, Optional

from ..core.constants import Severity


# --------------------------------------------------------------------------- #
# Sizes and rates
# --------------------------------------------------------------------------- #
def human_bytes(num: float | int | None, precision: int = 1) -> str:
    if not num:
        return "0 B"
    num = float(num)
    for unit in ("B", "KB", "MB", "GB", "TB", "PB"):
        if abs(num) < 1024.0:
            if unit == "B":
                return f"{int(num)} B"
            return f"{num:.{precision}f} {unit}"
        num /= 1024.0
    return f"{num:.{precision}f} EB"


def human_bits(num: float | int | None, precision: int = 1) -> str:
    if not num:
        return "0 bps"
    num = float(num)
    for unit in ("bps", "Kbps", "Mbps", "Gbps", "Tbps"):
        if abs(num) < 1000.0:
            return f"{num:.{precision}f} {unit}"
        num /= 1000.0
    return f"{num:.{precision}f} Pbps"


def human_count(num: float | int | None) -> str:
    """Compact counts for status cards: 12.4K, 3.1M."""
    if num is None:
        return "0"
    num = float(num)
    if abs(num) < 1000:
        return str(int(num))
    for unit in ("K", "M", "B"):
        num /= 1000.0
        if abs(num) < 1000:
            return f"{num:.1f}{unit}".replace(".0", "")
    return f"{num:.1f}T"


def human_duration(seconds: float | int | None, short: bool = False) -> str:
    if seconds is None:
        return "-"
    seconds = float(seconds)
    if seconds < 0:
        return "-"
    if seconds < 1:
        return f"{seconds * 1000:.0f} ms"
    if seconds < 60:
        return f"{seconds:.1f}s" if short else f"{seconds:.1f} seconds"
    minutes, sec = divmod(int(seconds), 60)
    hours, minutes = divmod(minutes, 60)
    days, hours = divmod(hours, 24)
    if days:
        return f"{days}d {hours}h" if short else f"{days} days {hours} hours"
    if hours:
        return f"{hours}h {minutes}m" if short else f"{hours} hours {minutes} minutes"
    return f"{minutes}m {sec}s" if short else f"{minutes} minutes {sec} seconds"


def human_ago(when: Optional[dt.datetime | float]) -> str:
    if when is None:
        return "never"
    if isinstance(when, (int, float)):
        when = dt.datetime.fromtimestamp(when)
    delta = dt.datetime.now() - when
    seconds = delta.total_seconds()
    if seconds < 0:
        return "just now"
    if seconds < 10:
        return "just now"
    if seconds < 60:
        return f"{int(seconds)}s ago"
    if seconds < 3600:
        return f"{int(seconds // 60)}m ago"
    if seconds < 86400:
        return f"{int(seconds // 3600)}h ago"
    if seconds < 604800:
        return f"{int(seconds // 86400)}d ago"
    return when.strftime("%Y-%m-%d")


# --------------------------------------------------------------------------- #
# Timestamps
# --------------------------------------------------------------------------- #
TS_FULL = "%Y-%m-%d %H:%M:%S"
TS_SHORT = "%H:%M:%S"
TS_DATE = "%Y-%m-%d"
TS_FILE = "%Y%m%d_%H%M%S"


def fmt_ts(value: Any, fmt: str = TS_FULL, default: str = "-") -> str:
    ts = to_datetime(value)
    return ts.strftime(fmt) if ts else default


def to_datetime(value: Any) -> Optional[dt.datetime]:
    if value is None or value == "":
        return None
    if isinstance(value, dt.datetime):
        return value
    if isinstance(value, dt.date):
        return dt.datetime.combine(value, dt.time.min)
    if isinstance(value, (int, float)):
        try:
            return dt.datetime.fromtimestamp(float(value))
        except (OSError, ValueError, OverflowError):
            return None
    text = str(value).strip()
    for fmt in (TS_FULL, "%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S",
                "%Y-%m-%dT%H:%M:%S.%f", TS_DATE, "%m/%d-%H:%M:%S.%f",
                "%m/%d/%Y %H:%M:%S"):
        try:
            parsed = dt.datetime.strptime(text, fmt)
            if fmt == "%m/%d-%H:%M:%S.%f":   # Snort alert_fast has no year
                parsed = parsed.replace(year=dt.datetime.now().year)
            return parsed
        except ValueError:
            continue
    return None


def timestamp_slug(when: Optional[dt.datetime] = None) -> str:
    return (when or dt.datetime.now()).strftime(TS_FILE)


# --------------------------------------------------------------------------- #
# Text
# --------------------------------------------------------------------------- #
def truncate(text: Any, length: int = 60, suffix: str = "...") -> str:
    text = "" if text is None else str(text)
    if len(text) <= length:
        return text
    return text[: max(0, length - len(suffix))] + suffix


def titleise(text: Any) -> str:
    return str(text or "").replace("_", " ").title()


def pluralise(count: int, singular: str, plural: str = "") -> str:
    if count == 1:
        return f"{count} {singular}"
    return f"{count} {plural or singular + 's'}"


def sanitise_filename(name: str, fallback: str = "aethra") -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._\- ]", "_", str(name or "")).strip(" .")
    cleaned = re.sub(r"\s+", "_", cleaned)
    return cleaned[:120] or fallback


def safe_json(value: Any, default: str = "{}") -> str:
    try:
        return json.dumps(value, default=str, ensure_ascii=False)
    except (TypeError, ValueError):
        return default


def load_json(value: Any, default: Any = None) -> Any:
    if value is None or value == "":
        return default if default is not None else {}
    if isinstance(value, (dict, list)):
        return value
    if isinstance(value, (bytes, bytearray)):
        value = value.decode("utf-8", errors="replace")
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return default if default is not None else {}


def percent(part: float, whole: float, precision: int = 1) -> str:
    if not whole:
        return "0%"
    return f"{(part / whole) * 100:.{precision}f}%"


def ratio(part: float, whole: float) -> float:
    return (part / whole) if whole else 0.0


def clamp(value: float, low: float = 0.0, high: float = 100.0) -> float:
    return max(low, min(high, value))


def severity_icon(severity: Any) -> str:
    return {
        Severity.CRITICAL: "●",
        Severity.HIGH: "◆",
        Severity.MEDIUM: "▲",
        Severity.LOW: "■",
        Severity.INFO: "○",
    }.get(Severity.coerce(severity), "○")


def format_ports(ports: Iterable[int], limit: int = 8) -> str:
    ports = sorted(set(int(p) for p in ports))
    if not ports:
        return "none"
    shown = ", ".join(str(p) for p in ports[:limit])
    if len(ports) > limit:
        shown += f" (+{len(ports) - limit})"
    return shown


def sparkline(values: Iterable[float], width: int = 20) -> str:
    """Unicode sparkline used in compact table cells."""
    blocks = "▁▂▃▄▅▆▇█"
    values = list(values)[-width:]
    if not values:
        return ""
    lo, hi = min(values), max(values)
    span = hi - lo
    if span <= 0:
        return blocks[0] * len(values)
    return "".join(
        blocks[min(len(blocks) - 1, int((v - lo) / span * (len(blocks) - 1)))]
        for v in values
    )


def round_up_nice(value: float) -> float:
    """Round a chart axis maximum up to a readable number."""
    if value <= 0:
        return 1.0
    magnitude = 10 ** math.floor(math.log10(value))
    for step in (1, 2, 2.5, 5, 10):
        candidate = step * magnitude
        if candidate >= value:
            return candidate
    return 10 * magnitude
