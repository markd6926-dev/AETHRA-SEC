"""Base class for domain models.

Models are plain dataclasses that know how to hydrate themselves from a
database row and flatten themselves back to a dict. Keeping them dumb -- no
persistence logic, no SQL -- is what lets the repositories own all data access
and the engines pass records around without dragging a connection along.
"""
from __future__ import annotations

import datetime as dt
from dataclasses import asdict, dataclass, fields
from typing import Any, Dict, Iterable, List, Optional, Type, TypeVar

from ..utils.formatters import load_json, to_datetime

T = TypeVar("T", bound="BaseModel")


@dataclass
class BaseModel:
    @classmethod
    def from_row(cls: Type[T], row: Optional[Dict[str, Any]]) -> Optional[T]:
        if not row:
            return None
        kwargs: Dict[str, Any] = {}
        declared = {f.name: f for f in fields(cls)}
        for name, spec in declared.items():
            if name not in row:
                continue
            kwargs[name] = _coerce(row[name], spec.type, spec.default)
        obj = cls(**kwargs)          # type: ignore[arg-type]
        extras = {k: v for k, v in row.items() if k not in declared}
        if extras:
            object.__setattr__(obj, "_extra", extras)
        return obj

    @classmethod
    def from_rows(cls: Type[T], rows: Iterable[Dict[str, Any]]) -> List[T]:
        out: List[T] = []
        for row in rows or []:
            model = cls.from_row(row)
            if model is not None:
                out.append(model)
        return out

    def to_dict(self, *, include_extra: bool = False) -> Dict[str, Any]:
        data = asdict(self)
        if include_extra:
            data.update(getattr(self, "_extra", {}) or {})
        return data

    def extra(self, key: str, default: Any = None) -> Any:
        return (getattr(self, "_extra", {}) or {}).get(key, default)

    def clone(self: T, **overrides) -> T:
        data = {f.name: getattr(self, f.name) for f in fields(self)}
        data.update(overrides)
        return type(self)(**data)          # type: ignore[arg-type]


def _coerce(value: Any, declared_type: Any, default: Any) -> Any:
    """Normalise driver-specific representations into Python types.

    SQLite hands back TEXT for datetimes and INTEGER for booleans; MySQL hands
    back real datetimes. JSON columns arrive as strings from both. Doing the
    conversion here means no view has to care which driver is in use.
    """
    if value is None:
        return None

    type_name = declared_type if isinstance(declared_type, str) else getattr(
        declared_type, "__name__", str(declared_type))

    if "datetime" in type_name:
        return to_datetime(value)
    if "bool" in type_name:
        if isinstance(value, str):
            return value.strip().lower() in ("1", "true", "yes", "on")
        return bool(value)
    if "int" in type_name and "Optional" not in type_name:
        try:
            return int(value)
        except (TypeError, ValueError):
            return default if isinstance(default, int) else 0
    if type_name.startswith(("Dict", "dict", "List", "list")):
        return load_json(value, default=[] if "ist" in type_name else {})
    if "float" in type_name:
        try:
            return float(value)
        except (TypeError, ValueError):
            return 0.0
    return value


def now() -> dt.datetime:
    return dt.datetime.now()
