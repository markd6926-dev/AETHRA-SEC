"""Visual design tokens for the AETHRA-SEC interface.

A single source of colour, spacing and type so every view looks like part of
one product rather than fifteen separately-styled screens.

The palette is built for a monitoring console: a very dark, low-saturation
background so that severity colours are the only saturated thing on screen and
therefore read instantly at a glance. Severity colours were chosen to remain
distinguishable under the most common form of colour-vision deficiency -- red
and orange also differ in lightness, and every severity is additionally carried
by a text label and a glyph, never by colour alone.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, Tuple

from ..core.constants import Severity, ServiceState, ThreatLevel


@dataclass(frozen=True)
class Palette:
    name: str

    # surfaces, darkest to lightest
    bg: str
    surface: str
    surface_alt: str
    surface_hover: str
    elevated: str

    # lines and text
    border: str
    border_strong: str
    text: str
    text_muted: str
    text_faint: str
    text_inverse: str

    # brand
    accent: str
    accent_hover: str
    accent_soft: str
    accent_text: str

    # semantic
    critical: str
    high: str
    medium: str
    low: str
    info: str
    success: str
    warning: str
    danger: str

    # chart series
    series: Tuple[str, ...] = (
        "#22d3ee", "#a78bfa", "#34d399", "#fbbf24",
        "#f472b6", "#60a5fa", "#fb923c", "#4ade80",
    )


DARK = Palette(
    name="dark",
    bg="#0b1120",
    surface="#111827",
    surface_alt="#161f31",
    surface_hover="#1d283c",
    elevated="#1e293b",
    border="#1f2b3e",
    border_strong="#334155",
    text="#e2e8f0",
    text_muted="#94a3b8",
    text_faint="#64748b",
    text_inverse="#0b1120",
    accent="#06b6d4",
    accent_hover="#0891b2",
    accent_soft="#164e63",
    accent_text="#67e8f9",
    critical="#f43f5e",
    high="#fb7185",
    medium="#fbbf24",
    low="#38bdf8",
    info="#94a3b8",
    success="#34d399",
    warning="#fbbf24",
    danger="#f43f5e",
)

LIGHT = Palette(
    name="light",
    bg="#f1f5f9",
    surface="#ffffff",
    surface_alt="#f8fafc",
    surface_hover="#e2e8f0",
    elevated="#ffffff",
    border="#e2e8f0",
    border_strong="#cbd5e1",
    text="#0f172a",
    text_muted="#475569",
    text_faint="#94a3b8",
    text_inverse="#ffffff",
    accent="#0891b2",
    accent_hover="#0e7490",
    accent_soft="#cffafe",
    accent_text="#0e7490",
    critical="#be123c",
    high="#c2410c",
    medium="#a16207",
    low="#1d4ed8",
    info="#475569",
    success="#047857",
    warning="#b45309",
    danger="#be123c",
    series=("#0891b2", "#7c3aed", "#059669", "#d97706",
            "#db2777", "#2563eb", "#ea580c", "#16a34a"),
)

ACCENTS = {
    "cyan": ("#06b6d4", "#0891b2", "#164e63", "#67e8f9"),
    "amber": ("#f59e0b", "#d97706", "#78350f", "#fcd34d"),
    "violet": ("#8b5cf6", "#7c3aed", "#4c1d95", "#c4b5fd"),
    "emerald": ("#10b981", "#059669", "#064e3b", "#6ee7b7"),
    "rose": ("#f43f5e", "#e11d48", "#881337", "#fda4af"),
}


# --------------------------------------------------------------------------- #
# Spacing and type
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class Spacing:
    xs: int = 4
    sm: int = 8
    md: int = 12
    lg: int = 18
    xl: int = 26
    xxl: int = 36


@dataclass(frozen=True)
class Radius:
    sm: int = 4
    md: int = 8
    lg: int = 12
    pill: int = 999


SPACE = Spacing()
RADIUS = Radius()


@dataclass
class Typography:
    family: str = "Segoe UI"
    mono: str = "Consolas"
    scale: float = 1.0

    def size(self, points: int) -> int:
        return max(7, int(round(points * self.scale)))

    # (family, size, weight)
    def display(self) -> Tuple[str, int, str]:
        return (self.family, self.size(26), "bold")

    def h1(self) -> Tuple[str, int, str]:
        return (self.family, self.size(20), "bold")

    def h2(self) -> Tuple[str, int, str]:
        return (self.family, self.size(15), "bold")

    def h3(self) -> Tuple[str, int, str]:
        return (self.family, self.size(12), "bold")

    def body(self) -> Tuple[str, int]:
        return (self.family, self.size(12))

    def body_bold(self) -> Tuple[str, int, str]:
        return (self.family, self.size(12), "bold")

    def small(self) -> Tuple[str, int]:
        return (self.family, self.size(11))

    def tiny(self) -> Tuple[str, int]:
        return (self.family, self.size(10))

    def metric(self) -> Tuple[str, int, str]:
        return (self.family, self.size(30), "bold")

    def code(self) -> Tuple[str, int]:
        return (self.mono, self.size(11))

    def code_small(self) -> Tuple[str, int]:
        return (self.mono, self.size(10))


# --------------------------------------------------------------------------- #
# Theme facade
# --------------------------------------------------------------------------- #
class Theme:
    """The active palette plus the helpers views use to stay consistent."""

    def __init__(self, mode: str = "dark", accent: str = "cyan",
                 font_family: str = "Segoe UI", font_scale: float = 1.0):
        self.mode = mode if mode in ("dark", "light") else "dark"
        self.accent_name = accent if accent in ACCENTS else "cyan"
        self.type = Typography(family=font_family, scale=font_scale)
        self.space = SPACE
        self.radius = RADIUS
        self.palette = self._build_palette()

    def _build_palette(self) -> Palette:
        base = DARK if self.mode == "dark" else LIGHT
        accent, hover, soft, text = ACCENTS[self.accent_name]
        return Palette(
            **{**base.__dict__,
               "accent": accent, "accent_hover": hover,
               "accent_soft": soft if self.mode == "dark" else base.accent_soft,
               "accent_text": text if self.mode == "dark" else hover}
        )

    # ------------------------------------------------------------ mutation --
    def set_mode(self, mode: str) -> None:
        self.mode = mode if mode in ("dark", "light") else "dark"
        self.palette = self._build_palette()

    def set_accent(self, accent: str) -> None:
        if accent in ACCENTS:
            self.accent_name = accent
            self.palette = self._build_palette()

    def toggle(self) -> str:
        self.set_mode("light" if self.mode == "dark" else "dark")
        return self.mode

    # ------------------------------------------------------------- lookup --
    @property
    def p(self) -> Palette:
        return self.palette

    def severity(self, value) -> str:
        return {
            Severity.CRITICAL: self.p.critical,
            Severity.HIGH: self.p.high,
            Severity.MEDIUM: self.p.medium,
            Severity.LOW: self.p.low,
            Severity.INFO: self.p.info,
        }[Severity.coerce(value)]

    def severity_pair(self, value) -> Tuple[str, str]:
        """(foreground, background) for a severity badge."""
        severity = Severity.coerce(value)
        foreground = self.severity(severity)
        background = _tint(foreground, self.p.surface,
                           0.16 if self.mode == "dark" else 0.86)
        return foreground, background

    def threat_level(self, level) -> str:
        try:
            level = ThreatLevel(str(level))
        except ValueError:
            level = ThreatLevel.GREEN
        return {
            ThreatLevel.GREEN: self.p.success,
            ThreatLevel.BLUE: self.p.low,
            ThreatLevel.YELLOW: self.p.medium,
            ThreatLevel.ORANGE: self.p.high,
            ThreatLevel.RED: self.p.critical,
        }[level]

    def state_color(self, state) -> str:
        return {
            str(ServiceState.RUNNING): self.p.success,
            str(ServiceState.STARTING): self.p.medium,
            str(ServiceState.PAUSED): self.p.medium,
            str(ServiceState.STOPPING): self.p.medium,
            str(ServiceState.STOPPED): self.p.text_faint,
            str(ServiceState.ERROR): self.p.critical,
            str(ServiceState.UNAVAILABLE): self.p.text_faint,
        }.get(str(state), self.p.text_faint)

    def series_color(self, index: int) -> str:
        return self.p.series[index % len(self.p.series)]

    def ctk_mode(self) -> str:
        return "dark" if self.mode == "dark" else "light"


def _tint(color: str, background: str, amount: float) -> str:
    """Blend ``color`` toward ``background`` by ``amount`` (0..1)."""
    def to_rgb(value: str) -> Tuple[int, int, int]:
        value = value.lstrip("#")
        return tuple(int(value[i:i + 2], 16) for i in (0, 2, 4))  # type: ignore

    fr, fg, fb = to_rgb(color)
    br, bg_, bb = to_rgb(background)
    mix = lambda f, b: int(round(f * (1 - amount) + b * amount))
    return f"#{mix(fr, br):02x}{mix(fg, bg_):02x}{mix(fb, bb):02x}"


# --------------------------------------------------------------------------- #
# Iconography -- unicode glyphs so no image assets are needed
# --------------------------------------------------------------------------- #
ICONS: Dict[str, str] = {
    "dashboard": "◈",
    "scan": "◎",
    "traffic": "≋",
    "ids": "⚡",
    "threats": "⚠",
    "mitigation": "✦",
    "hosts": "▦",
    "topology": "⬡",
    "logs": "≣",
    "reports": "▤",
    "users": "◉",
    "settings": "⚙",
    "help": "?",
    "about": "ⓘ",
    "profile": "●",
    "search": "⌕",
    "refresh": "⟳",
    "play": "▶",
    "stop": "■",
    "pause": "❚❚",
    "export": "⤓",
    "filter": "▽",
    "close": "✕",
    "check": "✓",
    "chevron": "›",
    "shield": "⛨",
    "alert": "⚠",
    "bell": "🔔",
    "activity": "≋",
    "server": "▦",
    "bug": "⌗",
    "clock": "◷",
    "lock": "🔒",
    "arrow_up": "▲",
    "arrow_down": "▼",
    "dot": "●",
}


def icon(name: str) -> str:
    return ICONS.get(name, "•")


#: The navigation structure. ``permission`` gates visibility per role.
NAV_ITEMS = [
    ("dashboard", "Dashboard", "dashboard", None, "OPERATIONS"),
    ("vulnerability", "Vulnerability Scan", "scan", "scan.view", "OPERATIONS"),
    ("traffic", "Live Traffic", "traffic", "capture.view", "OPERATIONS"),
    ("ids", "Intrusion Detection", "ids", "alert.view", "OPERATIONS"),
    ("threats", "Threat Analysis", "threats", "threat.view", "ANALYSIS"),
    ("mitigation", "Mitigation Library", "mitigation", "mitigation.view", "ANALYSIS"),
    ("hosts", "Host Inventory", "hosts", "scan.view", "ANALYSIS"),
    ("topology", "Network Map", "topology", "capture.view", "ANALYSIS"),
    ("reports", "Reports", "reports", "report.view", "RECORDS"),
    ("logs", "Logs & Audit", "logs", "log.view", "RECORDS"),
    ("users", "User Management", "users", "user.manage", "ADMINISTRATION"),
    ("settings", "Settings", "settings", None, "ADMINISTRATION"),
    ("help", "Help", "help", None, "ADMINISTRATION"),
    ("about", "About", "about", None, "ADMINISTRATION"),
]

_theme: Theme | None = None


def get_theme() -> Theme:
    global _theme
    if _theme is None:
        _theme = Theme()
    return _theme


def set_theme(theme: Theme) -> Theme:
    global _theme
    _theme = theme
    return _theme


def init_theme(cfg) -> Theme:
    """Build the theme from configuration and apply it to CustomTkinter."""
    theme = Theme(mode=cfg.ui.theme, accent=cfg.ui.accent,
                  font_family=cfg.ui.font_family, font_scale=cfg.ui.font_scale)
    set_theme(theme)
    try:
        import customtkinter as ctk

        ctk.set_appearance_mode(theme.ctk_mode())
        ctk.set_default_color_theme("dark-blue")
    except Exception:
        pass
    return theme
