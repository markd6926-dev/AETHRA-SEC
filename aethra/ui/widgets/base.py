"""Reusable widgets: cards, badges, headers, banners, empty states.

Everything here is composed from CustomTkinter primitives so the whole console
shares one visual language, and so a change to the theme propagates without
touching a single view.
"""
from __future__ import annotations

import logging
from typing import Any, Callable, Dict, List, Optional, Sequence

import customtkinter as ctk

from ...core.constants import Severity
from ...utils.formatters import human_ago, truncate
from ..theme import Theme, get_theme, icon

log = logging.getLogger(__name__)


class Card(ctk.CTkFrame):
    """A titled surface. The basic building block of every view."""

    def __init__(self, master, title: str = "", subtitle: str = "", *,
                 theme: Optional[Theme] = None, padding: int = 14,
                 actions: Optional[Sequence[tuple]] = None, **kwargs):
        self.theme = theme or get_theme()
        palette = self.theme.p
        kwargs.setdefault("fg_color", palette.surface)
        kwargs.setdefault("corner_radius", self.theme.radius.lg)
        kwargs.setdefault("border_width", 1)
        kwargs.setdefault("border_color", palette.border)
        super().__init__(master, **kwargs)

        self.body = self
        self._padding = padding

        if title or actions:
            header = ctk.CTkFrame(self, fg_color="transparent")
            header.pack(fill="x", padx=padding, pady=(padding, 0))

            labels = ctk.CTkFrame(header, fg_color="transparent")
            labels.pack(side="left", fill="x", expand=True)
            if title:
                ctk.CTkLabel(labels, text=title, font=self.theme.type.h3(),
                             text_color=palette.text, anchor="w").pack(
                    anchor="w")
            if subtitle:
                ctk.CTkLabel(labels, text=subtitle, font=self.theme.type.tiny(),
                             text_color=palette.text_faint, anchor="w").pack(
                    anchor="w", pady=(1, 0))

            if actions:
                bar = ctk.CTkFrame(header, fg_color="transparent")
                bar.pack(side="right")
                for label, command in actions:
                    ctk.CTkButton(
                        bar, text=label, command=command, width=0, height=26,
                        font=self.theme.type.tiny(),
                        fg_color=palette.surface_alt,
                        hover_color=palette.surface_hover,
                        text_color=palette.text_muted,
                        corner_radius=self.theme.radius.sm,
                    ).pack(side="left", padx=(6, 0))

            self.body = ctk.CTkFrame(self, fg_color="transparent")
            self.body.pack(fill="both", expand=True, padx=padding,
                           pady=(10, padding))

    def clear_body(self) -> None:
        for child in self.body.winfo_children():
            child.destroy()


class StatusCard(ctk.CTkFrame):
    """A headline metric tile for the top of the dashboard."""

    def __init__(self, master, label: str, value: str = "-", *,
                 detail: str = "", severity: Any = Severity.INFO,
                 icon_name: str = "dot", theme: Optional[Theme] = None,
                 on_click: Optional[Callable] = None, **kwargs):
        self.theme = theme or get_theme()
        palette = self.theme.p
        kwargs.setdefault("fg_color", palette.surface)
        kwargs.setdefault("corner_radius", self.theme.radius.lg)
        kwargs.setdefault("border_width", 1)
        kwargs.setdefault("border_color", palette.border)
        kwargs.setdefault("height", 108)
        super().__init__(master, **kwargs)
        self.pack_propagate(False)
        self._on_click = on_click

        accent = self.theme.severity(severity)

        # A coloured rail rather than a coloured card: severity stays legible
        # without the whole tile shouting.
        self._rail = ctk.CTkFrame(self, fg_color=accent, width=4,
                                  corner_radius=2)
        self._rail.pack(side="left", fill="y", padx=(10, 0), pady=12)

        content = ctk.CTkFrame(self, fg_color="transparent")
        content.pack(side="left", fill="both", expand=True, padx=12, pady=12)

        top = ctk.CTkFrame(content, fg_color="transparent")
        top.pack(fill="x")
        ctk.CTkLabel(top, text=label.upper(), font=self.theme.type.tiny(),
                     text_color=palette.text_faint, anchor="w").pack(side="left")
        self._icon = ctk.CTkLabel(top, text=icon(icon_name),
                                  font=(self.theme.type.family, 13),
                                  text_color=accent)
        self._icon.pack(side="right")

        self._value = ctk.CTkLabel(
            content, text=str(value),
            font=(self.theme.type.family, self.theme.type.size(24), "bold"),
            text_color=palette.text, anchor="w")
        self._value.pack(anchor="w", pady=(4, 0))

        self._detail = ctk.CTkLabel(content, text=detail,
                                    font=self.theme.type.tiny(),
                                    text_color=palette.text_muted, anchor="w")
        self._detail.pack(anchor="w")

        if on_click:
            for widget in (self, content, self._value, self._detail):
                widget.bind("<Button-1>", lambda _e: on_click())
                widget.configure(cursor="hand2")

    def update_values(self, value: str = None, detail: str = None,
                      severity: Any = None) -> None:
        if value is not None:
            self._value.configure(text=str(value))
        if detail is not None:
            self._detail.configure(text=str(detail))
        if severity is not None:
            color = self.theme.severity(severity)
            self._rail.configure(fg_color=color)
            self._icon.configure(text_color=color)


class SeverityBadge(ctk.CTkLabel):
    """Severity pill. Always carries the word, never colour alone."""

    def __init__(self, master, severity: Any, *, theme: Optional[Theme] = None,
                 compact: bool = False, **kwargs):
        self.theme = theme or get_theme()
        level = Severity.coerce(severity)
        foreground, background = self.theme.severity_pair(level)
        text = str(level) if not compact else str(level)[:4]
        kwargs.setdefault("font", self.theme.type.tiny())
        super().__init__(master, text=f" {text} ", text_color=foreground,
                         fg_color=background,
                         corner_radius=self.theme.radius.sm, **kwargs)


class StatusDot(ctk.CTkFrame):
    """A coloured dot with a text state, used for subsystem indicators."""

    def __init__(self, master, label: str, state: str = "STOPPED", *,
                 theme: Optional[Theme] = None, detail: str = "", **kwargs):
        self.theme = theme or get_theme()
        palette = self.theme.p
        kwargs.setdefault("fg_color", "transparent")
        super().__init__(master, **kwargs)

        self._dot = ctk.CTkLabel(self, text="●",
                                 font=(self.theme.type.family, 12),
                                 text_color=self.theme.state_color(state),
                                 width=14)
        self._dot.pack(side="left")
        ctk.CTkLabel(self, text=label, font=self.theme.type.small(),
                     text_color=palette.text_muted, anchor="w").pack(
            side="left", padx=(2, 6))
        self._state = ctk.CTkLabel(self, text=state.title(),
                                   font=self.theme.type.tiny(),
                                   text_color=palette.text_faint, anchor="e")
        self._state.pack(side="right")
        self._detail = detail

    def update_state(self, state: str, detail: str = "") -> None:
        self._dot.configure(text_color=self.theme.state_color(state))
        self._state.configure(text=(detail or state).title())


class SectionHeader(ctk.CTkFrame):
    """Page title, description and an action bar."""

    def __init__(self, master, title: str, description: str = "", *,
                 theme: Optional[Theme] = None, **kwargs):
        self.theme = theme or get_theme()
        palette = self.theme.p
        kwargs.setdefault("fg_color", "transparent")
        super().__init__(master, **kwargs)

        text_block = ctk.CTkFrame(self, fg_color="transparent")
        text_block.pack(side="left", fill="x", expand=True)
        ctk.CTkLabel(text_block, text=title, font=self.theme.type.h1(),
                     text_color=palette.text, anchor="w").pack(anchor="w")
        if description:
            ctk.CTkLabel(text_block, text=description,
                         font=self.theme.type.small(),
                         text_color=palette.text_muted, anchor="w",
                         justify="left").pack(anchor="w", pady=(2, 0))

        self.actions = ctk.CTkFrame(self, fg_color="transparent")
        self.actions.pack(side="right")

    def add_button(self, text: str, command: Callable, *,
                   primary: bool = False, width: int = 0,
                   icon_name: str = "") -> ctk.CTkButton:
        palette = self.theme.p
        label = f"{icon(icon_name)}  {text}" if icon_name else text
        button = ctk.CTkButton(
            self.actions, text=label, command=command, height=32,
            width=width or 0, font=self.theme.type.small(),
            corner_radius=self.theme.radius.md,
            fg_color=palette.accent if primary else palette.surface_alt,
            hover_color=palette.accent_hover if primary else palette.surface_hover,
            text_color=palette.text_inverse if primary else palette.text,
            border_width=0 if primary else 1,
            border_color=palette.border)
        button.pack(side="left", padx=(8, 0))
        return button


class Banner(ctk.CTkFrame):
    """An inline message strip -- warnings, simulation notices, errors."""

    def __init__(self, master, message: str, *, severity: Any = Severity.INFO,
                 theme: Optional[Theme] = None,
                 on_dismiss: Optional[Callable] = None,
                 action: Optional[tuple] = None, **kwargs):
        self.theme = theme or get_theme()
        palette = self.theme.p
        foreground, background = self.theme.severity_pair(severity)
        kwargs.setdefault("fg_color", background)
        kwargs.setdefault("corner_radius", self.theme.radius.md)
        super().__init__(master, **kwargs)

        ctk.CTkLabel(self, text=icon("alert"),
                     font=(self.theme.type.family, 13),
                     text_color=foreground).pack(side="left", padx=(12, 8),
                                                 pady=10)
        ctk.CTkLabel(self, text=message, font=self.theme.type.small(),
                     text_color=palette.text, anchor="w", justify="left",
                     wraplength=900).pack(side="left", fill="x", expand=True,
                                          pady=10)
        if action:
            label, command = action
            ctk.CTkButton(self, text=label, command=command, height=26, width=0,
                          font=self.theme.type.tiny(),
                          fg_color="transparent", hover_color=palette.surface_hover,
                          text_color=foreground, border_width=1,
                          border_color=foreground).pack(side="right", padx=(0, 8))
        if on_dismiss:
            ctk.CTkButton(self, text=icon("close"), command=on_dismiss,
                          width=26, height=26, font=self.theme.type.tiny(),
                          fg_color="transparent",
                          hover_color=palette.surface_hover,
                          text_color=palette.text_muted).pack(side="right",
                                                              padx=(0, 8))


class EmptyState(ctk.CTkFrame):
    """Shown instead of a blank table, explaining what to do next."""

    def __init__(self, master, title: str, message: str = "", *,
                 icon_name: str = "search", theme: Optional[Theme] = None,
                 action: Optional[tuple] = None, **kwargs):
        self.theme = theme or get_theme()
        palette = self.theme.p
        kwargs.setdefault("fg_color", "transparent")
        super().__init__(master, **kwargs)

        inner = ctk.CTkFrame(self, fg_color="transparent")
        inner.pack(expand=True, pady=40)
        ctk.CTkLabel(inner, text=icon(icon_name),
                     font=(self.theme.type.family, 34),
                     text_color=palette.text_faint).pack()
        ctk.CTkLabel(inner, text=title, font=self.theme.type.h3(),
                     text_color=palette.text_muted).pack(pady=(10, 2))
        if message:
            ctk.CTkLabel(inner, text=message, font=self.theme.type.small(),
                         text_color=palette.text_faint, wraplength=460,
                         justify="center").pack()
        if action:
            label, command = action
            ctk.CTkButton(inner, text=label, command=command, height=32,
                          font=self.theme.type.small(),
                          fg_color=palette.accent,
                          hover_color=palette.accent_hover,
                          text_color=palette.text_inverse,
                          corner_radius=self.theme.radius.md).pack(pady=(14, 0))


class KeyValueList(ctk.CTkFrame):
    """A two-column property list for detail panels."""

    def __init__(self, master, items: Optional[Sequence[tuple]] = None, *,
                 theme: Optional[Theme] = None, key_width: int = 150, **kwargs):
        self.theme = theme or get_theme()
        kwargs.setdefault("fg_color", "transparent")
        super().__init__(master, **kwargs)
        self.key_width = key_width
        if items:
            self.set_items(items)

    def set_items(self, items: Sequence[tuple]) -> None:
        for child in self.winfo_children():
            child.destroy()
        palette = self.theme.p
        for key, value in items:
            row = ctk.CTkFrame(self, fg_color="transparent")
            row.pack(fill="x", pady=2)
            ctk.CTkLabel(row, text=str(key), font=self.theme.type.small(),
                         text_color=palette.text_faint, anchor="w",
                         width=self.key_width).pack(side="left")
            ctk.CTkLabel(row, text=str(value) if value not in (None, "") else "-",
                         font=self.theme.type.small(),
                         text_color=palette.text, anchor="w", justify="left",
                         wraplength=520).pack(side="left", fill="x", expand=True)


class SearchBar(ctk.CTkFrame):
    """A search box plus optional dropdown filters and action buttons."""

    def __init__(self, master, on_search: Callable[[Dict[str, Any]], None], *,
                 placeholder: str = "Search...",
                 filters: Optional[Sequence[tuple]] = None,
                 theme: Optional[Theme] = None, **kwargs):
        self.theme = theme or get_theme()
        palette = self.theme.p
        kwargs.setdefault("fg_color", "transparent")
        super().__init__(master, **kwargs)

        self.on_search = on_search
        self.filter_vars: Dict[str, ctk.StringVar] = {}

        self.entry = ctk.CTkEntry(
            self, placeholder_text=placeholder, height=32, width=260,
            font=self.theme.type.small(), fg_color=palette.surface_alt,
            border_color=palette.border, text_color=palette.text,
            corner_radius=self.theme.radius.md)
        self.entry.pack(side="left")
        self.entry.bind("<Return>", lambda _e: self.trigger())

        for name, label, values in (filters or []):
            ctk.CTkLabel(self, text=label, font=self.theme.type.tiny(),
                         text_color=palette.text_faint).pack(side="left",
                                                             padx=(12, 4))
            variable = ctk.StringVar(value=values[0] if values else "")
            self.filter_vars[name] = variable
            ctk.CTkOptionMenu(
                self, values=list(values), variable=variable, width=130,
                height=32, font=self.theme.type.small(),
                fg_color=palette.surface_alt, button_color=palette.surface_alt,
                button_hover_color=palette.surface_hover,
                text_color=palette.text, dropdown_fg_color=palette.elevated,
                dropdown_text_color=palette.text,
                dropdown_hover_color=palette.surface_hover,
                corner_radius=self.theme.radius.md,
                command=lambda _v: self.trigger()).pack(side="left")

        ctk.CTkButton(self, text=f"{icon('search')} Search", command=self.trigger,
                      width=0, height=32, font=self.theme.type.small(),
                      fg_color=palette.accent, hover_color=palette.accent_hover,
                      text_color=palette.text_inverse,
                      corner_radius=self.theme.radius.md).pack(side="left",
                                                               padx=(12, 0))
        ctk.CTkButton(self, text="Clear", command=self.clear, width=0, height=32,
                      font=self.theme.type.small(), fg_color=palette.surface_alt,
                      hover_color=palette.surface_hover,
                      text_color=palette.text_muted, border_width=1,
                      border_color=palette.border,
                      corner_radius=self.theme.radius.md).pack(side="left",
                                                               padx=(8, 0))

    def values(self) -> Dict[str, Any]:
        data: Dict[str, Any] = {"text": self.entry.get().strip()}
        for name, variable in self.filter_vars.items():
            value = variable.get()
            data[name] = "" if value in ("All", "Any", "") else value
        return data

    def trigger(self) -> None:
        try:
            self.on_search(self.values())
        except Exception:
            log.exception("Search callback failed")

    def clear(self) -> None:
        self.entry.delete(0, "end")
        for variable in self.filter_vars.values():
            variable.set("All")
        self.trigger()

    def add_button(self, text: str, command: Callable) -> ctk.CTkButton:
        palette = self.theme.p
        button = ctk.CTkButton(
            self, text=text, command=command, width=0, height=32,
            font=self.theme.type.small(), fg_color=palette.surface_alt,
            hover_color=palette.surface_hover, text_color=palette.text,
            border_width=1, border_color=palette.border,
            corner_radius=self.theme.radius.md)
        button.pack(side="left", padx=(8, 0))
        return button


class MeterBar(ctk.CTkFrame):
    """A labelled horizontal meter for CPU, memory, coverage and similar."""

    def __init__(self, master, label: str, value: float = 0.0, *,
                 maximum: float = 100.0, suffix: str = "%",
                 theme: Optional[Theme] = None,
                 warn_at: float = 75.0, critical_at: float = 90.0, **kwargs):
        self.theme = theme or get_theme()
        palette = self.theme.p
        kwargs.setdefault("fg_color", "transparent")
        super().__init__(master, **kwargs)

        self.maximum = maximum
        self.suffix = suffix
        self.warn_at = warn_at
        self.critical_at = critical_at

        header = ctk.CTkFrame(self, fg_color="transparent")
        header.pack(fill="x")
        ctk.CTkLabel(header, text=label, font=self.theme.type.tiny(),
                     text_color=palette.text_muted, anchor="w").pack(side="left")
        self._value_label = ctk.CTkLabel(
            header, text=f"{value:.0f}{suffix}", font=self.theme.type.tiny(),
            text_color=palette.text, anchor="e")
        self._value_label.pack(side="right")

        self._bar = ctk.CTkProgressBar(
            self, height=6, corner_radius=3,
            fg_color=palette.surface_alt,
            progress_color=self._color(value))
        self._bar.pack(fill="x", pady=(4, 0))
        self._bar.set(min(1.0, value / maximum if maximum else 0))

    def _color(self, value: float) -> str:
        if value >= self.critical_at:
            return self.theme.p.critical
        if value >= self.warn_at:
            return self.theme.p.medium
        return self.theme.p.accent

    def set_value(self, value: float, label: Optional[str] = None) -> None:
        fraction = min(1.0, max(0.0, value / self.maximum if self.maximum else 0))
        self._bar.set(fraction)
        self._bar.configure(progress_color=self._color(value))
        self._value_label.configure(
            text=label if label is not None else f"{value:.0f}{self.suffix}")


class ActivityFeed(ctk.CTkScrollableFrame):
    """A scrolling list of recent events."""

    def __init__(self, master, *, theme: Optional[Theme] = None,
                 max_items: int = 40, **kwargs):
        self.theme = theme or get_theme()
        palette = self.theme.p
        kwargs.setdefault("fg_color", "transparent")
        kwargs.setdefault("scrollbar_button_color", palette.border_strong)
        kwargs.setdefault("scrollbar_button_hover_color", palette.text_faint)
        super().__init__(master, **kwargs)
        self.max_items = max_items
        self._rows: List[ctk.CTkFrame] = []

    def set_items(self, items: Sequence[Dict[str, Any]]) -> None:
        for row in self._rows:
            row.destroy()
        self._rows.clear()
        for item in list(items)[: self.max_items]:
            self._add(item)

    def prepend(self, item: Dict[str, Any]) -> None:
        row = self._add(item)
        row.pack_forget()
        row.pack(fill="x", pady=1, before=self._rows[0] if self._rows else None)
        self._rows.insert(0, self._rows.pop())
        while len(self._rows) > self.max_items:
            self._rows.pop().destroy()

    def _add(self, item: Dict[str, Any]) -> ctk.CTkFrame:
        palette = self.theme.p
        severity = Severity.coerce(item.get("severity", Severity.INFO))
        color = self.theme.severity(severity)

        row = ctk.CTkFrame(self, fg_color="transparent")
        row.pack(fill="x", pady=1)

        ctk.CTkLabel(row, text="●", font=(self.theme.type.family, 9),
                     text_color=color, width=14).pack(side="left", anchor="n",
                                                      pady=(3, 0))
        body = ctk.CTkFrame(row, fg_color="transparent")
        body.pack(side="left", fill="x", expand=True)

        ctk.CTkLabel(body, text=truncate(item.get("title", ""), 74),
                     font=self.theme.type.small(), text_color=palette.text,
                     anchor="w", justify="left").pack(anchor="w", fill="x")
        meta = " · ".join(filter(None, [
            item.get("source", ""),
            human_ago(item.get("ts")) if item.get("ts") else "",
            truncate(item.get("detail", ""), 60),
        ]))
        if meta:
            ctk.CTkLabel(body, text=meta, font=self.theme.type.tiny(),
                         text_color=palette.text_faint, anchor="w",
                         justify="left").pack(anchor="w", fill="x")
        self._rows.append(row)
        return row

    def clear(self) -> None:
        for row in self._rows:
            row.destroy()
        self._rows.clear()


class Toast(ctk.CTkFrame):
    """A transient notification in the bottom-right corner."""

    def __init__(self, master, message: str, *, severity: Any = Severity.INFO,
                 theme: Optional[Theme] = None, duration: int = 4200,
                 title: str = "", **kwargs):
        self.theme = theme or get_theme()
        palette = self.theme.p
        foreground = self.theme.severity(severity)
        kwargs.setdefault("fg_color", palette.elevated)
        kwargs.setdefault("corner_radius", self.theme.radius.md)
        kwargs.setdefault("border_width", 1)
        kwargs.setdefault("border_color", palette.border_strong)
        super().__init__(master, **kwargs)

        ctk.CTkFrame(self, fg_color=foreground, width=3,
                     corner_radius=2).pack(side="left", fill="y", padx=(0, 10))
        body = ctk.CTkFrame(self, fg_color="transparent")
        body.pack(side="left", fill="both", expand=True, pady=10, padx=(0, 12))
        if title:
            ctk.CTkLabel(body, text=title, font=self.theme.type.body_bold(),
                         text_color=palette.text, anchor="w").pack(anchor="w")
        ctk.CTkLabel(body, text=message, font=self.theme.type.small(),
                     text_color=palette.text_muted, anchor="w", justify="left",
                     wraplength=300).pack(anchor="w")

        self.place(relx=0.99, rely=0.97, anchor="se")
        self.after(duration, self._dismiss)

    def _dismiss(self) -> None:
        try:
            self.destroy()
        except Exception:
            pass


class LoadingOverlay(ctk.CTkFrame):
    """Covers a view while a long operation runs."""

    def __init__(self, master, message: str = "Working...", *,
                 theme: Optional[Theme] = None, **kwargs):
        self.theme = theme or get_theme()
        palette = self.theme.p
        kwargs.setdefault("fg_color", palette.bg)
        kwargs.setdefault("corner_radius", 0)
        super().__init__(master, **kwargs)

        inner = ctk.CTkFrame(self, fg_color="transparent")
        inner.place(relx=0.5, rely=0.5, anchor="center")
        self._label = ctk.CTkLabel(inner, text=message,
                                   font=self.theme.type.body(),
                                   text_color=palette.text_muted)
        self._label.pack(pady=(0, 10))
        self._bar = ctk.CTkProgressBar(inner, width=240, height=4,
                                       corner_radius=2,
                                       fg_color=palette.surface_alt,
                                       progress_color=palette.accent)
        self._bar.pack()
        self._bar.configure(mode="indeterminate")
        self._bar.start()

    def set_message(self, message: str) -> None:
        self._label.configure(text=message)

    def close(self) -> None:
        try:
            self._bar.stop()
        except Exception:
            pass
        self.destroy()


class TabBar(ctk.CTkFrame):
    """A lightweight horizontal tab strip."""

    def __init__(self, master, tabs: Sequence[str],
                 on_change: Callable[[str], None], *,
                 theme: Optional[Theme] = None, **kwargs):
        self.theme = theme or get_theme()
        palette = self.theme.p
        kwargs.setdefault("fg_color", "transparent")
        super().__init__(master, **kwargs)

        self.on_change = on_change
        self.buttons: Dict[str, ctk.CTkButton] = {}
        self.active = tabs[0] if tabs else ""

        for name in tabs:
            button = ctk.CTkButton(
                self, text=name, height=30, width=0,
                font=self.theme.type.small(),
                corner_radius=self.theme.radius.md,
                fg_color="transparent", hover_color=palette.surface_hover,
                text_color=palette.text_muted,
                command=lambda n=name: self.select(n))
            button.pack(side="left", padx=(0, 4))
            self.buttons[name] = button
        if self.active:
            self.select(self.active, notify=False)

    def select(self, name: str, notify: bool = True) -> None:
        palette = self.theme.p
        self.active = name
        for tab, button in self.buttons.items():
            if tab == name:
                button.configure(fg_color=palette.accent_soft,
                                 text_color=palette.accent_text)
            else:
                button.configure(fg_color="transparent",
                                 text_color=palette.text_muted)
        if notify:
            try:
                self.on_change(name)
            except Exception:
                log.exception("Tab change handler failed")
