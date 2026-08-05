"""Modal dialogs: confirmation, forms, detail panes, notifications."""
from __future__ import annotations

import logging
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

import customtkinter as ctk

from ..core.constants import Severity
from ..utils.formatters import fmt_ts, human_ago, truncate
from .theme import Theme, get_theme, icon
from .widgets import KeyValueList, SeverityBadge

log = logging.getLogger(__name__)


class BaseDialog(ctk.CTkToplevel):
    """Shared modal plumbing: centring, grab, escape-to-close."""

    def __init__(self, master, title: str, *, width: int = 560, height: int = 420,
                 theme: Optional[Theme] = None, resizable: bool = False):
        super().__init__(master)
        self.theme = theme or get_theme()
        palette = self.theme.p

        self.title(title)
        self.configure(fg_color=palette.bg)
        self.resizable(resizable, resizable)
        self._centre(master, width, height)

        self.body = ctk.CTkFrame(self, fg_color="transparent")
        self.body.pack(fill="both", expand=True, padx=22, pady=(20, 12))

        self.footer = ctk.CTkFrame(self, fg_color="transparent")
        self.footer.pack(fill="x", padx=22, pady=(0, 18))

        self.bind("<Escape>", lambda _e: self.close())
        self.transient(master)
        self.after(80, self._grab)

    def _grab(self) -> None:
        try:
            self.grab_set()
            self.lift()
            self.focus_force()
        except Exception:
            pass

    def _centre(self, master, width: int, height: int) -> None:
        try:
            master.update_idletasks()
            x = master.winfo_rootx() + (master.winfo_width() - width) // 2
            y = master.winfo_rooty() + (master.winfo_height() - height) // 3
        except Exception:
            x = y = 200
        self.geometry(f"{width}x{height}+{max(0, x)}+{max(0, y)}")

    def add_button(self, text: str, command: Callable, *,
                   primary: bool = False, danger: bool = False,
                   side: str = "right") -> ctk.CTkButton:
        palette = self.theme.p
        if danger:
            fg, hover, fgtext = palette.critical, palette.high, palette.text_inverse
        elif primary:
            fg, hover, fgtext = palette.accent, palette.accent_hover, palette.text_inverse
        else:
            fg, hover, fgtext = palette.surface_alt, palette.surface_hover, palette.text

        button = ctk.CTkButton(
            self.footer, text=text, command=command, height=34, width=110,
            font=self.theme.type.small(), fg_color=fg, hover_color=hover,
            text_color=fgtext, corner_radius=self.theme.radius.md,
            border_width=0 if (primary or danger) else 1,
            border_color=palette.border)
        button.pack(side=side, padx=(8, 0))
        return button

    def close(self) -> None:
        try:
            self.grab_release()
        except Exception:
            pass
        self.destroy()


class ConfirmDialog(BaseDialog):
    """Yes/no confirmation. Destructive actions get a red confirm button."""

    def __init__(self, master, title: str, message: str,
                 on_result: Callable[[bool], None], *,
                 confirm_text: str = "Confirm", cancel_text: str = "Cancel",
                 danger: bool = False, theme: Optional[Theme] = None):
        height = 200 + min(160, message.count("\n") * 18)
        super().__init__(master, title, width=520, height=height, theme=theme)
        self.on_result = on_result
        palette = self.theme.p

        row = ctk.CTkFrame(self.body, fg_color="transparent")
        row.pack(fill="both", expand=True)
        ctk.CTkLabel(row, text=icon("alert" if danger else "about"),
                     font=(self.theme.type.family, 24),
                     text_color=palette.critical if danger else palette.accent
                     ).pack(side="left", anchor="n", padx=(0, 14))
        ctk.CTkLabel(row, text=message, font=self.theme.type.body(),
                     text_color=palette.text, wraplength=400, justify="left",
                     anchor="w").pack(side="left", fill="both", expand=True)

        self.add_button(confirm_text, lambda: self._finish(True),
                        primary=not danger, danger=danger)
        self.add_button(cancel_text, lambda: self._finish(False))

    def _finish(self, result: bool) -> None:
        self.close()
        try:
            self.on_result(result)
        except Exception:
            log.exception("Confirmation callback failed")


class FormDialog(BaseDialog):
    """A generic field-driven form.

    Fields are ``(key, label, kind, options)`` where kind is one of
    ``text``, ``password``, ``choice``, ``check``, ``number`` or ``multiline``.
    """

    def __init__(self, master, title: str, fields: Sequence[Tuple],
                 on_submit: Callable[[Dict[str, Any]], None], *,
                 values: Optional[Dict[str, Any]] = None,
                 submit_text: str = "Save", description: str = "",
                 theme: Optional[Theme] = None, width: int = 560):
        height = 190 + len(fields) * 66 + (34 if description else 0)
        super().__init__(master, title, width=width,
                         height=min(760, height), theme=theme, resizable=True)
        self.on_submit = on_submit
        self.fields = list(fields)
        self.widgets: Dict[str, Any] = {}
        values = values or {}
        palette = self.theme.p

        if description:
            ctk.CTkLabel(self.body, text=description,
                         font=self.theme.type.small(),
                         text_color=palette.text_muted, wraplength=width - 60,
                         justify="left", anchor="w").pack(anchor="w",
                                                          pady=(0, 12))

        scroll = ctk.CTkScrollableFrame(
            self.body, fg_color="transparent",
            scrollbar_button_color=palette.border_strong)
        scroll.pack(fill="both", expand=True)

        for key, label, kind, options in self.fields:
            self._build_field(scroll, key, label, kind, options,
                              values.get(key))

        self.error = ctk.CTkLabel(self.body, text="",
                                  font=self.theme.type.small(),
                                  text_color=palette.critical, wraplength=width - 60,
                                  justify="left", anchor="w")
        self.error.pack(fill="x", pady=(8, 0))

        self.add_button(submit_text, self.submit, primary=True)
        self.add_button("Cancel", self.close)

    def _build_field(self, master, key: str, label: str, kind: str,
                     options: Any, value: Any) -> None:
        palette = self.theme.p
        ctk.CTkLabel(master, text=label, font=self.theme.type.tiny(),
                     text_color=palette.text_faint, anchor="w").pack(
            anchor="w", pady=(10, 3), fill="x")

        if kind == "choice":
            variable = ctk.StringVar(
                value=str(value) if value is not None else
                (options[0] if options else ""))
            widget = ctk.CTkOptionMenu(
                master, values=[str(o) for o in options], variable=variable,
                height=34, font=self.theme.type.small(),
                fg_color=palette.surface, button_color=palette.surface_alt,
                button_hover_color=palette.surface_hover,
                text_color=palette.text, dropdown_fg_color=palette.elevated,
                dropdown_text_color=palette.text,
                dropdown_hover_color=palette.surface_hover,
                corner_radius=self.theme.radius.md)
            widget.pack(fill="x")
            self.widgets[key] = variable
        elif kind == "check":
            variable = ctk.BooleanVar(value=bool(value))
            ctk.CTkCheckBox(
                master, text=str(options or "Enabled"), variable=variable,
                font=self.theme.type.small(), text_color=palette.text,
                checkbox_width=17, checkbox_height=17, corner_radius=3,
                fg_color=palette.accent, hover_color=palette.accent_hover,
                border_color=palette.border_strong).pack(anchor="w")
            self.widgets[key] = variable
        elif kind == "multiline":
            widget = ctk.CTkTextbox(
                master, height=int(options or 90), font=self.theme.type.small(),
                fg_color=palette.surface, border_color=palette.border,
                border_width=1, text_color=palette.text,
                corner_radius=self.theme.radius.md, wrap="word")
            widget.pack(fill="x")
            if value:
                widget.insert("1.0", str(value))
            self.widgets[key] = widget
        else:
            widget = ctk.CTkEntry(
                master, height=34, font=self.theme.type.small(),
                fg_color=palette.surface, border_color=palette.border,
                text_color=palette.text, corner_radius=self.theme.radius.md,
                placeholder_text=str(options or ""),
                show="•" if kind == "password" else "")
            widget.pack(fill="x")
            if value is not None:
                widget.insert(0, str(value))
            self.widgets[key] = widget

    def values(self) -> Dict[str, Any]:
        data: Dict[str, Any] = {}
        for key, _label, kind, _options in self.fields:
            widget = self.widgets[key]
            if kind in ("choice", "check"):
                data[key] = widget.get()
            elif kind == "multiline":
                data[key] = widget.get("1.0", "end").strip()
            elif kind == "number":
                raw = widget.get().strip()
                try:
                    data[key] = int(raw) if raw else 0
                except ValueError:
                    try:
                        data[key] = float(raw)
                    except ValueError:
                        data[key] = raw
            else:
                data[key] = widget.get().strip()
        return data

    def submit(self) -> None:
        try:
            self.on_submit(self.values())
        except Exception as exc:
            message = getattr(exc, "user_message", None)
            self.error.configure(text=message() if callable(message) else str(exc))
            return
        self.close()

    def show_error(self, message: str) -> None:
        self.error.configure(text=message)


class DetailDialog(BaseDialog):
    """Read-only detail pane with optional sections and action buttons."""

    def __init__(self, master, title: str, *,
                 properties: Optional[Sequence[Tuple]] = None,
                 sections: Optional[Sequence[Tuple[str, str]]] = None,
                 severity: Any = None, actions: Optional[Sequence[Tuple]] = None,
                 theme: Optional[Theme] = None, width: int = 720,
                 height: int = 620):
        super().__init__(master, title, width=width, height=height, theme=theme,
                         resizable=True)
        palette = self.theme.p

        header = ctk.CTkFrame(self.body, fg_color="transparent")
        header.pack(fill="x", pady=(0, 12))
        ctk.CTkLabel(header, text=title, font=self.theme.type.h2(),
                     text_color=palette.text, anchor="w",
                     wraplength=width - 160, justify="left").pack(
            side="left", fill="x", expand=True)
        if severity is not None:
            SeverityBadge(header, severity, theme=self.theme).pack(side="right")

        scroll = ctk.CTkScrollableFrame(
            self.body, fg_color="transparent",
            scrollbar_button_color=palette.border_strong)
        scroll.pack(fill="both", expand=True)

        if properties:
            KeyValueList(scroll, properties, theme=self.theme,
                         key_width=170).pack(fill="x", pady=(0, 14))

        for heading, content in (sections or []):
            if not content:
                continue
            ctk.CTkLabel(scroll, text=heading, font=self.theme.type.h3(),
                         text_color=palette.accent_text, anchor="w").pack(
                anchor="w", pady=(12, 4), fill="x")
            frame = ctk.CTkFrame(scroll, fg_color=palette.surface,
                                 corner_radius=self.theme.radius.md)
            frame.pack(fill="x")
            mono = heading.lower().startswith(("reference command", "firewall"))
            ctk.CTkLabel(
                frame, text=str(content),
                font=self.theme.type.code_small() if mono else self.theme.type.small(),
                text_color=palette.text if not mono else palette.accent_text,
                anchor="w", justify="left",
                wraplength=width - 90).pack(anchor="w", padx=14, pady=11,
                                            fill="x")

        for label, command in (actions or []):
            self.add_button(label, lambda c=command: self._run(c))
        self.add_button("Close", self.close, primary=True)

    def _run(self, command: Callable) -> None:
        try:
            command()
        except Exception:
            log.exception("Detail action failed")
        self.close()


class NotificationDialog(BaseDialog):
    """The notification centre."""

    def __init__(self, master, platform, *, theme: Optional[Theme] = None):
        super().__init__(master, "Notifications", width=560, height=560,
                         theme=theme, resizable=True)
        self.platform = platform
        palette = self.theme.p

        self.scroll = ctk.CTkScrollableFrame(
            self.body, fg_color="transparent",
            scrollbar_button_color=palette.border_strong)
        self.scroll.pack(fill="both", expand=True)
        self._load()

        self.add_button("Mark all read", self._mark_all)
        self.add_button("Close", self.close, primary=True)

    def _load(self) -> None:
        for child in self.scroll.winfo_children():
            child.destroy()
        palette = self.theme.p

        notifications = self.platform.notifications.recent(limit=60)
        if not notifications:
            ctk.CTkLabel(self.scroll, text="No notifications.",
                         font=self.theme.type.small(),
                         text_color=palette.text_faint).pack(pady=30)
            return

        for note in notifications:
            row = ctk.CTkFrame(
                self.scroll,
                fg_color=palette.surface if not note.is_read else "transparent",
                corner_radius=self.theme.radius.md)
            row.pack(fill="x", pady=3)

            ctk.CTkFrame(row, fg_color=self.theme.severity(note.level), width=3,
                         corner_radius=2).pack(side="left", fill="y",
                                               padx=(0, 10), pady=8)
            text = ctk.CTkFrame(row, fg_color="transparent")
            text.pack(side="left", fill="both", expand=True, pady=9, padx=(0, 10))
            ctk.CTkLabel(text, text=note.title, font=self.theme.type.body_bold(),
                         text_color=palette.text, anchor="w", justify="left",
                         wraplength=420).pack(anchor="w", fill="x")
            if note.body:
                ctk.CTkLabel(text, text=note.body, font=self.theme.type.small(),
                             text_color=palette.text_muted, anchor="w",
                             justify="left", wraplength=420).pack(anchor="w",
                                                                  fill="x")
            ctk.CTkLabel(text, text=human_ago(note.created_at),
                         font=self.theme.type.tiny(),
                         text_color=palette.text_faint, anchor="w").pack(
                anchor="w")

            if note.link_view:
                ctk.CTkButton(
                    row, text=icon("chevron"), width=28, height=28,
                    font=(self.theme.type.family, 14),
                    fg_color="transparent", hover_color=palette.surface_hover,
                    text_color=palette.text_muted,
                    command=lambda n=note: self._open(n)).pack(side="right",
                                                               padx=(0, 8))

    def _open(self, note) -> None:
        self.platform.notifications.mark_read(note.id)
        self.close()
        try:
            if note.link_view == "threats" and note.link_id:
                self.master.open_threat(int(note.link_id))
            else:
                self.master.show_view(note.link_view)
        except Exception:
            log.debug("Notification navigation failed", exc_info=True)

    def _mark_all(self) -> None:
        self.platform.notifications.mark_all_read()
        self._load()


class TextViewerDialog(BaseDialog):
    """Scrollable read-only text -- raw alerts, evidence JSON, log details."""

    def __init__(self, master, title: str, content: str, *,
                 theme: Optional[Theme] = None, monospace: bool = True,
                 width: int = 760, height: int = 560):
        super().__init__(master, title, width=width, height=height, theme=theme,
                         resizable=True)
        palette = self.theme.p

        box = ctk.CTkTextbox(
            self.body,
            font=self.theme.type.code() if monospace else self.theme.type.small(),
            fg_color=palette.surface, border_color=palette.border,
            border_width=1, text_color=palette.text,
            corner_radius=self.theme.radius.md, wrap="word")
        box.pack(fill="both", expand=True)
        box.insert("1.0", content or "(empty)")
        box.configure(state="disabled")
        self._box = box

        self.add_button("Copy", self._copy)
        self.add_button("Close", self.close, primary=True)

    def _copy(self) -> None:
        try:
            self.clipboard_clear()
            self.clipboard_append(self._box.get("1.0", "end"))
        except Exception:
            pass
