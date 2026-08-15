"""Base class for every view.

Views are pure presentation. They read through services (never repositories or
engines), they render on the Tk thread only, and they receive live updates as a
batch of events rather than by polling.
"""
from __future__ import annotations

import logging
import threading
from typing import Any, Callable, Dict, List, Optional, Sequence

import customtkinter as ctk

from ...core.constants import Severity, Topic
from ...core.event_bus import Event
from ...core.exceptions import AethraError, SessionExpired
from ...services.platform import Platform
from ..theme import Theme, get_theme
from ..widgets import Banner, EmptyState, SectionHeader

log = logging.getLogger(__name__)


class BaseView(ctk.CTkFrame):
    """A page in the console."""

    #: shown under the header title
    subtitle: str = ""
    #: receive events even while another view is on screen
    always_listen: bool = False
    #: seconds between automatic refreshes; 0 disables
    auto_refresh: float = 0.0

    def __init__(self, master, window, *, theme: Optional[Theme] = None):
        self.window = window
        self.platform: Platform = window.platform
        self.theme = theme or get_theme()
        palette = self.theme.p
        super().__init__(master, fg_color=palette.bg, corner_radius=0)

        self._refresh_job: Optional[str] = None
        self._first_show = True
        self._banners: List[Banner] = []

        self.container = ctk.CTkFrame(self, fg_color="transparent")
        self.container.pack(fill="both", expand=True, padx=24, pady=(18, 20))

        self.build()

    # --------------------------------------------------------- lifecycle --
    def build(self) -> None:
        """Construct the widget tree. Called once."""

    def refresh(self) -> None:
        """Reload data from the services."""

    def on_show(self) -> None:
        if self._first_show:
            self._first_show = False
        self.refresh()
        self._schedule_refresh()

    def on_hide(self) -> None:
        self._cancel_refresh()

    def handle_events(self, events: Sequence[Event]) -> None:
        """Handle a batch of bus events. Runs on the Tk thread."""

    # ---------------------------------------------------------- refresh --
    def _schedule_refresh(self) -> None:
        self._cancel_refresh()
        if self.auto_refresh > 0:
            self._refresh_job = self.after(
                int(self.auto_refresh * 1000), self._auto_refresh)

    def _auto_refresh(self) -> None:
        if self.winfo_ismapped():
            self.safe(self.refresh)
        self._schedule_refresh()

    def _cancel_refresh(self) -> None:
        if self._refresh_job is not None:
            try:
                self.after_cancel(self._refresh_job)
            except Exception:
                pass
            self._refresh_job = None

    # ----------------------------------------------------------- helpers --
    def header(self, title: str, description: str = "") -> SectionHeader:
        widget = SectionHeader(self.container, title, description,
                               theme=self.theme)
        widget.pack(fill="x", pady=(0, 16))
        return widget

    def banner(self, message: str, severity: Any = Severity.INFO, *,
               action: Optional[tuple] = None,
               dismissible: bool = True) -> Banner:
        widget = Banner(
            self.container, message, severity=severity, theme=self.theme,
            action=action,
            on_dismiss=None)
        if dismissible:
            widget.configure()          # dismiss handler wired below
        widget.pack(fill="x", pady=(0, 12))
        self._banners.append(widget)
        return widget

    def clear_banners(self) -> None:
        for widget in self._banners:
            try:
                widget.destroy()
            except Exception:
                pass
        self._banners.clear()

    def empty(self, master, title: str, message: str = "", *,
              icon_name: str = "search",
              action: Optional[tuple] = None) -> EmptyState:
        return EmptyState(master, title, message, icon_name=icon_name,
                          action=action, theme=self.theme)

    def toast(self, message: str, severity: Any = Severity.INFO,
              title: str = "") -> None:
        self.window.toast(message, severity=severity, title=title)

    def safe(self, fn: Callable, *args, **kwargs) -> Any:
        """Run a service call, converting failures into a visible message."""
        try:
            return fn(*args, **kwargs)
        except SessionExpired:
            self.window.sign_out(expired=True)
        except AethraError as exc:
            self.toast(exc.user_message(), severity=Severity.MEDIUM,
                       title="Action failed")
        except Exception as exc:
            log.exception("View action failed in %s", type(self).__name__)
            self.toast(str(exc), severity=Severity.HIGH,
                       title="Unexpected error")
        return None

    def run_async(self, fn: Callable, on_done: Optional[Callable] = None,
                  *args, **kwargs) -> None:
        """Run a slow call off the Tk thread, resuming on it when finished."""

        def worker() -> None:
            try:
                result = fn(*args, **kwargs)
            except Exception as exc:
                # Bound here on purpose: `except ... as exc` unbinds the name at
                # the end of the block, so a lambda that closes over it raises
                # NameError once Tk finally runs the callback, and the failure
                # is swallowed instead of reported.
                failure = exc
                self.after(0, lambda: self._async_error(failure))
                return
            if on_done is not None:
                self.after(0, lambda: self.safe(on_done, result))

        threading.Thread(target=worker, daemon=True,
                         name=f"aethra-view-{type(self).__name__}").start()

    def _async_error(self, exc: Exception) -> None:
        message = getattr(exc, "user_message", None)
        self.toast(message() if callable(message) else str(exc),
                   severity=Severity.HIGH, title="Operation failed")

    def can(self, permission) -> bool:
        return self.platform.auth.can(permission)

    def grid_columns(self, master, weights: Sequence[int]) -> None:
        for index, weight in enumerate(weights):
            master.grid_columnconfigure(index, weight=weight, uniform="col")

    @staticmethod
    def events_of(events: Sequence[Event], *topics) -> List[Event]:
        wanted = {str(t) for t in topics}
        return [e for e in events if e.topic in wanted]
