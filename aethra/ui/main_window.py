"""The main SOC console window.

Layout::

    ┌────────────┬──────────────────────────────────────────────┐
    │            │  header: view title, quick actions, user     │
    │  sidebar   ├──────────────────────────────────────────────┤
    │  (nav)     │                                              │
    │            │  content: the active view                    │
    │            │                                              │
    ├────────────┴──────────────────────────────────────────────┤
    │  status bar: subsystem state, clock, session timer        │
    └───────────────────────────────────────────────────────────┘

Threading rule, enforced here and nowhere else: engines publish to the event
bus from their own threads; this window owns an :class:`EventQueue` and drains
it on the Tk main loop via ``after``. No engine ever touches a widget.
"""
from __future__ import annotations

import datetime as dt
import logging
import webbrowser
from typing import Any, Callable, Dict, List, Optional

import customtkinter as ctk

from ..core.constants import (
    APP_NAME,
    APP_VERSION,
    Permission,
    ServiceState,
    Severity,
    ThreatLevel,
    Topic,
)
from ..core.event_bus import Event, EventQueue
from ..core.exceptions import AethraError, PermissionDenied, SessionExpired
from ..services.platform import Platform
from ..utils.formatters import human_duration, truncate
from .theme import NAV_ITEMS, Theme, get_theme, icon
from .widgets import Toast

log = logging.getLogger(__name__)

#: Topics the window forwards to views.
UI_TOPICS = [
    Topic.SCAN_STARTED, Topic.SCAN_PROGRESS, Topic.SCAN_HOST_FOUND,
    Topic.SCAN_COMPLETED, Topic.SCAN_FAILED,
    Topic.CAPTURE_STARTED, Topic.CAPTURE_PACKET, Topic.CAPTURE_STATS,
    Topic.CAPTURE_STOPPED,
    Topic.ALERT_RAISED, Topic.IDS_STATE,
    Topic.THREAT_RAISED, Topic.THREAT_UPDATED, Topic.MITIGATION_READY,
    Topic.SERVICE_STATE, Topic.HEALTH_TICK, Topic.NOTIFICATION,
    Topic.REPORT_READY, Topic.DASHBOARD_REFRESH,
]


class MainWindow(ctk.CTk):
    def __init__(self, platform: Platform, *, theme: Optional[Theme] = None):
        super().__init__()
        self.platform = platform
        self.theme = theme or get_theme()
        self.cfg = platform.cfg
        palette = self.theme.p

        self.title(f"{APP_NAME} — Security Operations Console")
        self.configure(fg_color=palette.bg)
        self.minsize(1180, 720)
        self._apply_geometry()
        self.protocol("WM_DELETE_WINDOW", self.on_close)

        #: Set when the console closes because somebody signed out rather than
        #: quit. The launcher reads it to decide whether to show the sign-in
        #: screen again or let the process end.
        self.sign_out_requested = False

        self.views: Dict[str, Any] = {}
        self.nav_buttons: Dict[str, ctk.CTkButton] = {}
        self.active_view: str = ""
        self._status_dots: Dict[str, ctk.CTkLabel] = {}
        self._pending_toasts: List[tuple] = []

        self.queue: EventQueue = platform.bus.queue_for(
            *[str(t) for t in UI_TOPICS], maxsize=8000, name="ui")

        self._build()
        self._register_views()
        self.show_view("dashboard")

        self._pump_events()
        self._tick_clock()
        self._refresh_status()

        for warning in self.platform.startup_warnings:
            self.toast(warning, severity=Severity.MEDIUM, title="Start-up notice")

    # ------------------------------------------------------------ geometry --
    def _apply_geometry(self) -> None:
        width = self.cfg.ui.window_width
        height = self.cfg.ui.window_height
        screen_w, screen_h = self.winfo_screenwidth(), self.winfo_screenheight()
        width = min(width, screen_w - 60)
        height = min(height, screen_h - 90)
        x = max(0, (screen_w - width) // 2)
        y = max(0, (screen_h - height) // 2)
        self.geometry(f"{width}x{height}+{x}+{y}")
        if self.cfg.ui.start_maximized:
            try:
                self.state("zoomed")            # Windows
            except Exception:
                try:
                    self.attributes("-zoomed", True)   # X11
                except Exception:
                    pass

    # -------------------------------------------------------------- layout --
    def _build(self) -> None:
        palette = self.theme.p

        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(1, weight=1)

        self._build_sidebar()
        self._build_header()

        self.content = ctk.CTkFrame(self, fg_color=palette.bg, corner_radius=0)
        self.content.grid(row=1, column=1, sticky="nsew", padx=0, pady=0)
        self.content.grid_columnconfigure(0, weight=1)
        self.content.grid_rowconfigure(0, weight=1)

        self._build_statusbar()

    def _build_sidebar(self) -> None:
        palette = self.theme.p
        sidebar = ctk.CTkFrame(self, width=232, corner_radius=0,
                               fg_color=palette.surface)
        sidebar.grid(row=0, column=0, rowspan=2, sticky="nsw")
        sidebar.grid_propagate(False)

        brand = ctk.CTkFrame(sidebar, fg_color="transparent", height=64)
        brand.pack(fill="x", padx=18, pady=(18, 10))
        ctk.CTkLabel(brand, text=icon("shield"),
                     font=(self.theme.type.family, 22),
                     text_color=palette.accent).pack(side="left")
        titles = ctk.CTkFrame(brand, fg_color="transparent")
        titles.pack(side="left", padx=(9, 0))
        ctk.CTkLabel(titles, text=APP_NAME, font=self.theme.type.h3(),
                     text_color=palette.text, anchor="w").pack(anchor="w")
        ctk.CTkLabel(titles, text="SOC Console", font=self.theme.type.tiny(),
                     text_color=palette.text_faint, anchor="w").pack(anchor="w")

        nav = ctk.CTkScrollableFrame(
            sidebar, fg_color="transparent", width=210,
            scrollbar_button_color=palette.surface,
            scrollbar_button_hover_color=palette.border_strong)
        nav.pack(fill="both", expand=True, padx=(8, 4))

        current_group = ""
        for key, label, glyph, permission, group in NAV_ITEMS:
            if permission and not self.platform.auth.can(permission):
                continue
            if group != current_group:
                current_group = group
                ctk.CTkLabel(nav, text=group, font=self.theme.type.tiny(),
                             text_color=palette.text_faint, anchor="w").pack(
                    anchor="w", padx=12, pady=(14, 4))

            button = ctk.CTkButton(
                nav, text=f"  {icon(glyph)}   {label}", anchor="w", height=36,
                font=self.theme.type.small(),
                corner_radius=self.theme.radius.md,
                fg_color="transparent", hover_color=palette.surface_hover,
                text_color=palette.text_muted,
                command=lambda k=key: self.show_view(k))
            button.pack(fill="x", padx=4, pady=1)
            self.nav_buttons[key] = button

        footer = ctk.CTkFrame(sidebar, fg_color="transparent")
        footer.pack(fill="x", padx=14, pady=12)
        ctk.CTkButton(
            footer, text=f"{icon('close')}  Sign out", height=32, anchor="w",
            font=self.theme.type.small(), fg_color="transparent",
            hover_color=palette.surface_hover, text_color=palette.text_faint,
            corner_radius=self.theme.radius.md,
            command=self.sign_out).pack(fill="x")

    def _build_header(self) -> None:
        palette = self.theme.p
        header = ctk.CTkFrame(self, height=62, corner_radius=0,
                              fg_color=palette.surface)
        header.grid(row=0, column=1, sticky="new")
        header.grid_propagate(False)

        left = ctk.CTkFrame(header, fg_color="transparent")
        left.pack(side="left", fill="y", padx=22)
        self.header_title = ctk.CTkLabel(
            left, text="Dashboard", font=self.theme.type.h2(),
            text_color=palette.text, anchor="w")
        self.header_title.pack(anchor="w", pady=(13, 0))
        self.header_subtitle = ctk.CTkLabel(
            left, text="", font=self.theme.type.tiny(),
            text_color=palette.text_faint, anchor="w")
        self.header_subtitle.pack(anchor="w")

        right = ctk.CTkFrame(header, fg_color="transparent")
        right.pack(side="right", fill="y", padx=18)

        # Threat-level pill: the one number an operator glances at.
        self.threat_pill = ctk.CTkLabel(
            right, text=" NORMAL ", font=self.theme.type.tiny(),
            text_color=palette.success, fg_color=palette.surface_alt,
            corner_radius=self.theme.radius.pill, width=94, height=24)
        self.threat_pill.pack(side="left", padx=(0, 14), pady=19)

        for glyph, tooltip, command in (
            ("refresh", "Refresh", self.refresh_active),
            ("bell", "Notifications", self.show_notifications),
        ):
            ctk.CTkButton(
                right, text=icon(glyph), width=34, height=32,
                font=(self.theme.type.family, 13),
                fg_color=palette.surface_alt, hover_color=palette.surface_hover,
                text_color=palette.text_muted,
                corner_radius=self.theme.radius.md,
                command=command).pack(side="left", padx=3, pady=15)

        self.notification_badge = ctk.CTkLabel(
            right, text="", font=self.theme.type.tiny(),
            text_color=palette.critical, width=0)
        self.notification_badge.pack(side="left", padx=(0, 8))

        user = self.platform.auth.current_user
        profile = ctk.CTkButton(
            right, text=f"  {user.initials}   {truncate(user.display_name, 18)}",
            anchor="w", height=34, width=0, font=self.theme.type.small(),
            fg_color=palette.surface_alt, hover_color=palette.surface_hover,
            text_color=palette.text, corner_radius=self.theme.radius.md,
            command=lambda: self.show_view("settings"))
        profile.pack(side="left", padx=(6, 0), pady=14)

    def _build_statusbar(self) -> None:
        palette = self.theme.p
        bar = ctk.CTkFrame(self, height=30, corner_radius=0,
                           fg_color=palette.surface)
        bar.grid(row=2, column=0, columnspan=2, sticky="sew")
        bar.grid_propagate(False)

        left = ctk.CTkFrame(bar, fg_color="transparent")
        left.pack(side="left", padx=16, fill="y")

        for key, label in (("database", "Database"), ("capture", "Capture"),
                           ("ids", "IDS"), ("correlation", "Correlation")):
            wrapper = ctk.CTkFrame(left, fg_color="transparent")
            wrapper.pack(side="left", padx=(0, 16), pady=6)
            dot = ctk.CTkLabel(wrapper, text="●",
                               font=(self.theme.type.family, 10),
                               text_color=palette.text_faint, width=12)
            dot.pack(side="left")
            ctk.CTkLabel(wrapper, text=label, font=self.theme.type.tiny(),
                         text_color=palette.text_faint).pack(side="left",
                                                             padx=(2, 0))
            self._status_dots[key] = dot

        right = ctk.CTkFrame(bar, fg_color="transparent")
        right.pack(side="right", padx=16, fill="y")
        self.clock_label = ctk.CTkLabel(right, text="", font=self.theme.type.tiny(),
                                        text_color=palette.text_faint)
        self.clock_label.pack(side="right", pady=7)
        self.session_label = ctk.CTkLabel(right, text="",
                                          font=self.theme.type.tiny(),
                                          text_color=palette.text_faint)
        self.session_label.pack(side="right", padx=(0, 20), pady=7)
        self.mode_label = ctk.CTkLabel(right, text="",
                                       font=self.theme.type.tiny(),
                                       text_color=palette.medium)
        self.mode_label.pack(side="right", padx=(0, 20), pady=7)

    # --------------------------------------------------------------- views --
    def _register_views(self) -> None:
        from .views import VIEW_REGISTRY

        for key, factory in VIEW_REGISTRY.items():
            self.views[key] = (factory, None)

    def show_view(self, key: str) -> None:
        if key not in self.views:
            log.warning("Unknown view '%s'", key)
            return

        factory, instance = self.views[key]
        if instance is None:
            try:
                instance = factory(self.content, self)
                self.views[key] = (factory, instance)
            except Exception as exc:
                log.exception("Failed to build view '%s'", key)
                self.toast(f"Could not open {key}: {exc}",
                           severity=Severity.HIGH, title="View error")
                return

        for name, (_f, view) in self.views.items():
            if view is not None and name != key:
                view.grid_forget()
                if hasattr(view, "on_hide"):
                    try:
                        view.on_hide()
                    except Exception:
                        log.debug("on_hide failed for %s", name, exc_info=True)

        instance.grid(row=0, column=0, sticky="nsew")
        self.active_view = key

        palette = self.theme.p
        for name, button in self.nav_buttons.items():
            if name == key:
                button.configure(fg_color=palette.accent_soft,
                                 text_color=palette.accent_text)
            else:
                button.configure(fg_color="transparent",
                                 text_color=palette.text_muted)

        title = next((label for k, label, *_ in NAV_ITEMS if k == key), key.title())
        self.header_title.configure(text=title)
        self.header_subtitle.configure(text=getattr(instance, "subtitle", ""))

        if hasattr(instance, "on_show"):
            try:
                instance.on_show()
            except SessionExpired:
                self.sign_out(expired=True)
            except Exception as exc:
                log.exception("on_show failed for %s", key)
                self.toast(str(exc), severity=Severity.MEDIUM)

    def refresh_active(self) -> None:
        _factory, view = self.views.get(self.active_view, (None, None))
        if view is not None and hasattr(view, "refresh"):
            try:
                view.refresh()
                self.toast("Refreshed", severity=Severity.INFO)
            except SessionExpired:
                self.sign_out(expired=True)
            except Exception as exc:
                log.exception("Refresh failed for %s", self.active_view)
                self.toast(f"Refresh failed: {exc}", severity=Severity.MEDIUM)

    # -------------------------------------------------------- event queue --
    def _pump_events(self) -> None:
        """Drain the event queue on the Tk thread. The heart of the live UI."""
        try:
            events = self.queue.drain(limit=400)
            if events:
                self._dispatch(events)
        except Exception:
            log.exception("Event pump failed")
        finally:
            self.after(200, self._pump_events)

    def _dispatch(self, events: List[Event]) -> None:
        # Views receive the batch, not one call per event: a capture running at
        # 3000 pps would otherwise mean 3000 widget updates per second.
        for _key, (_factory, view) in self.views.items():
            if view is None or not hasattr(view, "handle_events"):
                continue
            if not view.winfo_ismapped() and not getattr(view, "always_listen", False):
                continue
            try:
                view.handle_events(events)
            except Exception:
                log.debug("View event handler failed", exc_info=True)

        for event in events:
            if event.topic == str(Topic.NOTIFICATION):
                payload = event.payload if isinstance(event.payload, dict) else {}
                self.toast(payload.get("body", ""),
                           severity=payload.get("severity", Severity.INFO),
                           title=payload.get("title", "Notification"))
            elif event.topic == str(Topic.THREAT_RAISED):
                severity = Severity.coerce(event.get("severity"))
                if severity in (Severity.CRITICAL, Severity.HIGH):
                    self.toast(truncate(event.get("title", ""), 90),
                               severity=severity,
                               title=f"{severity} threat detected")
            elif event.topic == str(Topic.SCAN_COMPLETED):
                self.toast(
                    f"Scan #{event.get('scan_id')} finished: "
                    f"{event.get('hosts_up', 0)} hosts, "
                    f"{event.get('vulns_found', 0)} findings",
                    severity=Severity.INFO, title="Scan complete")
            elif event.topic == str(Topic.SCAN_FAILED):
                self.toast(truncate(event.get("error", ""), 140),
                           severity=Severity.HIGH, title="Scan failed")
            elif event.topic == str(Topic.REPORT_READY):
                self.toast(f"{event.get('title', 'Report')} is ready",
                           severity=Severity.INFO, title="Report generated")
            elif event.topic == str(Topic.SERVICE_STATE):
                self._update_status_dot(event.get("service", ""),
                                        event.get("state", ""))

    # ------------------------------------------------------------- status --
    def _update_status_dot(self, service: str, state: str) -> None:
        dot = self._status_dots.get(service)
        if dot is not None:
            dot.configure(text_color=self.theme.state_color(state))

    def _refresh_status(self) -> None:
        try:
            palette = self.theme.p
            self._status_dots["database"].configure(
                text_color=palette.success if self.platform.db.ping()
                else palette.critical)

            for entry in self.platform.service_statuses():
                self._update_status_dot(entry["name"], entry["state"])

            simulated = self.platform.simulated_subsystems()
            self.mode_label.configure(
                text=(f"{icon('alert')} SIMULATED: "
                      f"{len(simulated)} subsystem(s)") if simulated else "")

            score = self.platform.repos.threats.risk_index()
            level = ThreatLevel.from_score(score)
            colour = self.theme.threat_level(level)
            self.threat_pill.configure(
                text=f" {level.label} ", text_color=colour)

            unread = self.platform.notifications.unread_count()
            self.notification_badge.configure(text=str(unread) if unread else "")
        except Exception:
            log.debug("Status refresh failed", exc_info=True)
        finally:
            self.after(5000, self._refresh_status)

    def _tick_clock(self) -> None:
        try:
            self.clock_label.configure(
                text=dt.datetime.now().strftime("%a %d %b  %H:%M:%S"))
            remaining = self.platform.auth.session_remaining()
            if remaining <= 0:
                self.sign_out(expired=True)
                return
            self.session_label.configure(
                text=f"{icon('clock')} Session {human_duration(remaining, short=True)}",
                text_color=(self.theme.p.medium if remaining < 300
                            else self.theme.p.text_faint))
        except Exception:
            log.debug("Clock tick failed", exc_info=True)
        self.after(1000, self._tick_clock)

    # ------------------------------------------------------------ helpers --
    def toast(self, message: str, *, severity: Any = Severity.INFO,
              title: str = "") -> None:
        if not message and not title:
            return
        try:
            Toast(self, message, severity=severity, title=title,
                  theme=self.theme)
        except Exception:
            log.debug("Toast failed", exc_info=True)

    def guard(self, fn: Callable, *args, **kwargs) -> Any:
        """Run an action, turning platform errors into readable toasts."""
        try:
            return fn(*args, **kwargs)
        except SessionExpired:
            self.sign_out(expired=True)
        except PermissionDenied as exc:
            self.toast(exc.user_message(), severity=Severity.MEDIUM,
                       title="Permission denied")
        except AethraError as exc:
            self.toast(exc.user_message(), severity=Severity.HIGH,
                       title="Action failed")
        except Exception as exc:
            log.exception("Unhandled UI action failure")
            self.toast(str(exc), severity=Severity.HIGH, title="Unexpected error")
        return None

    def show_notifications(self) -> None:
        from .dialogs import NotificationDialog

        NotificationDialog(self, self.platform, theme=self.theme)

    def open_threat(self, threat_id: int) -> None:
        self.show_view("threats")
        _factory, view = self.views.get("threats", (None, None))
        if view is not None and hasattr(view, "select_threat"):
            view.select_threat(threat_id)

    def open_host(self, ip: str) -> None:
        self.show_view("hosts")
        _factory, view = self.views.get("hosts", (None, None))
        if view is not None and hasattr(view, "select_host"):
            view.select_host(ip)

    def open_url(self, url: str) -> None:
        try:
            webbrowser.open(url)
        except Exception:
            self.toast(f"Could not open {url}", severity=Severity.LOW)

    # ------------------------------------------------------------ shutdown --
    def sign_out(self, expired: bool = False) -> None:
        """Close the console and hand control back to the sign-in screen.

        The platform itself stays up: only the per-user work stops. Capture is
        attributed to the operator who started it, so it must not carry across
        into the next session, but the database, the event bus and the shared
        services are the same ones the next sign-in will use.
        """
        self.sign_out_requested = True
        try:
            self.platform.stop_monitoring()
            self.platform.auth.logout(reason="EXPIRED" if expired else "LOGOUT")
        except Exception:
            log.debug("Sign-out failed", exc_info=True)
        try:
            # Without this the queue stays subscribed to the bus after the
            # window is gone. It never mattered while sign-out ended the
            # process; now that the console can be reopened, every session
            # would leave one behind, filling up and dropping events.
            self.platform.bus.release(self.queue)
        except Exception:
            log.debug("Releasing the event queue failed", exc_info=True)
        self.destroy()

    def on_close(self) -> None:
        from .dialogs import ConfirmDialog

        def do_close(confirmed: bool) -> None:
            if not confirmed:
                return
            try:
                self.platform.bus.release(self.queue)
                self.platform.shutdown()
            except Exception:
                log.exception("Shutdown failed")
            finally:
                self.destroy()

        running = [s["display_name"] for s in self.platform.service_statuses()
                   if s["state"] == str(ServiceState.RUNNING)]
        message = "Close AETHRA-SEC?"
        if running:
            message += ("\n\nThe following will stop:\n  • "
                        + "\n  • ".join(running))
        ConfirmDialog(self, "Exit AETHRA-SEC", message, do_close,
                      confirm_text="Exit", theme=self.theme)
