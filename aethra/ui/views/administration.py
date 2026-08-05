"""User management, settings, help and about views."""
from __future__ import annotations

import datetime as dt
import logging
import platform as py_platform
import sys
from typing import Any, Dict, List, Optional

import customtkinter as ctk

from ...core.constants import (
    APP_BUILD,
    APP_NAME,
    APP_TAGLINE,
    APP_VERSION,
    Permission,
    ROLE_PERMISSIONS,
    Role,
    Severity,
)
from ...utils import crypto
from ...utils.formatters import fmt_ts, human_ago, human_bytes, truncate
from ..dialogs import ConfirmDialog, DetailDialog, FormDialog, TextViewerDialog
from ..theme import ACCENTS, icon
from ..widgets import Card, DataTable, KeyValueList, MeterBar, SearchBar, TabBar
from .base import BaseView

log = logging.getLogger(__name__)


class UsersView(BaseView):
    subtitle = "Accounts, roles and active sessions"
    auto_refresh = 30.0

    def build(self) -> None:
        header = self.header(
            "User Management",
            "Role-based access control. Every change here is written to the "
            "audit trail.")
        header.add_button("New User", self._create, primary=True,
                          icon_name="users")
        header.add_button("Refresh", self.refresh, icon_name="refresh")

        self.tabs = TabBar(self.container, ["Accounts", "Sessions", "Roles"],
                           self._switch, theme=self.theme)
        self.tabs.pack(anchor="w", pady=(0, 12))

        self.stack = ctk.CTkFrame(self.container, fg_color="transparent")
        self.stack.pack(fill="both", expand=True)

        self._build_accounts()
        self._build_sessions()
        self._build_roles()
        self._switch("Accounts")

    def _build_accounts(self) -> None:
        self.accounts_card = Card(self.stack, "Accounts",
                                  "Right-click a row for actions",
                                  theme=self.theme)
        self.user_table = DataTable(
            self.accounts_card.body,
            [("Username", 140, "w"), ("Full name", 190, "w"),
             ("Role", 90, "w"), ("Email", 200, "w"), ("Status", 100, "w"),
             ("Last login", 130, "w"), ("Failed", 60, "center")],
            theme=self.theme, height=16,
            on_double_click=self._edit,
            context_menu=[("Edit", self._edit),
                          ("Reset password", self._reset_password),
                          ("Unlock account", self._unlock),
                          ("-", lambda _r: None),
                          ("Deactivate", self._deactivate)])
        self.user_table.pack(fill="both", expand=True)

    def _build_sessions(self) -> None:
        self.sessions_card = Card(self.stack, "Active Sessions",
                                  "Signed-in operators", theme=self.theme)
        self.session_table = DataTable(
            self.sessions_card.body,
            [("User", 130, "w"), ("Host", 170, "w"), ("IP", 130, "w"),
             ("Started", 140, "w"), ("Last seen", 120, "w"),
             ("Expires", 140, "w")],
            theme=self.theme, height=14,
            context_menu=[("Terminate session", self._terminate)])
        self.session_table.pack(fill="both", expand=True)

    def _build_roles(self) -> None:
        self.roles_card = Card(self.stack, "Roles and Permissions",
                               "What each role may do", theme=self.theme)
        scroll = ctk.CTkScrollableFrame(
            self.roles_card.body, fg_color="transparent",
            scrollbar_button_color=self.theme.p.border_strong)
        scroll.pack(fill="both", expand=True)
        palette = self.theme.p

        for role, permissions in ROLE_PERMISSIONS.items():
            card = Card(scroll, str(role),
                        f"{len(permissions)} permission(s)", theme=self.theme)
            card.pack(fill="x", pady=(0, 10))
            grouped: Dict[str, List[str]] = {}
            for permission in permissions:
                category = permission.value.split(".")[0]
                grouped.setdefault(category, []).append(
                    permission.value.split(".", 1)[1].replace("_", " "))
            for category, items in sorted(grouped.items()):
                row = ctk.CTkFrame(card.body, fg_color="transparent")
                row.pack(fill="x", pady=2)
                ctk.CTkLabel(row, text=category.title(),
                             font=self.theme.type.tiny(),
                             text_color=palette.accent_text, width=120,
                             anchor="w").pack(side="left")
                ctk.CTkLabel(row, text=", ".join(sorted(items)),
                             font=self.theme.type.small(),
                             text_color=palette.text_muted, anchor="w",
                             justify="left", wraplength=620).pack(
                    side="left", fill="x", expand=True)

    def _switch(self, tab: str) -> None:
        for card in (self.accounts_card, self.sessions_card, self.roles_card):
            card.pack_forget()
        {"Accounts": self.accounts_card, "Sessions": self.sessions_card,
         "Roles": self.roles_card}[tab].pack(fill="both", expand=True)
        self.refresh()

    # ------------------------------------------------------------- refresh --
    def refresh(self) -> None:
        users = self.safe(self.platform.auth.list_users) or []
        self.user_table.set_rows([
            {"values": [u.username, u.full_name or "-", u.role_name,
                        u.email or "-",
                        ("locked" if u.is_locked else
                         "active" if u.is_active else "disabled"),
                        fmt_ts(u.last_login_at, "%d %b %H:%M"),
                        u.failed_attempts],
             "severity": (Severity.HIGH if u.is_locked else
                          Severity.INFO if u.is_active else Severity.LOW),
             "data": {"user": u, "id": u.id}}
            for u in users])

        sessions = self.safe(self.platform.auth.active_sessions) or []
        by_id = {u.id: u for u in users}
        self.session_table.set_rows([
            {"values": [(by_id.get(s.user_id).username
                         if by_id.get(s.user_id) else f"#{s.user_id}"),
                        s.hostname or "-", s.ip_address or "-",
                        fmt_ts(s.started_at, "%d %b %H:%M"),
                        human_ago(s.last_seen_at),
                        fmt_ts(s.expires_at, "%d %b %H:%M")],
             "data": {"session": s}}
            for s in sessions])

    # ------------------------------------------------------------- actions --
    def _create(self) -> None:
        def submit(values: Dict[str, Any]) -> None:
            result = self.safe(
                self.platform.auth.create_user,
                username=values["username"], password=values["password"],
                role=values["role"], email=values.get("email", ""),
                full_name=values.get("full_name", ""),
                must_change_password=values.get("must_change", True))
            if result is not None:
                self.toast(f"Created account '{values['username']}'",
                           title="User created")
                self.refresh()

        FormDialog(
            self.window, "New User",
            [("username", "Username", "text", "3-32 characters"),
             ("full_name", "Full name", "text", ""),
             ("email", "Email", "text", "optional"),
             ("role", "Role", "choice", [str(r) for r in Role]),
             ("password", "Initial password", "password",
              "must meet the password policy"),
             ("must_change", "Force change at first sign-in", "check",
              "Recommended")],
            submit,
            values={"must_change": True,
                    "password": crypto.generate_password(14)},
            description=(f"Passwords must be at least "
                         f"{self.platform.cfg.security.password_min_length} "
                         "characters with mixed case, a digit and a symbol. "
                         "A compliant password has been suggested."),
            submit_text="Create", theme=self.theme)

    def _edit(self, record: Optional[Dict[str, Any]]) -> None:
        user = (record or {}).get("user")
        if user is None:
            return

        def submit(values: Dict[str, Any]) -> None:
            result = self.safe(
                self.platform.auth.update_user, user.id,
                full_name=values.get("full_name", ""),
                email=values.get("email", ""),
                role=values.get("role"),
                is_active=values.get("is_active", True))
            if result is not None:
                self.toast(f"Updated '{user.username}'")
                self.refresh()

        FormDialog(
            self.window, f"Edit {user.username}",
            [("full_name", "Full name", "text", ""),
             ("email", "Email", "text", ""),
             ("role", "Role", "choice", [str(r) for r in Role]),
             ("is_active", "Account active", "check", "Enabled")],
            submit,
            values={"full_name": user.full_name, "email": user.email,
                    "role": user.role_name, "is_active": user.is_active},
            submit_text="Save", theme=self.theme)

    def _reset_password(self, record: Optional[Dict[str, Any]]) -> None:
        user = (record or {}).get("user")
        if user is None:
            return

        def submit(values: Dict[str, Any]) -> None:
            result = self.safe(self.platform.auth.reset_password, user.id,
                               values["password"], True)
            if result is not None:
                self.toast(f"Password reset for '{user.username}'. All their "
                           "sessions were ended.", title="Password reset")
                self.refresh()

        FormDialog(
            self.window, f"Reset password for {user.username}",
            [("password", "New password", "password", "")],
            submit, values={"password": crypto.generate_password(14)},
            description="The user must change this at their next sign-in, and "
                        "any sessions they have open will be terminated.",
            submit_text="Reset", theme=self.theme)

    def _unlock(self, record: Optional[Dict[str, Any]]) -> None:
        user = (record or {}).get("user")
        if user is None:
            return
        if self.safe(self.platform.auth.unlock_user, user.id) is not None:
            self.toast(f"Unlocked '{user.username}'")
            self.refresh()

    def _deactivate(self, record: Optional[Dict[str, Any]]) -> None:
        user = (record or {}).get("user")
        if user is None:
            return

        def confirmed(yes: bool) -> None:
            if not yes:
                return
            if self.safe(self.platform.auth.delete_user, user.id) is not None:
                self.toast(f"Deactivated '{user.username}'")
                self.refresh()

        ConfirmDialog(
            self.window, "Deactivate account",
            f"Deactivate '{user.username}'?\n\nThe account is disabled rather "
            "than deleted, so their history stays intact in the audit trail. "
            "Any open sessions end immediately.",
            confirmed, confirm_text="Deactivate", danger=True, theme=self.theme)

    def _terminate(self, record: Optional[Dict[str, Any]]) -> None:
        session = (record or {}).get("session")
        if session is None:
            return
        if self.safe(self.platform.auth.terminate_session,
                     session.token) is not None:
            self.toast("Session terminated")
            self.refresh()


class SettingsView(BaseView):
    subtitle = "Platform configuration, diagnostics and maintenance"
    auto_refresh = 0

    def build(self) -> None:
        header = self.header(
            "Settings",
            "Runtime preferences are applied immediately. Integration and "
            "database settings are written to config/settings.ini and take "
            "effect on restart.")
        header.add_button("Refresh", self.refresh, icon_name="refresh")

        tabs = ["Profile", "Appearance", "Monitoring", "Diagnostics"]
        if self.can(Permission.SYSTEM_MAINTAIN):
            tabs.append("Maintenance")
        self.tabs = TabBar(self.container, tabs, self._switch, theme=self.theme)
        self.tabs.pack(anchor="w", pady=(0, 12))

        self.stack = ctk.CTkScrollableFrame(
            self.container, fg_color="transparent",
            scrollbar_button_color=self.theme.p.border_strong)
        self.stack.pack(fill="both", expand=True)
        self._panels: Dict[str, ctk.CTkFrame] = {}
        self._switch("Profile")

    def _switch(self, tab: str) -> None:
        for panel in self._panels.values():
            panel.pack_forget()
        if tab not in self._panels:
            builder = {
                "Profile": self._build_profile,
                "Appearance": self._build_appearance,
                "Monitoring": self._build_monitoring,
                "Diagnostics": self._build_diagnostics,
                "Maintenance": self._build_maintenance,
            }[tab]
            panel = ctk.CTkFrame(self.stack, fg_color="transparent")
            self._panels[tab] = panel
            builder(panel)
        self._panels[tab].pack(fill="both", expand=True)
        if tab == "Diagnostics":
            self._load_diagnostics()

    # ------------------------------------------------------------- profile --
    def _build_profile(self, master) -> None:
        user = self.platform.auth.current_user
        card = Card(master, "Your Account", theme=self.theme)
        card.pack(fill="x", pady=(0, 12))
        KeyValueList(card.body, [
            ("Username", user.username),
            ("Full name", user.full_name or "-"),
            ("Email", user.email or "-"),
            ("Role", user.role_name),
            ("Permissions", len(user.permissions())),
            ("Last sign-in", fmt_ts(user.last_login_at)),
            ("From", user.last_login_ip or "-"),
            ("Password changed", fmt_ts(user.password_changed_at)),
        ], theme=self.theme).pack(fill="x")

        buttons = ctk.CTkFrame(card.body, fg_color="transparent")
        buttons.pack(fill="x", pady=(14, 0))
        palette = self.theme.p
        ctk.CTkButton(
            buttons, text="Change password", command=self._change_password,
            height=32, font=self.theme.type.small(), fg_color=palette.accent,
            hover_color=palette.accent_hover, text_color=palette.text_inverse,
            corner_radius=self.theme.radius.md).pack(side="left")
        ctk.CTkButton(
            buttons, text="Edit profile", command=self._edit_profile,
            height=32, font=self.theme.type.small(),
            fg_color=palette.surface_alt, hover_color=palette.surface_hover,
            text_color=palette.text, border_width=1, border_color=palette.border,
            corner_radius=self.theme.radius.md).pack(side="left", padx=(8, 0))

    def _change_password(self) -> None:
        def submit(values: Dict[str, Any]) -> None:
            self.platform.auth.change_password(
                values["current"], values["new"], values["confirm"])
            self.toast("Password changed", title="Success")

        FormDialog(
            self.window, "Change password",
            [("current", "Current password", "password", ""),
             ("new", "New password", "password", ""),
             ("confirm", "Confirm new password", "password", "")],
            submit,
            description=(f"At least "
                         f"{self.platform.cfg.security.password_min_length} "
                         "characters, with mixed case, a digit and a symbol. "
                         "It must differ from your current password."),
            submit_text="Change", theme=self.theme)

    def _edit_profile(self) -> None:
        user = self.platform.auth.current_user

        def submit(values: Dict[str, Any]) -> None:
            self.platform.repos.users.update_profile(
                user.id, full_name=values.get("full_name", ""),
                email=values.get("email", ""))
            user.full_name = values.get("full_name", "")
            user.email = values.get("email", "")
            self.toast("Profile updated")
            self.refresh()

        FormDialog(
            self.window, "Edit profile",
            [("full_name", "Full name", "text", ""),
             ("email", "Email", "text", "")],
            submit, values={"full_name": user.full_name, "email": user.email},
            submit_text="Save", theme=self.theme)

    # ---------------------------------------------------------- appearance --
    def _build_appearance(self, master) -> None:
        palette = self.theme.p
        card = Card(master, "Appearance",
                    "Theme changes apply after restarting the console",
                    theme=self.theme)
        card.pack(fill="x", pady=(0, 12))

        row = ctk.CTkFrame(card.body, fg_color="transparent")
        row.pack(fill="x")
        ctk.CTkLabel(row, text="THEME", font=self.theme.type.tiny(),
                     text_color=palette.text_faint).pack(side="left")
        self.theme_var = ctk.StringVar(value=self.theme.mode)
        ctk.CTkOptionMenu(
            row, values=["dark", "light"], variable=self.theme_var, width=130,
            height=32, font=self.theme.type.small(),
            fg_color=palette.surface_alt, button_color=palette.surface_alt,
            button_hover_color=palette.surface_hover, text_color=palette.text,
            dropdown_fg_color=palette.elevated, dropdown_text_color=palette.text,
            dropdown_hover_color=palette.surface_hover,
            corner_radius=self.theme.radius.md).pack(side="left", padx=(8, 22))

        ctk.CTkLabel(row, text="ACCENT", font=self.theme.type.tiny(),
                     text_color=palette.text_faint).pack(side="left")
        self.accent_var = ctk.StringVar(value=self.theme.accent_name)
        ctk.CTkOptionMenu(
            row, values=list(ACCENTS.keys()), variable=self.accent_var,
            width=130, height=32, font=self.theme.type.small(),
            fg_color=palette.surface_alt, button_color=palette.surface_alt,
            button_hover_color=palette.surface_hover, text_color=palette.text,
            dropdown_fg_color=palette.elevated, dropdown_text_color=palette.text,
            dropdown_hover_color=palette.surface_hover,
            corner_radius=self.theme.radius.md).pack(side="left", padx=(8, 22))

        ctk.CTkButton(
            row, text="Save", command=self._save_appearance, height=32,
            width=100, font=self.theme.type.small(), fg_color=palette.accent,
            hover_color=palette.accent_hover, text_color=palette.text_inverse,
            corner_radius=self.theme.radius.md).pack(side="left")

    def _save_appearance(self) -> None:
        result = self.safe(
            self.platform.settings.save_config, "ui",
            {"theme": self.theme_var.get(), "accent": self.accent_var.get()})
        if result is not None:
            self.safe(self.platform.settings.set_theme, self.theme_var.get())
            self.toast("Saved. Restart AETHRA-SEC to apply the new theme.",
                       title="Appearance updated")

    # ---------------------------------------------------------- monitoring --
    def _build_monitoring(self, master) -> None:
        settings = [
            ("dashboard.refresh_seconds", "Dashboard refresh (seconds)", "number"),
            ("capture.auto_start", "Start capture automatically at sign-in", "check"),
            ("capture.persist_packets", "Write packet metadata to the database", "check"),
            ("ids.heuristics_enabled", "Run built-in behavioural detectors", "check"),
            ("correlation.window_minutes", "Correlation window (minutes)", "number"),
            ("correlation.min_confidence", "Minimum confidence to raise a threat (%)", "number"),
            ("retention.packets_days", "Keep packet metadata for (days)", "number"),
            ("retention.logs_days", "Keep application logs for (days)", "number"),
            ("retention.alerts_days", "Keep alerts for (days)", "number"),
        ]
        palette = self.theme.p
        card = Card(master, "Monitoring and Retention",
                    "Stored in the database and applied without a restart",
                    theme=self.theme)
        card.pack(fill="x", pady=(0, 12))

        self._setting_widgets: Dict[str, Any] = {}
        for key, label, kind in settings:
            value = self.platform.settings.get(key)
            row = ctk.CTkFrame(card.body, fg_color="transparent")
            row.pack(fill="x", pady=5)
            ctk.CTkLabel(row, text=label, font=self.theme.type.small(),
                         text_color=palette.text, anchor="w", width=340).pack(
                side="left")
            if kind == "check":
                variable = ctk.BooleanVar(value=bool(value))
                ctk.CTkCheckBox(
                    row, text="", variable=variable, width=20,
                    checkbox_width=17, checkbox_height=17, corner_radius=3,
                    fg_color=palette.accent, hover_color=palette.accent_hover,
                    border_color=palette.border_strong).pack(side="left")
                self._setting_widgets[key] = variable
            else:
                entry = ctk.CTkEntry(
                    row, width=110, height=30, font=self.theme.type.small(),
                    fg_color=palette.surface_alt, border_color=palette.border,
                    text_color=palette.text,
                    corner_radius=self.theme.radius.md)
                entry.pack(side="left")
                entry.insert(0, str(value if value is not None else ""))
                self._setting_widgets[key] = entry

        ctk.CTkButton(
            card.body, text="Save settings", command=self._save_settings,
            height=32, width=140, font=self.theme.type.small(),
            fg_color=palette.accent, hover_color=palette.accent_hover,
            text_color=palette.text_inverse,
            corner_radius=self.theme.radius.md).pack(anchor="w", pady=(14, 0))

        integrations = Card(master, "Integrations",
                            "Which external tools are in use right now",
                            theme=self.theme)
        integrations.pack(fill="x", pady=(0, 12))
        status = self.platform.integration_status()
        rows = []
        for name, info in status.items():
            if name == "database":
                rows.append(("Database",
                             f"{info.get('dialect')} — {info.get('location')} "
                             f"({human_bytes(info.get('size_bytes', 0))})"))
                continue
            available = info.get("binary") or info.get("connected") \
                or info.get("unix_socket") or info.get("alert_file")
            rows.append((
                name.title(),
                f"{'available' if available else 'not found'}"
                f"  ·  mode: {info.get('mode', info.get('transport', '?'))}"
                + (f"  ·  {info.get('version')}" if info.get("version") else "")))
        KeyValueList(integrations.body, rows, theme=self.theme,
                     key_width=140).pack(fill="x")

    def _save_settings(self) -> None:
        values: Dict[str, Any] = {}
        for key, widget in self._setting_widgets.items():
            raw = widget.get()
            if isinstance(raw, bool):
                values[key] = raw
            else:
                try:
                    values[key] = int(raw)
                except (TypeError, ValueError):
                    values[key] = raw
        count = self.safe(self.platform.settings.set_many, values, "monitoring")
        if count:
            self.toast(f"Saved {count} setting(s)", title="Settings updated")

    # --------------------------------------------------------- diagnostics --
    def _build_diagnostics(self, master) -> None:
        card = Card(master, "System Diagnostics",
                    "Everything the platform depends on, and whether it works",
                    theme=self.theme,
                    actions=[("Re-run", self._load_diagnostics)])
        card.pack(fill="both", expand=True, pady=(0, 12))
        self.diag_table = DataTable(
            card.body,
            [("Check", 230, "w"), ("Status", 100, "w"), ("Detail", 340, "w"),
             ("Suggested action", 380, "w")],
            theme=self.theme, height=18)
        self.diag_table.pack(fill="both", expand=True)

        health = Card(master, "Resources", theme=self.theme)
        health.pack(fill="x")
        self.diag_cpu = MeterBar(health.body, "CPU", theme=self.theme)
        self.diag_cpu.pack(fill="x", pady=3)
        self.diag_mem = MeterBar(health.body, "Memory", theme=self.theme)
        self.diag_mem.pack(fill="x", pady=3)
        self.diag_disk = MeterBar(health.body, "Disk", theme=self.theme)
        self.diag_disk.pack(fill="x", pady=3)

    def _load_diagnostics(self) -> None:
        if not hasattr(self, "diag_table"):
            return
        rows = self.platform.health.diagnostics()
        self.diag_table.set_rows([
            {"values": [r["check"], r["status"], truncate(r["detail"], 56),
                        truncate(r.get("hint", ""), 64)],
             "severity": Severity.INFO if r["ok"] else Severity.MEDIUM,
             "data": r}
            for r in rows])
        sample = self.platform.health.last_sample or self.platform.health.sample()
        self.diag_cpu.set_value(float(sample.get("cpu_percent") or 0))
        self.diag_mem.set_value(float(sample.get("memory_percent") or 0))
        self.diag_disk.set_value(float(sample.get("disk_percent") or 0))

    # --------------------------------------------------------- maintenance --
    def _build_maintenance(self, master) -> None:
        palette = self.theme.p
        backup = Card(master, "Database Backup and Restore",
                      "Backups are written to the configured backups directory",
                      theme=self.theme)
        backup.pack(fill="x", pady=(0, 12))

        buttons = ctk.CTkFrame(backup.body, fg_color="transparent")
        buttons.pack(fill="x", pady=(0, 12))
        for label, command, primary in (
            ("Create backup", self._backup, True),
            ("Restore from file", self._restore, False),
            ("Optimise database", self._vacuum, False),
            ("Run retention now", self._retention, False),
        ):
            ctk.CTkButton(
                buttons, text=label, command=command, height=32,
                font=self.theme.type.small(),
                fg_color=palette.accent if primary else palette.surface_alt,
                hover_color=(palette.accent_hover if primary
                             else palette.surface_hover),
                text_color=palette.text_inverse if primary else palette.text,
                border_width=0 if primary else 1, border_color=palette.border,
                corner_radius=self.theme.radius.md).pack(side="left",
                                                         padx=(0, 8))

        self.backup_table = DataTable(
            backup.body,
            [("Backup", 300, "w"), ("Created", 160, "w"), ("Size", 100, "w")],
            theme=self.theme, height=8,
            context_menu=[("Restore from this backup", self._restore_selected),
                          ("Delete", self._delete_backup)])
        self.backup_table.pack(fill="x")

        stats = Card(master, "Database Contents", theme=self.theme,
                     actions=[("Refresh", self._load_counts)])
        stats.pack(fill="both", expand=True)
        self.count_table = DataTable(
            stats.body, [("Table", 260, "w"), ("Rows", 120, "center")],
            theme=self.theme, height=14)
        self.count_table.pack(fill="both", expand=True)

        self._load_backups()
        self._load_counts()

    def _load_backups(self) -> None:
        backups = self.safe(self.platform.backups.list_backups) or []
        self.backup_table.set_rows([
            {"values": [b["name"], fmt_ts(b["created_at"]), b["size_display"]],
             "data": b} for b in backups])

    def _load_counts(self) -> None:
        counts = self.safe(self.platform.backups.table_counts) or {}
        self.count_table.set_rows([
            {"values": [name, f"{count:,}" if count >= 0 else "error"],
             "data": {"table": name}}
            for name, count in sorted(counts.items(),
                                      key=lambda kv: kv[1], reverse=True)])

    def _backup(self) -> None:
        self.run_async(self.platform.backups.backup, self._backup_done)

    def _backup_done(self, result) -> None:
        if result:
            self.toast(f"{result['size_display']} written to "
                       f"{result['path'].rsplit('/', 1)[-1]}",
                       title="Backup complete")
            self._load_backups()

    def _restore(self) -> None:
        from tkinter import filedialog

        path = filedialog.askopenfilename(
            parent=self.window, title="Select a backup file",
            initialdir=self.platform.cfg.paths.backups_dir,
            filetypes=[("Backup files", "*.sqlite3 *.sql"), ("All files", "*.*")])
        if path:
            self._confirm_restore(path)

    def _restore_selected(self, record: Optional[Dict[str, Any]]) -> None:
        if record and record.get("path"):
            self._confirm_restore(record["path"])

    def _confirm_restore(self, path: str) -> None:
        def confirmed(yes: bool) -> None:
            if not yes:
                return
            result = self.safe(self.platform.backups.restore, path)
            if result:
                self.toast("Restore complete. Restart AETHRA-SEC to use the "
                           "restored data.", severity=Severity.MEDIUM,
                           title="Restart required")

        ConfirmDialog(
            self.window, "Restore database",
            f"Restore from:\n{path}\n\nThis replaces all current data. A safety "
            "copy of the present database is taken first, and AETHRA-SEC must "
            "be restarted afterwards.\n\nContinue?",
            confirmed, confirm_text="Restore", danger=True, theme=self.theme)

    def _delete_backup(self, record: Optional[Dict[str, Any]]) -> None:
        if not record or not record.get("path"):
            return

        def confirmed(yes: bool) -> None:
            if yes and self.safe(self.platform.backups.delete_backup,
                                 record["path"]) is not None:
                self.toast("Backup deleted")
                self._load_backups()

        ConfirmDialog(self.window, "Delete backup",
                      f"Delete {record['name']}?", confirmed,
                      confirm_text="Delete", danger=True, theme=self.theme)

    def _vacuum(self) -> None:
        if self.safe(self.platform.backups.vacuum) is not None:
            self.toast("Database optimised")
            self._load_counts()

    def _retention(self) -> None:
        removed = self.platform.health.run_retention()
        total = sum(v for v in removed.values() if v > 0)
        self.toast(f"Removed {total} expired record(s)",
                   title="Retention complete")
        self._load_counts()

    def refresh(self) -> None:
        if "Diagnostics" in self._panels:
            self._load_diagnostics()


class HelpView(BaseView):
    subtitle = "Operator guide and laboratory exercises"
    auto_refresh = 0

    SECTIONS = [
        ("Getting started", """
1. Sign in with your laboratory account. Change the password when prompted.
2. The Dashboard opens automatically and shows live posture across all five
   pillars. Everything on it refreshes every five seconds.
3. Start packet capture from the Dashboard or the Live Traffic view. Capture
   feeds both the traffic analysis and the built-in behavioural detectors.
4. Run a vulnerability scan against a target you are authorised to test.
5. Watch the Threat Analysis view: as scan results, traffic and IDS alerts
   arrive, the correlation engine assembles them into threats with evidence.
6. Generate a report when you want a record of what was found and fixed.
"""),
        ("The five pillars", """
VULNERABILITY ASSESSMENT (Nmap)
    Discovers which hosts exist, which ports are open, and which software is
    listening. This establishes what an attacker could reach.

LIVE TRAFFIC MONITORING (PyShark)
    Captures packets, tracks conversations and measures rates. This establishes
    what is actually happening on the network right now.

INTRUSION DETECTION (Snort + behavioural detectors)
    Matches known attack signatures and detects attacks by their traffic shape.
    Snort catches what somebody wrote a rule for; the behavioural detectors
    catch what nobody has yet.

THREAT CORRELATION
    Combines the three above. A brute-force signature alone is a lead; the same
    signature against a port the scanner confirmed open, with matching traffic
    volume, is a finding. Confidence rises with corroboration.

MITIGATION RECOMMENDATION
    Every threat arrives with an answer: what it is, why it matters, what to do
    in the next five minutes, what to fix properly, and how to verify it worked.
"""),
        ("Reading a threat", """
Each threat shows a SIGNALS badge of three characters:

    S    vulnerability assessment contributed evidence
    T    traffic monitoring contributed evidence
    I    intrusion detection contributed evidence

A dash means that subsystem had nothing to say. "S-I" means the scanner and the
IDS agree but the traffic monitor saw nothing relevant -- which may simply mean
capture was not running.

CONFIDENCE follows directly from how many subsystems agree:
    1 signal  -> around 45%   a lead worth checking
    2 signals -> around 72%   a finding
    3 signals -> around 92%   act on it

RISK combines severity with corroboration and context. An internal host
attacking your network scores higher than an external one doing the same thing,
because it means something inside the perimeter is already compromised.
"""),
        ("Simulation mode", """
AETHRA-SEC runs without Nmap, Wireshark, Snort or MySQL installed. Any missing
subsystem falls back to a simulator, and everything it produces is badged
SIMULATED in the interface and stamped on the record in the database.

This exists so the full SOC workflow can be taught on a laptop. Simulated data
is realistic but it is generated, not observed. Never present it as a finding
about a real network.

To move to live operation, install the missing tool and restart. The platform
detects it automatically; set [integrations] modes to 'real' in
config/settings.ini if you want it to refuse to fall back.
"""),
        ("Laboratory exercises", """
EXERCISE 1 -- Establish a baseline
    Run a Host Discovery scan of your lab subnet, then a Standard scan. Compare
    the two in the scan history. Which hosts appeared only in the second scan,
    and why?

EXERCISE 2 -- Find the weakest host
    Sort the Host Inventory by risk score. Open the highest-scoring host and
    read its findings. Which single change would reduce its score the most?

EXERCISE 3 -- Watch an attack develop
    Start capture and let it run. Watch the Live Traffic view during the
    simulated attack windows and identify the shape of each: a port scan, a SYN
    flood and a brute force all look different on the throughput graph.

EXERCISE 4 -- Corroboration
    Find a threat with a 3-signal badge. Read its Analysis section. Which
    subsystem would you have had to consult separately to reach the same
    conclusion by hand?

EXERCISE 5 -- Close the loop
    Pick a critical finding, apply the recommended mitigation on the target
    host, re-scan, and confirm the finding is gone. Mark the mitigation as
    applied and generate a report showing the before and after.

EXERCISE 6 -- Measure the detector
    Review twenty alerts and mark each as a true or false positive. Then open
    the performance metrics in a report. What is the false-positive rate, and
    which detector produced most of them?
"""),
        ("Legal and ethical use", """
AETHRA-SEC performs ACTIVE scanning and packet capture. Both are intrusive.

Run it ONLY against networks and hosts that you own or have explicit written
authorisation to test. Unauthorised scanning is a criminal offence in most
jurisdictions, and "I was learning" is not a defence.

Every scan records the operator who launched it in the audit trail. That is
deliberate: it exists to protect you as much as to hold you accountable.

Packet capture may record personal data belonging to other people on the
network. Treat captures as confidential, keep retention short, and delete them
when the exercise is over.
"""),
        ("Troubleshooting", """
"Nmap not found"
    Install from nmap.org and ensure it is on PATH, or set the full path in
    [integrations] nmap_path.

"Insufficient privileges to capture packets"
    Windows: install Npcap and run AETHRA-SEC as Administrator.
    Linux: run as root, or grant CAP_NET_RAW to dumpcap.

"Could not reach the Snort alert socket"
    Add 'output alert_unixsock' to snort.conf and point
    [integrations] snort_unix_socket at the socket file. On Windows, use
    alert_fast output and set snort_alert_file instead.
    The behavioural detectors keep working either way.

"MySQL unavailable, using SQLite"
    Check the [database] section of config/settings.ini. SQLite is a fully
    functional fallback -- nothing is lost except multi-user access.

Scans return nothing
    Confirm the target is reachable (ping it), that a host firewall is not
    dropping probes, and that the target expression is correct.
"""),
    ]

    def build(self) -> None:
        self.header("Help", "How to operate AETHRA-SEC, and how to teach with it")

        scroll = ctk.CTkScrollableFrame(
            self.container, fg_color="transparent",
            scrollbar_button_color=self.theme.p.border_strong)
        scroll.pack(fill="both", expand=True)
        palette = self.theme.p

        for title, content in self.SECTIONS:
            card = Card(scroll, title, theme=self.theme)
            card.pack(fill="x", pady=(0, 10))
            ctk.CTkLabel(
                card.body, text=content.strip(),
                font=self.theme.type.code_small(),
                text_color=palette.text_muted, anchor="w", justify="left").pack(
                anchor="w", fill="x")


class AboutView(BaseView):
    subtitle = "Version, architecture and acknowledgements"
    auto_refresh = 0

    def build(self) -> None:
        palette = self.theme.p
        self.header("About AETHRA-SEC", APP_TAGLINE)

        scroll = ctk.CTkScrollableFrame(
            self.container, fg_color="transparent",
            scrollbar_button_color=palette.border_strong)
        scroll.pack(fill="both", expand=True)

        brand = Card(scroll, theme=self.theme)
        brand.pack(fill="x", pady=(0, 12))
        inner = ctk.CTkFrame(brand, fg_color="transparent")
        inner.pack(fill="x", padx=18, pady=18)
        ctk.CTkLabel(inner, text=icon("shield"),
                     font=(self.theme.type.family, 40),
                     text_color=palette.accent).pack(side="left", padx=(0, 18))
        text = ctk.CTkFrame(inner, fg_color="transparent")
        text.pack(side="left", fill="x", expand=True)
        ctk.CTkLabel(text, text=APP_NAME, font=self.theme.type.display(),
                     text_color=palette.text, anchor="w").pack(anchor="w")
        ctk.CTkLabel(text, text=APP_TAGLINE, font=self.theme.type.small(),
                     text_color=palette.text_muted, anchor="w",
                     wraplength=640, justify="left").pack(anchor="w")
        ctk.CTkLabel(text, text=f"Version {APP_VERSION}  ·  Build {APP_BUILD}",
                     font=self.theme.type.tiny(),
                     text_color=palette.text_faint, anchor="w").pack(
            anchor="w", pady=(8, 0))

        environment = Card(scroll, "Environment", theme=self.theme)
        environment.pack(fill="x", pady=(0, 12))
        info = self.platform.integration_status()
        KeyValueList(environment.body, [
            ("Platform", f"{py_platform.system()} {py_platform.release()}"),
            ("Python", sys.version.split()[0]),
            ("Database", f"{info['database'].get('dialect')} "
                         f"{info['database'].get('version', '')}"),
            ("Database location", info["database"].get("location", "-")),
            ("Database size", human_bytes(info["database"].get("size_bytes", 0))),
            ("Nmap", info["nmap"].get("version") or "not installed"),
            ("tshark", info["pyshark"].get("version") or "not installed"),
            ("Snort transport", info["snort"].get("transport", "none")),
            ("Simulated subsystems",
             ", ".join(self.platform.simulated_subsystems()) or "none"),
        ], theme=self.theme, key_width=170).pack(fill="x")

        architecture = Card(scroll, "Architecture", theme=self.theme)
        architecture.pack(fill="x", pady=(0, 12))
        ctk.CTkLabel(
            architecture.body,
            text="""AETHRA-SEC is layered so that each concern has exactly one home.

    UI           CustomTkinter views. Render only; never touch the database.
    Services     Permission checks, audit writes, orchestration.
    Engines      Scanning, capture, detection, correlation, mitigation.
    Repositories The only layer that writes SQL.
    Database     MySQL, with an identical-schema SQLite fallback.

Engines run on background threads and publish to an event bus. The main window
drains that bus on the Tk main loop, which is what allows a capture running at
thousands of packets per second to update a live table without corrupting it.

Each external tool sits behind an adapter that reports its own availability. A
missing tool degrades that subsystem to simulation rather than stopping the
platform -- and every simulated record is badged as such, in the interface and
in the database.""",
            font=self.theme.type.code_small(), text_color=palette.text_muted,
            anchor="w", justify="left").pack(anchor="w", fill="x")

        credits = Card(scroll, "Built with", theme=self.theme)
        credits.pack(fill="x", pady=(0, 12))
        KeyValueList(credits.body, [
            ("Nmap", "Network discovery and security auditing — nmap.org"),
            ("Wireshark / tshark", "Packet analysis — wireshark.org"),
            ("Snort", "Intrusion detection — snort.org"),
            ("MySQL", "Relational database — mysql.com"),
            ("CustomTkinter", "Modern Tk widgets — github.com/TomSchimansky"),
            ("ReportLab", "PDF generation — reportlab.com"),
            ("openpyxl", "Excel workbooks — openpyxl.readthedocs.io"),
            ("matplotlib", "Report charts — matplotlib.org"),
            ("psutil", "System metrics — github.com/giampaolo/psutil"),
        ], theme=self.theme, key_width=170).pack(fill="x")

        legal = Card(scroll, "Legal notice", theme=self.theme)
        legal.pack(fill="x", pady=(0, 14))
        ctk.CTkLabel(
            legal.body,
            text=("AETHRA-SEC performs active scanning and packet capture. Use "
                  "it only against systems you own or have written "
                  "authorisation to test. Unauthorised scanning is unlawful in "
                  "most jurisdictions.\n\n"
                  "Released under the MIT Licence for educational use."),
            font=self.theme.type.small(), text_color=palette.text_muted,
            anchor="w", justify="left", wraplength=760).pack(anchor="w",
                                                             fill="x")
