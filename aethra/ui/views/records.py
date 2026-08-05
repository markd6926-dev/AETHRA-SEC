"""Logs, audit trail and reporting views."""
from __future__ import annotations

import datetime as dt
import logging
import os
from typing import Any, Dict, List, Optional

import customtkinter as ctk

from ...core.constants import Permission, Severity
from ...utils.formatters import fmt_ts, human_ago, safe_json, truncate
from ..dialogs import ConfirmDialog, DetailDialog, FormDialog, TextViewerDialog
from ..theme import icon
from ..widgets import BarChart, Card, DataTable, SearchBar, TabBar
from .base import BaseView

log = logging.getLogger(__name__)

LEVELS = ["All", "DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]
CATEGORIES = ["All", "SYSTEM", "AUTH", "SCAN", "CAPTURE", "IDS",
              "CORRELATION", "MITIGATION", "REPORT", "DATABASE"]
RANGES = {"Last hour": 1, "Last 24 hours": 24, "Last 7 days": 168,
          "Last 30 days": 720, "All time": 0}


class LogsView(BaseView):
    subtitle = "Application log and the tamper-evident audit trail"
    auto_refresh = 30.0

    def build(self) -> None:
        self._mode = "Application Log"
        self._filters: Dict[str, Any] = {}

        header = self.header(
            "Logs and Audit Trail",
            "Everything the platform does is recorded. The audit trail records "
            "who did it, and is never purged from inside the application.")
        header.add_button("Export", self._export, icon_name="export")
        if self.can(Permission.LOG_DELETE):
            header.add_button("Purge", self._purge, icon_name="close")
        header.add_button("Refresh", self.refresh, primary=True,
                          icon_name="refresh")

        tabs = ["Application Log"]
        if self.can(Permission.AUDIT_VIEW):
            tabs.append("Audit Trail")
        self.tabs = TabBar(self.container, tabs, self._switch, theme=self.theme)
        self.tabs.pack(anchor="w", pady=(0, 12))

        summary = Card(self.container, "Log Volume", "By level, last 24 hours",
                       theme=self.theme)
        summary.pack(fill="x", pady=(0, 12))
        self.level_chart = BarChart(summary.body, theme=self.theme, height=110)
        self.level_chart.pack(fill="both", expand=True)

        card = Card(self.container, "Entries",
                    "Double-click a row to see the full record",
                    theme=self.theme)
        card.pack(fill="both", expand=True)

        self.search = SearchBar(
            card.body, self._apply_filter, placeholder="Search messages",
            filters=[("level", "Level", LEVELS),
                     ("category", "Category", CATEGORIES),
                     ("range", "Period", list(RANGES.keys()))],
            theme=self.theme)
        self.search.pack(fill="x", pady=(0, 10))

        self.table = DataTable(
            card.body,
            [("Time", 138, "w"), ("Level", 82, "w"), ("Category", 108, "w"),
             ("Source", 140, "w"), ("User", 100, "w"), ("Message", 460, "w")],
            theme=self.theme, height=18,
            on_double_click=self._show_entry)
        self.table.pack(fill="both", expand=True)

    def _switch(self, mode: str) -> None:
        self._mode = mode
        self._rebuild_columns()
        self._load()

    def _rebuild_columns(self) -> None:
        # The audit trail answers "who did what", so its columns differ.
        pass

    # ------------------------------------------------------------- refresh --
    def refresh(self) -> None:
        breakdown = self.safe(self.platform.logs.breakdown, 24) or {}
        self.level_chart.set_data([(k, v) for k, v in breakdown.items() if v])
        self._load()

    def _load(self) -> None:
        filters = dict(self._filters)
        hours = filters.pop("hours", 24)
        if hours:
            filters["since"] = dt.datetime.now() - dt.timedelta(hours=hours)

        if self._mode == "Audit Trail":
            filters.pop("level", None)
            filters.pop("category", None)
            entries = self.safe(self.platform.logs.audit, limit=500,
                                **filters) or []
            self.table.set_rows([
                {"values": [fmt_ts(e.ts), e.result, e.action,
                            e.entity_type or "-", e.username or "-",
                            truncate(e.detail or "", 74)],
                 "severity": (Severity.HIGH if e.result != "SUCCESS"
                              else Severity.INFO),
                 "data": {"audit": e}}
                for e in entries])
        else:
            entries = self.safe(self.platform.logs.search, limit=600,
                                **filters) or []
            self.table.set_rows([
                {"values": [fmt_ts(e.ts), e.level, e.category, e.source or "-",
                            e.username or "-", truncate(e.message, 74)],
                 "severity": _level_severity(e.level),
                 "data": {"log": e}}
                for e in entries])

    def _apply_filter(self, values: Dict[str, Any]) -> None:
        self._filters = {
            "text": values.get("text", ""),
            "level": values.get("level", ""),
            "category": values.get("category", ""),
            "hours": RANGES.get(values.get("range") or "Last 24 hours", 24),
        }
        self._load()

    # ------------------------------------------------------------- dialogs --
    def _show_entry(self, record: Dict[str, Any]) -> None:
        entry = (record or {}).get("log")
        audit = (record or {}).get("audit")
        if entry is not None:
            DetailDialog(
                self.window, f"Log entry #{entry.id}",
                properties=[("Time", fmt_ts(entry.ts)), ("Level", entry.level),
                            ("Category", entry.category),
                            ("Source", entry.source or "-"),
                            ("User", entry.username or "-"),
                            ("IP address", entry.ip_address or "-")],
                sections=[("Message", entry.message),
                          ("Details", safe_json(entry.details_json))],
                severity=_level_severity(entry.level), theme=self.theme)
        elif audit is not None:
            DetailDialog(
                self.window, f"Audit record #{audit.id}",
                properties=[("Time", fmt_ts(audit.ts)),
                            ("User", audit.username or "-"),
                            ("Action", audit.action),
                            ("Entity", f"{audit.entity_type} {audit.entity_id}"),
                            ("Result", audit.result),
                            ("IP address", audit.ip_address or "-")],
                sections=[("Detail", audit.detail or "-"),
                          ("Before", safe_json(audit.before_json)),
                          ("After", safe_json(audit.after_json))],
                severity=(Severity.HIGH if audit.result != "SUCCESS"
                          else Severity.INFO),
                theme=self.theme)

    def _export(self) -> None:
        from tkinter import filedialog

        is_audit = self._mode == "Audit Trail"
        path = filedialog.asksaveasfilename(
            parent=self.window, defaultextension=".csv",
            filetypes=[("CSV", "*.csv")],
            initialfile="audit_trail.csv" if is_audit else "application_log.csv")
        if not path:
            return
        filters = {k: v for k, v in self._filters.items() if k != "hours"}
        count = self.safe(self.platform.logs.export, path, audit=is_audit,
                          **filters)
        if count:
            self.toast(f"Exported {count} rows", title="Export complete")

    def _purge(self) -> None:
        def submit(values: Dict[str, Any]) -> None:
            days = int(values.get("days") or 90)
            removed = self.safe(self.platform.logs.purge, days)
            if removed is not None:
                self.toast(f"Removed {removed} log entries older than {days} days",
                           title="Purge complete")
                self.refresh()

        FormDialog(
            self.window, "Purge application log",
            [("days", "Delete entries older than (days)", "number", "90")],
            submit,
            description="Only the application log is affected. The audit trail "
                        "is never purged from here — an operator being able to "
                        "erase the record of their own actions would defeat it.",
            submit_text="Purge", theme=self.theme)


class ReportsView(BaseView):
    subtitle = "Professional PDF, Excel and CSV reporting"
    auto_refresh = 0

    def build(self) -> None:
        header = self.header(
            "Reports",
            "Generated reports combine assessment findings, detections, "
            "traffic analysis and the mitigation plan into one document.")
        header.add_button("Refresh", self.refresh, icon_name="refresh")

        self._build_generator()
        self._build_history()

    def _build_generator(self) -> None:
        palette = self.theme.p
        from ...services.report_service import REPORT_TYPES, FORMATS

        card = Card(self.container, "Generate a Report",
                    "Choose what to include and in which format",
                    theme=self.theme)
        card.pack(fill="x", pady=(0, 14))

        row = ctk.CTkFrame(card.body, fg_color="transparent")
        row.pack(fill="x")

        def dropdown(label: str, values: List[str], width: int = 180):
            ctk.CTkLabel(row, text=label, font=self.theme.type.tiny(),
                         text_color=palette.text_faint).pack(side="left")
            variable = ctk.StringVar(value=values[0])
            ctk.CTkOptionMenu(
                row, values=values, variable=variable, width=width, height=34,
                font=self.theme.type.small(), fg_color=palette.surface_alt,
                button_color=palette.surface_alt,
                button_hover_color=palette.surface_hover,
                text_color=palette.text, dropdown_fg_color=palette.elevated,
                dropdown_text_color=palette.text,
                dropdown_hover_color=palette.surface_hover,
                corner_radius=self.theme.radius.md).pack(side="left",
                                                         padx=(8, 18))
            return variable

        self.type_var = dropdown("REPORT", list(REPORT_TYPES.values()), 210)
        self.format_var = dropdown("FORMAT", FORMATS, 100)
        self.period_var = dropdown(
            "PERIOD", ["Last 24 hours", "Last 7 days", "Last 30 days",
                       "Last 90 days"], 150)

        self.generate_button = ctk.CTkButton(
            row, text=f"{icon('reports')}  Generate", command=self._generate,
            height=34, width=140, font=self.theme.type.body_bold(),
            fg_color=palette.accent, hover_color=palette.accent_hover,
            text_color=palette.text_inverse,
            corner_radius=self.theme.radius.md)
        self.generate_button.pack(side="left")

        self.note = ctk.CTkLabel(
            card.body,
            text=("PDF includes charts, the mitigation plan and performance "
                  "metrics. Excel gives one sheet per data set for further "
                  "analysis. CSV exports the report's primary table only."),
            font=self.theme.type.tiny(), text_color=palette.text_muted,
            anchor="w", justify="left", wraplength=900)
        self.note.pack(anchor="w", fill="x", pady=(10, 0))

    def _build_history(self) -> None:
        card = Card(self.container, "Generated Reports",
                    "Double-click to open with the system viewer",
                    theme=self.theme)
        card.pack(fill="both", expand=True)
        self.table = DataTable(
            card.body,
            [("Generated", 148, "w"), ("Title", 250, "w"), ("Type", 110, "w"),
             ("Format", 70, "w"), ("Period", 190, "w"), ("Size", 84, "w"),
             ("By", 100, "w")],
            theme=self.theme, height=15,
            on_double_click=self._open,
            context_menu=[("Open", self._open),
                          ("Show file location", self._show_location),
                          ("-", lambda _r: None),
                          ("Delete", self._delete)])
        self.table.pack(fill="both", expand=True)

    # ------------------------------------------------------------- actions --
    def _generate(self) -> None:
        from ...services.report_service import REPORT_TYPES

        report_type = next(
            (k for k, v in REPORT_TYPES.items() if v == self.type_var.get()),
            "FULL")
        days = {"Last 24 hours": 1, "Last 7 days": 7,
                "Last 30 days": 30, "Last 90 days": 90}.get(
            self.period_var.get(), 7)

        scan_id = None
        if report_type == "SCAN":
            scans = self.safe(self.platform.scans.history, limit=1) or []
            if not scans:
                self.toast("Run a scan before generating a scan report",
                           severity=Severity.MEDIUM)
                return
            scan_id = scans[0].id

        self.generate_button.configure(state="disabled", text="Generating...")

        # Report generation renders charts and walks a lot of data; on the Tk
        # thread that would visibly freeze the window.
        self.run_async(
            self.platform.reports.generate,
            self._generated,
            report_type, self.format_var.get(), days=days, scan_id=scan_id)

    def _generated(self, report) -> None:
        self.generate_button.configure(
            state="normal", text=f"{icon('reports')}  Generate")
        if report is None:
            return
        self.toast(f"{report.title} ({report.size_display})",
                   title="Report ready")
        self.refresh()

        def confirmed(yes: bool) -> None:
            if yes:
                self.safe(self.platform.reports.open_report, report.id)

        ConfirmDialog(self.window, "Report generated",
                      f"{report.title}\n\nFormat: {report.format}\n"
                      f"Size: {report.size_display}\n\nOpen it now?",
                      confirmed, confirm_text="Open", cancel_text="Later",
                      theme=self.theme)

    def refresh(self) -> None:
        reports = self.safe(self.platform.reports.history, limit=120) or []
        self.table.set_rows([
            {"values": [fmt_ts(r.generated_at), truncate(r.title, 42),
                        r.report_type, r.format,
                        f"{fmt_ts(r.period_start, '%d %b')} – "
                        f"{fmt_ts(r.period_end, '%d %b %Y')}",
                        r.size_display, r.username or "-"],
             "data": {"report": r, "id": r.id}}
            for r in reports])

    def _open(self, record: Optional[Dict[str, Any]]) -> None:
        report_id = (record or {}).get("id")
        if report_id:
            self.safe(self.platform.reports.open_report, int(report_id))

    def _show_location(self, record: Optional[Dict[str, Any]]) -> None:
        report = (record or {}).get("report")
        if report is None:
            return
        exists = bool(report.file_path and os.path.isfile(report.file_path))
        DetailDialog(
            self.window, "Report file",
            properties=[("Title", report.title), ("Format", report.format),
                        ("Size", report.size_display),
                        ("Generated", fmt_ts(report.generated_at)),
                        ("Checksum", report.checksum[:32] or "-"),
                        ("File present", "yes" if exists else "missing")],
            sections=[("Path", report.file_path or "-")], theme=self.theme,
            height=420)

    def _delete(self, record: Optional[Dict[str, Any]]) -> None:
        report = (record or {}).get("report")
        if report is None:
            return

        def confirmed(yes: bool) -> None:
            if not yes:
                return
            if self.safe(self.platform.reports.delete, report.id) is not None:
                self.toast("Report deleted")
                self.refresh()

        ConfirmDialog(self.window, "Delete report",
                      f"Delete '{report.title}' and its file?",
                      confirmed, confirm_text="Delete", danger=True,
                      theme=self.theme)


def _level_severity(level: str) -> Severity:
    return {
        "CRITICAL": Severity.CRITICAL, "ERROR": Severity.HIGH,
        "WARNING": Severity.MEDIUM, "INFO": Severity.INFO,
        "DEBUG": Severity.INFO,
    }.get(str(level).upper(), Severity.INFO)
