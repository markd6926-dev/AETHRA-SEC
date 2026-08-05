"""Intrusion detection view (Snort + heuristics)."""
from __future__ import annotations

import datetime as dt
import logging
from typing import Any, Dict, List, Optional, Sequence

import customtkinter as ctk

from ...core.constants import (
    ATTACK_LABELS,
    AttackCategory,
    MAX_LIVE_ALERT_ROWS,
    Permission,
    Severity,
    Topic,
    Verdict,
)
from ...core.event_bus import Event
from ...utils.formatters import fmt_ts, human_ago, truncate
from ..dialogs import ConfirmDialog, DetailDialog, TextViewerDialog
from ..theme import icon
from ..widgets import (
    BarChart,
    Card,
    DataTable,
    LineChart,
    SearchBar,
    StatusDot,
)
from .base import BaseView

log = logging.getLogger(__name__)

SEVERITIES = ["All", "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
CATEGORIES = ["All"] + [c.value for c in AttackCategory]
STATUSES = ["All", "NEW", "ACKNOWLEDGED", "ESCALATED", "DISMISSED"]


class DetectionView(BaseView):
    subtitle = "Snort signature matching and built-in behavioural detection"
    auto_refresh = 8.0

    def build(self) -> None:
        self._live = True
        self._filters: Dict[str, Any] = {}
        self._timeline: List[tuple] = []

        header = self.header(
            "Intrusion Detection",
            "Alerts from Snort signatures and the built-in behavioural "
            "detectors, categorised and prioritised in one stream.")
        self.live_button = header.add_button("Live: On", self._toggle_live,
                                             icon_name="activity")
        header.add_button("Detectors", self._show_detectors, icon_name="settings")
        header.add_button("Export", self._export, icon_name="export")
        header.add_button("Refresh", self.refresh, primary=True,
                          icon_name="refresh")

        self._build_status()
        self._build_charts()
        self._build_table()

    # -------------------------------------------------------------- status --
    def _build_status(self) -> None:
        palette = self.theme.p
        card = Card(self.container, theme=self.theme, padding=12)
        card.pack(fill="x", pady=(0, 12))

        row = ctk.CTkFrame(card, fg_color="transparent")
        row.pack(fill="x", padx=14, pady=10)

        self.snort_dot = StatusDot(row, "Snort", theme=self.theme)
        self.snort_dot.pack(side="left", padx=(0, 26))
        self.heuristic_dot = StatusDot(row, "Heuristic detectors",
                                       theme=self.theme)
        self.heuristic_dot.pack(side="left", padx=(0, 26))

        self._counters: Dict[str, ctk.CTkLabel] = {}
        for key, label in (("today", "Today"), ("hour", "Last hour"),
                           ("critical", "Critical"), ("new", "Unreviewed")):
            wrapper = ctk.CTkFrame(row, fg_color="transparent")
            wrapper.pack(side="left", padx=(0, 24))
            ctk.CTkLabel(wrapper, text=label.upper(),
                         font=self.theme.type.tiny(),
                         text_color=palette.text_faint).pack(anchor="w")
            value = ctk.CTkLabel(
                wrapper, text="0",
                font=(self.theme.type.family, self.theme.type.size(15), "bold"),
                text_color=palette.text)
            value.pack(anchor="w")
            self._counters[key] = value

        self.transport_label = ctk.CTkLabel(
            row, text="", font=self.theme.type.tiny(),
            text_color=palette.text_faint)
        self.transport_label.pack(side="right")

    def _build_charts(self) -> None:
        row = ctk.CTkFrame(self.container, fg_color="transparent")
        row.pack(fill="x", pady=(0, 12))
        row.grid_columnconfigure(0, weight=2, uniform="ch")
        row.grid_columnconfigure(1, weight=2, uniform="ch")
        row.grid_columnconfigure(2, weight=3, uniform="ch")

        severity = Card(row, "Severity Breakdown", "Last 24 hours",
                        theme=self.theme)
        severity.grid(row=0, column=0, sticky="nsew", padx=(0, 10))
        self.severity_chart = BarChart(severity.body, theme=self.theme,
                                       height=150, severity_colors=True)
        self.severity_chart.pack(fill="both", expand=True)

        categories = Card(row, "Attack Categories", "What is being attempted",
                          theme=self.theme)
        categories.grid(row=0, column=1, sticky="nsew", padx=(0, 10))
        self.category_chart = BarChart(categories.body, theme=self.theme,
                                       height=150, horizontal=True)
        self.category_chart.pack(fill="both", expand=True)

        timeline = Card(row, "Alert Volume", "Hourly, last 24 hours",
                        theme=self.theme)
        timeline.grid(row=0, column=2, sticky="nsew")
        self.timeline_chart = LineChart(timeline.body, theme=self.theme,
                                        height=150, y_label="alerts",
                                        color=self.theme.p.high)
        self.timeline_chart.pack(fill="both", expand=True)

    def _build_table(self) -> None:
        card = Card(self.container, "Alert Stream",
                    "Double-click an alert for detail and recommended action",
                    theme=self.theme)
        card.pack(fill="both", expand=True)

        self.search = SearchBar(
            card.body, self._apply_filter,
            placeholder="Search signature or classification",
            filters=[("severity", "Severity", SEVERITIES),
                     ("category", "Category", CATEGORIES),
                     ("status", "Status", STATUSES)],
            theme=self.theme)
        self.search.pack(fill="x", pady=(0, 10))

        self.table = DataTable(
            card.body,
            [("Time", 130, "w"), ("Severity", 84, "w"), ("Category", 132, "w"),
             ("Signature", 330, "w"), ("Source", 150, "w"),
             ("Target", 150, "w"), ("Proto", 60, "w"), ("Rule", 100, "w"),
             ("Status", 108, "w")],
            theme=self.theme, height=14, severity_column="severity",
            max_rows=MAX_LIVE_ALERT_ROWS,
            on_double_click=self._show_alert,
            context_menu=[
                ("Acknowledge", self._acknowledge),
                ("Mark true positive", lambda r: self._verdict(r, Verdict.TRUE_POSITIVE)),
                ("Mark false positive", lambda r: self._verdict(r, Verdict.FALSE_POSITIVE)),
                ("-", lambda _r: None),
                ("Show mitigation", self._show_mitigation),
                ("View raw record", self._show_raw),
            ])
        self.table.pack(fill="both", expand=True)

    # ------------------------------------------------------------- refresh --
    def refresh(self) -> None:
        stats = self.safe(self.platform.detection.statistics, 24)
        if stats is None:
            return

        engine = stats.get("engine", {})
        self.snort_dot.update_state(
            "RUNNING" if engine.get("snort_connected") else "UNAVAILABLE",
            "Connected" if engine.get("snort_connected")
            else ("Simulated" if engine.get("simulated") else "Unavailable"))
        self.heuristic_dot.update_state(
            "RUNNING" if engine.get("heuristics_enabled") else "STOPPED",
            f"{len(engine.get('detectors', []))} active"
            if engine.get("heuristics_enabled") else "Disabled")
        self.transport_label.configure(
            text=(f"Transport: {engine.get('transport', 'none')}  ·  "
                  f"Snort {engine.get('snort_alerts', 0)}  ·  "
                  f"Heuristic {engine.get('heuristic_alerts', 0)}"))

        severity = stats.get("severity", {})
        self._counters["today"].configure(text=str(stats.get("today", 0)))
        self._counters["hour"].configure(text=str(stats.get("total", 0)))
        self._counters["critical"].configure(
            text=str(severity.get("CRITICAL", 0)))
        self.severity_chart.set_data([(k, v) for k, v in severity.items() if v])
        self.category_chart.set_data([
            (ATTACK_LABELS.get(_as_category(row.get("label")), str(row.get("label"))),
             row.get("total", 0))
            for row in stats.get("categories", [])[:8]])
        self._timeline = [(str(r.get("bucket", ""))[-8:-3], float(r.get("total", 0)))
                          for r in stats.get("timeline", [])]
        self.timeline_chart.set_data(self._timeline)

        self._load_alerts()

    def _load_alerts(self) -> None:
        alerts = self.safe(self.platform.detection.alerts,
                           limit=400, **self._filters) or []
        self.table.set_rows([self._row(a) for a in alerts])
        self._counters["new"].configure(
            text=str(sum(1 for a in alerts if a.status == "NEW")))

    def _row(self, alert) -> Dict[str, Any]:
        return {
            "values": [fmt_ts(alert.ts, "%d/%m %H:%M:%S"), alert.severity,
                       ATTACK_LABELS.get(alert.attack, alert.category),
                       truncate(alert.signature, 52),
                       alert.src_display or "-", alert.dst_display or "-",
                       alert.protocol or "-", alert.rule_id, alert.status],
            "severity": alert.severity,
            "data": {"alert": alert, "id": alert.id},
        }

    def _apply_filter(self, values: Dict[str, Any]) -> None:
        self._filters = {
            "text": values.get("text", ""),
            "severity": values.get("severity", ""),
            "category": values.get("category", ""),
            "status": values.get("status", ""),
        }
        self._load_alerts()

    # -------------------------------------------------------------- events --
    def handle_events(self, events: Sequence[Event]) -> None:
        if not self._live:
            return
        for event in self.events_of(events, Topic.ALERT_RAISED):
            payload = event.payload
            if not isinstance(payload, dict):
                continue
            if not self._matches(payload):
                continue
            self.table.append({
                "values": [
                    fmt_ts(payload.get("ts"), "%d/%m %H:%M:%S"),
                    payload.get("severity", "INFO"),
                    ATTACK_LABELS.get(_as_category(payload.get("category")),
                                      str(payload.get("category", ""))),
                    truncate(payload.get("signature", ""), 52),
                    _endpoint(payload, "src"), _endpoint(payload, "dst"),
                    payload.get("protocol") or "-",
                    f"{payload.get('gid', 1)}:{payload.get('sid', '')}",
                    payload.get("status", "NEW")],
                "severity": payload.get("severity", "INFO"),
                "data": {"raw": payload, "id": payload.get("id")},
            }, at_top=True)

            current = int(self._counters["today"].cget("text") or 0)
            self._counters["today"].configure(text=str(current + 1))

        for event in self.events_of(events, Topic.IDS_STATE):
            if event.get("state"):
                self.snort_dot.update_state(
                    "RUNNING" if event.get("snort_connected", True)
                    else "UNAVAILABLE")

    def _matches(self, alert: Dict[str, Any]) -> bool:
        for key in ("severity", "category", "status"):
            wanted = self._filters.get(key)
            if wanted and str(alert.get(key, "")).upper() != wanted.upper():
                return False
        text = self._filters.get("text", "")
        if text and text.lower() not in str(alert.get("signature", "")).lower():
            return False
        return True

    def _toggle_live(self) -> None:
        self._live = not self._live
        self.live_button.configure(
            text=f"{icon('activity')}  Live: {'On' if self._live else 'Off'}")
        if self._live:
            self._load_alerts()

    # ------------------------------------------------------------- dialogs --
    def _show_alert(self, record: Dict[str, Any]) -> None:
        alert = (record or {}).get("alert")
        if alert is None:
            return
        recommendations = self.safe(self.platform.mitigations.for_alert,
                                    alert.id) or []
        sections = [("Classification", alert.classification or "-")]
        if recommendations:
            rec = recommendations[0]
            sections += [
                ("Recommended response", rec.section("immediate_action")),
                ("Why it matters", rec.section("why_dangerous")),
                ("Firewall recommendation", rec.section("firewall_recommendation")),
            ]
        sections.append(("Raw record", alert.raw or "-"))

        DetailDialog(
            self.window, truncate(alert.signature, 70),
            properties=[
                ("Alert ID", alert.id),
                ("Time", fmt_ts(alert.ts)),
                ("Source system", alert.source
                 + (" (simulated)" if alert.is_simulated else "")),
                ("Rule", alert.rule_id),
                ("Severity", alert.severity),
                ("Priority", alert.priority),
                ("Category", ATTACK_LABELS.get(alert.attack, alert.category)),
                ("Protocol", alert.protocol or "-"),
                ("Source", alert.src_display or "-"),
                ("Target", alert.dst_display or "-"),
                ("Status", alert.status),
                ("Verdict", alert.verdict or "not reviewed"),
            ],
            sections=sections, severity=alert.severity, theme=self.theme,
            actions=[("Acknowledge", lambda: self._acknowledge(record)),
                     ("Mitigation", lambda: self._show_mitigation(record))])

    def _acknowledge(self, record: Optional[Dict[str, Any]]) -> None:
        alert_id = (record or {}).get("id")
        if not alert_id:
            return
        if self.safe(self.platform.detection.acknowledge, int(alert_id)) is not None:
            self.toast("Alert acknowledged")
            self._load_alerts()

    def _verdict(self, record: Optional[Dict[str, Any]], verdict) -> None:
        alert_id = (record or {}).get("id")
        if not alert_id:
            return
        result = self.safe(self.platform.detection.set_verdict,
                           int(alert_id), verdict)
        if result is not None:
            self.toast(f"Recorded as {str(verdict).replace('_', ' ').lower()} — "
                       "this feeds the detection accuracy metrics",
                       title="Verdict saved")
            self._load_alerts()

    def _show_mitigation(self, record: Optional[Dict[str, Any]]) -> None:
        alert_id = (record or {}).get("id")
        if not alert_id:
            return
        recommendations = self.safe(self.platform.mitigations.for_alert,
                                    int(alert_id)) or []
        if not recommendations:
            self.toast("No mitigation guidance matched this alert",
                       severity=Severity.LOW)
            return
        rec = recommendations[0]
        DetailDialog(self.window, rec.title, sections=rec.sections(),
                     severity=rec.mitigation.severity, theme=self.theme,
                     height=640)

    def _show_raw(self, record: Optional[Dict[str, Any]]) -> None:
        alert = (record or {}).get("alert")
        content = alert.raw if alert else str((record or {}).get("raw", ""))
        TextViewerDialog(self.window, "Raw alert record", content or "(empty)",
                         theme=self.theme)

    def _show_detectors(self) -> None:
        detectors = self.safe(self.platform.detection.detectors) or []
        lines = [
            f"{d['name']:<20} {'enabled' if d['enabled'] else 'disabled':<10} "
            f"fired {d['fired']:<6} threshold {d.get('threshold', '-')}"
            for d in detectors]
        TextViewerDialog(
            self.window, "Behavioural Detectors",
            "These run alongside Snort and detect attacks by traffic shape\n"
            "rather than by signature, so they still work when no rule exists.\n\n"
            "Detector             State      Fired        Threshold\n"
            + "-" * 62 + "\n" + "\n".join(lines), theme=self.theme)

    def _export(self) -> None:
        from tkinter import filedialog

        from ...reporting.exporters import export_alerts_csv

        path = filedialog.asksaveasfilename(
            parent=self.window, defaultextension=".csv",
            filetypes=[("CSV", "*.csv")], initialfile="alerts.csv")
        if not path:
            return
        alerts = self.safe(self.platform.detection.alerts,
                           limit=50_000, **self._filters) or []
        count = self.safe(export_alerts_csv, alerts, path)
        if count:
            self.toast(f"Exported {count} alerts", title="Export complete")


def _as_category(value) -> AttackCategory:
    try:
        return AttackCategory(str(value).upper())
    except ValueError:
        return AttackCategory.UNKNOWN


def _endpoint(alert: Dict[str, Any], side: str) -> str:
    ip = alert.get(f"{side}_ip") or "-"
    port = alert.get(f"{side}_port")
    return f"{ip}:{port}" if port else ip
