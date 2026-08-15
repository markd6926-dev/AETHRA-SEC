"""The dashboard -- the heart of the console.

Everything on this page comes from one :meth:`DashboardService.snapshot` call
per refresh, so no two figures on screen ever disagree about what moment they
describe. Live counters (packets per second, incoming alerts) update between
refreshes from the event stream, which keeps the page feeling immediate without
hammering the database.
"""
from __future__ import annotations

import datetime as dt
import logging
from typing import Any, Dict, List, Optional, Sequence

import customtkinter as ctk

from ...core.constants import Permission, Severity, ThreatLevel, Topic
from ...core.event_bus import Event
from ...utils.formatters import (
    fmt_ts,
    human_bytes,
    human_count,
    human_ago,
    truncate,
)
from ..theme import icon
from ..widgets import (
    ActivityFeed,
    Banner,
    BarChart,
    Card,
    DataTable,
    DonutChart,
    GaugeChart,
    LineChart,
    MeterBar,
    StatusCard,
    StatusDot,
)
from .base import BaseView

log = logging.getLogger(__name__)


class DashboardView(BaseView):
    subtitle = "Unified view of assessment, monitoring, detection and response"
    auto_refresh = 5.0
    always_listen = True

    def build(self) -> None:
        self._cards: Dict[str, StatusCard] = {}
        self._traffic_points: List[tuple] = []
        self._live_pps = 0.0
        self._alerts_since_refresh = 0
        self._simulation_banner: Optional[Banner] = None

        header = self.header(
            "Security Operations Dashboard",
            "Live posture across all five pillars. Updates every five seconds.")
        if self.can(Permission.SCAN_RUN):
            header.add_button("Start Scan", self._quick_scan, icon_name="scan")
        if self.can(Permission.CAPTURE_START):
            self._capture_button = header.add_button(
                "Start Capture", self._toggle_capture, icon_name="play")
        if self.can(Permission.REPORT_GENERATE):
            header.add_button("Generate Report", self._quick_report,
                              icon_name="reports")
        header.add_button("Refresh", self.refresh, primary=True,
                          icon_name="refresh")

        self._banner_slot = ctk.CTkFrame(self.container, fg_color="transparent")
        self._banner_slot.pack(fill="x")

        scroll = ctk.CTkScrollableFrame(
            self.container, fg_color="transparent",
            scrollbar_button_color=self.theme.p.border_strong,
            scrollbar_button_hover_color=self.theme.p.text_faint)
        scroll.pack(fill="both", expand=True)
        self._scroll = scroll

        self._build_cards(scroll)
        self._build_row_two(scroll)
        self._build_row_three(scroll)
        self._build_row_four(scroll)

    # -------------------------------------------------------------- rows --
    def _build_cards(self, master) -> None:
        row = ctk.CTkFrame(master, fg_color="transparent")
        row.pack(fill="x", pady=(0, 14))
        for index in range(6):
            row.grid_columnconfigure(index, weight=1, uniform="cards")

        specs = [
            ("threat_level", "Threat Level", "shield", "threats"),
            ("open_threats", "Open Threats", "alert", "threats"),
            ("alerts_today", "Alerts Today", "bell", "ids"),
            ("live_traffic", "Live Traffic", "activity", "traffic"),
            ("active_hosts", "Active Devices", "server", "hosts"),
            ("vulnerabilities", "Open Findings", "bug", "vulnerability"),
        ]
        for index, (key, label, glyph, target) in enumerate(specs):
            card = StatusCard(
                row, label, "-", detail="", icon_name=glyph, theme=self.theme,
                on_click=lambda t=target: self.window.show_view(t))
            card.grid(row=0, column=index, sticky="ew",
                      padx=(0 if index == 0 else 6, 0))
            self._cards[key] = card

    def _build_row_two(self, master) -> None:
        row = ctk.CTkFrame(master, fg_color="transparent")
        row.pack(fill="x", pady=(0, 14))
        row.grid_columnconfigure(0, weight=3, uniform="r2")
        row.grid_columnconfigure(1, weight=2, uniform="r2")
        row.grid_columnconfigure(2, weight=2, uniform="r2")

        traffic = Card(row, "Network Activity",
                       "Packets per second over the last 30 minutes",
                       theme=self.theme)
        traffic.grid(row=0, column=0, sticky="nsew", padx=(0, 10))
        self.traffic_chart = LineChart(traffic.body, theme=self.theme,
                                       height=190, y_label="pps")
        self.traffic_chart.pack(fill="both", expand=True)

        posture = Card(row, "Threat Posture", "Weighted index of open threats",
                       theme=self.theme)
        posture.grid(row=0, column=1, sticky="nsew", padx=(0, 10))
        self.gauge = GaugeChart(posture.body, theme=self.theme, height=170,
                                label="RISK INDEX")
        self.gauge.pack(fill="both", expand=True)
        self.posture_note = ctk.CTkLabel(
            posture.body, text="", font=self.theme.type.tiny(),
            text_color=self.theme.p.text_faint, wraplength=210,
            justify="center")
        self.posture_note.pack(pady=(2, 0))

        protocols = Card(row, "Protocol Distribution",
                         "Share of observed traffic", theme=self.theme)
        protocols.grid(row=0, column=2, sticky="nsew")
        self.protocol_chart = DonutChart(protocols.body, theme=self.theme,
                                         height=190, centre_label="packets")
        self.protocol_chart.pack(fill="both", expand=True)

    def _build_row_three(self, master) -> None:
        row = ctk.CTkFrame(master, fg_color="transparent")
        row.pack(fill="x", pady=(0, 14))
        row.grid_columnconfigure(0, weight=2, uniform="r3")
        row.grid_columnconfigure(1, weight=2, uniform="r3")
        row.grid_columnconfigure(2, weight=3, uniform="r3")

        severity = Card(row, "Alert Severity", "Today's detections",
                        theme=self.theme)
        severity.grid(row=0, column=0, sticky="nsew", padx=(0, 10))
        self.severity_chart = BarChart(severity.body, theme=self.theme,
                                       height=170, severity_colors=True)
        self.severity_chart.pack(fill="both", expand=True)

        attackers = Card(row, "Top Attacking Sources",
                         "Most active sources today", theme=self.theme)
        attackers.grid(row=0, column=1, sticky="nsew", padx=(0, 10))
        self.attacker_chart = BarChart(attackers.body, theme=self.theme,
                                       height=170, horizontal=True)
        self.attacker_chart.pack(fill="both", expand=True)

        timeline = Card(row, "Alert Timeline", "Last 24 hours by hour",
                        theme=self.theme)
        timeline.grid(row=0, column=2, sticky="nsew")
        self.timeline_chart = LineChart(timeline.body, theme=self.theme,
                                        height=170, y_label="alerts",
                                        color=self.theme.p.high)
        self.timeline_chart.pack(fill="both", expand=True)

    def _build_row_four(self, master) -> None:
        row = ctk.CTkFrame(master, fg_color="transparent")
        row.pack(fill="both", expand=True)
        row.grid_columnconfigure(0, weight=3, uniform="r4")
        row.grid_columnconfigure(1, weight=2, uniform="r4")

        left = ctk.CTkFrame(row, fg_color="transparent")
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 10))

        threats = Card(left, "Priority Threats",
                       "Highest risk, requiring action", theme=self.theme,
                       actions=[("View all",
                                 lambda: self.window.show_view("threats"))])
        threats.pack(fill="both", expand=True, pady=(0, 12))
        self.threat_table = DataTable(
            threats.body,
            [("Severity", 88, "w"), ("Risk", 56, "center"),
             ("Signals", 66, "center"), ("Threat", 300, "w"),
             ("Source", 120, "w"), ("Target", 120, "w"), ("Seen", 86, "w")],
            theme=self.theme, height=7, severity_column="severity",
            on_double_click=self._open_threat)
        self.threat_table.pack(fill="both", expand=True)

        vulns = Card(left, "Recent Findings",
                     "Latest vulnerability assessment results", theme=self.theme,
                     actions=[("View all",
                               lambda: self.window.show_view("vulnerability"))])
        vulns.pack(fill="both", expand=True)
        self.vuln_table = DataTable(
            vulns.body,
            [("Severity", 88, "w"), ("CVSS", 52, "center"),
             ("Host", 130, "w"), ("Finding", 400, "w")],
            theme=self.theme, height=6, severity_column="severity")
        self.vuln_table.pack(fill="both", expand=True)

        right = ctk.CTkFrame(row, fg_color="transparent")
        right.grid(row=0, column=1, sticky="nsew")

        health = Card(right, "System Health", "Platform and host resources",
                      theme=self.theme)
        health.pack(fill="x", pady=(0, 12))
        self.cpu_meter = MeterBar(health.body, "CPU", theme=self.theme)
        self.cpu_meter.pack(fill="x", pady=3)
        self.memory_meter = MeterBar(health.body, "Memory", theme=self.theme)
        self.memory_meter.pack(fill="x", pady=3)
        self.disk_meter = MeterBar(health.body, "Disk", theme=self.theme)
        self.disk_meter.pack(fill="x", pady=3)

        ctk.CTkFrame(health.body, fg_color=self.theme.p.border,
                     height=1).pack(fill="x", pady=10)
        self._service_dots: Dict[str, StatusDot] = {}
        for key, label in (("capture", "Traffic Monitor"),
                           ("ids", "Intrusion Detection"),
                           ("correlation", "Threat Correlation"),
                           ("health", "System Health"),
                           ("scan", "Vulnerability Assessment")):
            dot = StatusDot(health.body, label, theme=self.theme)
            dot.pack(fill="x", pady=1)
            self._service_dots[key] = dot

        self.db_label = ctk.CTkLabel(
            health.body, text="", font=self.theme.type.tiny(),
            text_color=self.theme.p.text_faint, anchor="w", justify="left")
        self.db_label.pack(anchor="w", fill="x", pady=(8, 0))

        activity = Card(right, "Recent Activity", "Live platform events",
                        theme=self.theme,
                        actions=[("Logs", lambda: self.window.show_view("logs"))])
        activity.pack(fill="both", expand=True)
        self.feed = ActivityFeed(activity.body, theme=self.theme, max_items=25)
        self.feed.pack(fill="both", expand=True)

    # ------------------------------------------------------------ refresh --
    def refresh(self) -> None:
        snapshot = self.safe(self.platform.dashboard.snapshot)
        if snapshot is None:
            return
        self._alerts_since_refresh = 0
        self._render(snapshot)
        self.platform.dashboard.record_status(snapshot)

    def _render(self, snap) -> None:
        for spec in snap.cards():
            card = self._cards.get(spec["key"])
            if card is not None:
                card.update_values(spec["value"], spec["detail"],
                                   spec["severity"])

        if self._live_pps:
            self._cards["live_traffic"].update_values(
                f"{self._live_pps:.0f} pps", human_bytes(snap.bytes_total))

        self._render_simulation_banner(snap)

        self._traffic_points = list(snap.traffic_series)[-120:]
        self.traffic_chart.set_data(self._traffic_points)

        self.gauge.set_data(snap.threat_score)
        level = snap.threat_level
        self.posture_note.configure(
            text=f"{level.label} — {snap.open_threats} open, "
                 f"{snap.critical_threats} critical",
            text_color=self.theme.threat_level(level))

        self.protocol_chart.set_data(snap.protocol_distribution)
        self.severity_chart.set_data(
            [(k, v) for k, v in snap.alert_severity.items() if v])
        self.attacker_chart.set_data(
            [(row.get("label", "?"), row.get("total", 0))
             for row in snap.top_attackers[:7]])
        self.timeline_chart.set_data(snap.alert_timeline[-24:])

        self.threat_table.set_rows([
            {"values": [t.severity, f"{t.risk_score:.0f}", t.signal_badge,
                        truncate(t.title, 52), t.src_ip or "-",
                        t.dst_ip or "-", human_ago(t.last_seen)],
             "severity": t.severity, "data": {"id": t.id}}
            for t in snap.recent_threats])

        self.vuln_table.set_rows([
            {"values": [v.get("severity", "INFO"), v.get("cvss_score") or "-",
                        v.get("ip_address") or "-",
                        truncate(v.get("title", ""), 62)],
             "severity": v.get("severity", "INFO"), "data": v}
            for v in snap.recent_vulnerabilities])

        self.cpu_meter.set_value(snap.cpu_percent)
        self.memory_meter.set_value(snap.memory_percent)
        self.disk_meter.set_value(snap.disk_percent)

        for entry in snap.services:
            dot = self._service_dots.get(entry.get("name", ""))
            if dot is None:
                continue
            state = entry.get("state", "STOPPED")
            detail = state.title()
            if entry.get("simulated") and state == "RUNNING":
                detail = "Simulated"
            dot.update_state(state, detail)

        info = snap.db_info or {}
        self.db_label.configure(
            text=(f"Database: {info.get('dialect', '?')} · "
                  f"{human_bytes(info.get('size_bytes', 0))} · "
                  f"{human_count(info.get('queries', 0))} queries"))

        self.feed.set_items([
            {"title": entry.message,
             "severity": _log_severity(entry.level),
             "source": entry.category,
             "ts": entry.ts,
             "detail": entry.username or entry.source}
            for entry in snap.recent_logs])

        if hasattr(self, "_capture_button"):
            running = snap.capture_status == "RUNNING"
            self._capture_button.configure(
                text=f"{icon('stop') if running else icon('play')}  "
                     f"{'Stop Capture' if running else 'Start Capture'}")

    def _render_simulation_banner(self, snap) -> None:
        if self._simulation_banner is not None:
            self._simulation_banner.destroy()
            self._simulation_banner = None
        # Two different facts, previously run together into one sentence that
        # read as "all of this is fake": which subsystems are generating data,
        # and how much generated data is already stored. The SQLite fallback
        # belongs to neither -- it is a real database holding real rows, and
        # naming it here made operators distrust genuine observations.
        parts = []
        if snap.simulated_subsystems:
            parts.append(
                "Generating data instead of observing: "
                + ", ".join(snap.simulated_subsystems)
                + ". Install the missing tools for live results.")
        if snap.demo_rows:
            parts.append(
                f"The database still holds {snap.demo_rows:,} generated "
                f"records from the first-run demo dataset. They describe an "
                f"invented network, not yours — clear them with  run.bat clean.")
        if not parts:
            return

        self._simulation_banner = Banner(
            self._banner_slot,
            "  ".join(parts) + "  Every generated row is stamped SIMULATED, "
                               "in the database and in reports.",
            severity=Severity.MEDIUM, theme=self.theme,
            action=("Diagnostics", lambda: self.window.show_view("settings")))
        self._simulation_banner.pack(fill="x", pady=(0, 12))

    # ------------------------------------------------------------- events --
    def handle_events(self, events: Sequence[Event]) -> None:
        if not self.winfo_ismapped():
            return

        for event in self.events_of(events, Topic.CAPTURE_STATS):
            self._live_pps = float(event.get("pps") or 0)
            self._cards["live_traffic"].update_values(
                f"{self._live_pps:.0f} pps",
                human_bytes(event.get("bytes") or 0))
            stamp = dt.datetime.now().strftime("%H:%M:%S")
            self._traffic_points.append((stamp, self._live_pps))
            self._traffic_points = self._traffic_points[-120:]
            self.traffic_chart.set_data(self._traffic_points)
            counts = event.get("protocol_counts")
            if counts:
                self.protocol_chart.set_data(counts)

        alerts = self.events_of(events, Topic.ALERT_RAISED)
        for event in alerts:
            self._alerts_since_refresh += 1
            self.feed.prepend({
                "title": truncate(event.get("signature", "Alert"), 70),
                "severity": event.get("severity", Severity.INFO),
                "source": event.get("source", "IDS"),
                "ts": dt.datetime.now(),
                "detail": f"{event.get('src_ip', '')} → {event.get('dst_ip', '')}",
            })
        if alerts:
            card = self._cards["alerts_today"]
            card.update_values(detail=f"+{self._alerts_since_refresh} since refresh")

        for event in self.events_of(events, Topic.THREAT_RAISED,
                                    Topic.THREAT_UPDATED):
            self.feed.prepend({
                "title": truncate(event.get("title", "Threat"), 70),
                "severity": event.get("severity", Severity.MEDIUM),
                "source": "CORRELATION",
                "ts": dt.datetime.now(),
                "detail": f"risk {event.get('risk_score', 0)}",
            })

        for event in self.events_of(events, Topic.SERVICE_STATE):
            dot = self._service_dots.get(event.get("service", ""))
            if dot is not None:
                dot.update_state(event.get("state", "STOPPED"))

        for event in self.events_of(events, Topic.HEALTH_TICK):
            self.cpu_meter.set_value(float(event.get("cpu_percent") or 0))
            self.memory_meter.set_value(float(event.get("memory_percent") or 0))
            self.disk_meter.set_value(float(event.get("disk_percent") or 0))

    # ------------------------------------------------------ quick actions --
    def _quick_scan(self) -> None:
        self.window.show_view("vulnerability")

    def _toggle_capture(self) -> None:
        if self.platform.capture_engine.is_running:
            self.safe(self.platform.monitor.stop)
            self.toast("Packet capture stopped")
        else:
            started = self.safe(self.platform.monitor.start)
            if started:
                self.toast("Packet capture started",
                           title=("Simulation mode"
                                  if self.platform.capture_engine.is_simulated
                                  else ""))
        self.refresh()

    def _quick_report(self) -> None:
        self.window.show_view("reports")

    def _open_threat(self, record: Dict[str, Any]) -> None:
        threat_id = (record or {}).get("id")
        if threat_id:
            self.window.open_threat(int(threat_id))


def _log_severity(level: str) -> Severity:
    return {
        "CRITICAL": Severity.CRITICAL,
        "ERROR": Severity.HIGH,
        "WARNING": Severity.MEDIUM,
        "INFO": Severity.INFO,
        "DEBUG": Severity.INFO,
    }.get(str(level).upper(), Severity.INFO)
