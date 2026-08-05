"""Threat analysis view.

The most important screen in the platform. It shows not just *what* was
detected but *why the system believes it* -- the evidence from each subsystem,
the confidence that corroboration earns, and the mitigation that follows.
"""
from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional, Sequence

import customtkinter as ctk

from ...core.constants import (
    ATTACK_LABELS,
    AttackCategory,
    Permission,
    Severity,
    ThreatStatus,
    Topic,
    Verdict,
)
from ...core.event_bus import Event
from ...utils.formatters import fmt_ts, human_ago, safe_json, truncate
from ..dialogs import ConfirmDialog, DetailDialog, FormDialog, TextViewerDialog
from ..theme import icon
from ..widgets import (
    BarChart,
    Card,
    DataTable,
    KeyValueList,
    SearchBar,
    SeverityBadge,
)
from .base import BaseView

log = logging.getLogger(__name__)

SEVERITIES = ["All", "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
STATUSES = ["All", "NEW", "INVESTIGATING", "MITIGATED", "RESOLVED",
            "FALSE_POSITIVE"]
CATEGORIES = ["All"] + [c.value for c in AttackCategory]

SIGNAL_NAMES = {
    "SCAN": "Vulnerability assessment",
    "TRAFFIC": "Traffic monitoring",
    "HEURISTIC": "Behavioural detection",
    "IDS": "Intrusion detection",
}


class ThreatsView(BaseView):
    subtitle = "Correlated findings with evidence, confidence and response"
    auto_refresh = 10.0

    def build(self) -> None:
        self._filters: Dict[str, Any] = {"open_only": True}
        self._current: Optional[Any] = None

        header = self.header(
            "Threat Analysis",
            "Findings the correlation engine assembled from vulnerability "
            "assessment, traffic monitoring and intrusion detection together.")
        self.open_toggle = header.add_button("Showing: Open", self._toggle_open,
                                             icon_name="filter")
        header.add_button("Export", self._export, icon_name="export")
        header.add_button("Refresh", self.refresh, primary=True,
                          icon_name="refresh")

        self._build_summary()
        self._build_body()

    # ------------------------------------------------------------- summary --
    def _build_summary(self) -> None:
        row = ctk.CTkFrame(self.container, fg_color="transparent")
        row.pack(fill="x", pady=(0, 12))
        row.grid_columnconfigure(0, weight=3, uniform="sum")
        row.grid_columnconfigure(1, weight=2, uniform="sum")
        row.grid_columnconfigure(2, weight=2, uniform="sum")

        palette = self.theme.p
        counters = Card(row, "Open Threats", "By severity", theme=self.theme)
        counters.grid(row=0, column=0, sticky="nsew", padx=(0, 10))
        self.severity_chart = BarChart(counters.body, theme=self.theme,
                                       height=118, severity_colors=True)
        self.severity_chart.pack(fill="both", expand=True)

        categories = Card(row, "By Category", "What kind of activity",
                          theme=self.theme)
        categories.grid(row=0, column=1, sticky="nsew", padx=(0, 10))
        self.category_chart = BarChart(categories.body, theme=self.theme,
                                       height=118, horizontal=True)
        self.category_chart.pack(fill="both", expand=True)

        corroboration = Card(row, "Corroboration",
                             "How many subsystems agree", theme=self.theme)
        corroboration.grid(row=0, column=2, sticky="nsew")
        self.corroboration_chart = BarChart(corroboration.body, theme=self.theme,
                                            height=118)
        self.corroboration_chart.pack(fill="both", expand=True)

    # ---------------------------------------------------------------- body --
    def _build_body(self) -> None:
        body = ctk.CTkFrame(self.container, fg_color="transparent")
        body.pack(fill="both", expand=True)
        body.grid_columnconfigure(0, weight=3, uniform="tb")
        body.grid_columnconfigure(1, weight=3, uniform="tb")
        body.grid_rowconfigure(0, weight=1)

        left = Card(body, "Threats",
                    "Select a threat to see its evidence and response",
                    theme=self.theme)
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 10))

        self.search = SearchBar(
            left.body, self._apply_filter, placeholder="Search threats",
            filters=[("severity", "Severity", SEVERITIES),
                     ("status", "Status", STATUSES),
                     ("category", "Category", CATEGORIES)],
            theme=self.theme)
        self.search.pack(fill="x", pady=(0, 10))

        self.table = DataTable(
            left.body,
            [("Severity", 78, "w"), ("Risk", 46, "center"),
             ("Conf", 46, "center"), ("Signals", 56, "center"),
             ("Threat", 230, "w"), ("Source", 106, "w"),
             ("Status", 96, "w"), ("Last seen", 78, "w")],
            theme=self.theme, height=16, severity_column="severity",
            on_select=self._select,
            context_menu=[
                ("Mark investigating",
                 lambda r: self._set_status(r, ThreatStatus.INVESTIGATING)),
                ("Mark mitigated",
                 lambda r: self._set_status(r, ThreatStatus.MITIGATED)),
                ("Mark resolved",
                 lambda r: self._set_status(r, ThreatStatus.RESOLVED)),
                ("-", lambda _r: None),
                ("True positive",
                 lambda r: self._verdict(r, Verdict.TRUE_POSITIVE)),
                ("False positive",
                 lambda r: self._verdict(r, Verdict.FALSE_POSITIVE)),
                ("-", lambda _r: None),
                ("View evidence JSON", self._show_evidence_json),
            ])
        self.table.pack(fill="both", expand=True)

        self.detail = ctk.CTkScrollableFrame(
            body, fg_color="transparent",
            scrollbar_button_color=self.theme.p.border_strong)
        self.detail.grid(row=0, column=1, sticky="nsew")
        self._render_placeholder()

    def _render_placeholder(self) -> None:
        for child in self.detail.winfo_children():
            child.destroy()
        self.empty(self.detail, "No threat selected",
                   "Choose a threat from the list to see the evidence behind "
                   "it and the recommended response.",
                   icon_name="threats").pack(fill="both", expand=True)

    # ------------------------------------------------------------- refresh --
    def refresh(self) -> None:
        stats = self.safe(self.platform.threats.statistics)
        if stats is not None:
            self.severity_chart.set_data(
                [(k, v) for k, v in stats.get("severity", {}).items() if v])
            self.category_chart.set_data([
                (ATTACK_LABELS.get(_as_category(row.get("label")),
                                   str(row.get("label"))), row.get("total", 0))
                for row in stats.get("categories", [])[:7]])

        threats = self._load()
        buckets = {"1 signal": 0, "2 signals": 0, "3 signals": 0}
        for threat in threats:
            count = threat.signal_count
            if count >= 3:
                buckets["3 signals"] += 1
            elif count == 2:
                buckets["2 signals"] += 1
            elif count == 1:
                buckets["1 signal"] += 1
        self.corroboration_chart.set_data(list(buckets.items()))

    def _load(self) -> List[Any]:
        threats = self.safe(self.platform.threats.threats,
                            limit=300, **self._filters) or []
        self.table.set_rows([
            {"values": [t.severity, f"{t.risk_score:.0f}", f"{t.confidence}%",
                        t.signal_badge, truncate(t.title, 46),
                        t.src_ip or "-", _short_status(t.status),
                        human_ago(t.last_seen)],
             "severity": t.severity, "data": {"threat": t, "id": t.id}}
            for t in threats])
        return threats

    def _apply_filter(self, values: Dict[str, Any]) -> None:
        self._filters = {
            "text": values.get("text", ""),
            "severity": values.get("severity", ""),
            "status": values.get("status", ""),
            "category": values.get("category", ""),
            "open_only": self._filters.get("open_only", True)
                         and not values.get("status"),
        }
        self._load()

    def _toggle_open(self) -> None:
        self._filters["open_only"] = not self._filters.get("open_only", True)
        self.open_toggle.configure(
            text=f"{icon('filter')}  Showing: "
                 f"{'Open' if self._filters['open_only'] else 'All'}")
        self._load()

    # -------------------------------------------------------------- detail --
    def select_threat(self, threat_id: int) -> None:
        self._render_detail(threat_id)

    def _select(self, record: Dict[str, Any]) -> None:
        threat_id = (record or {}).get("id")
        if threat_id:
            self._render_detail(int(threat_id))

    def _render_detail(self, threat_id: int) -> None:
        detail = self.safe(self.platform.threats.detail, threat_id)
        if detail is None:
            return
        threat = detail["threat"]
        self._current = threat
        palette = self.theme.p

        for child in self.detail.winfo_children():
            child.destroy()

        # --- headline -----------------------------------------------------
        head = Card(self.detail, theme=self.theme)
        head.pack(fill="x", pady=(0, 10))
        top = ctk.CTkFrame(head, fg_color="transparent")
        top.pack(fill="x", padx=14, pady=(14, 6))
        ctk.CTkLabel(top, text=threat.title, font=self.theme.type.h2(),
                     text_color=palette.text, anchor="w", justify="left",
                     wraplength=420).pack(side="left", fill="x", expand=True)
        SeverityBadge(top, threat.severity, theme=self.theme).pack(side="right")

        metrics = ctk.CTkFrame(head, fg_color="transparent")
        metrics.pack(fill="x", padx=14, pady=(0, 12))
        for label, value, colour in (
            ("RISK", f"{threat.risk_score:.0f}/100",
             self.theme.severity(threat.severity)),
            ("CONFIDENCE", f"{threat.confidence}%", palette.accent_text),
            ("SIGNALS", f"{threat.signal_count}/3", palette.text),
            ("ALERTS", str(threat.alert_count), palette.text),
        ):
            cell = ctk.CTkFrame(metrics, fg_color="transparent")
            cell.pack(side="left", padx=(0, 26))
            ctk.CTkLabel(cell, text=label, font=self.theme.type.tiny(),
                         text_color=palette.text_faint).pack(anchor="w")
            ctk.CTkLabel(
                cell, text=value,
                font=(self.theme.type.family, self.theme.type.size(15), "bold"),
                text_color=colour).pack(anchor="w")

        # --- what the system concluded, and why ---------------------------
        if threat.narrative:
            narrative = Card(self.detail, "Analysis",
                             "How the correlation engine reached this conclusion",
                             theme=self.theme)
            narrative.pack(fill="x", pady=(0, 10))
            ctk.CTkLabel(narrative.body, text=threat.narrative,
                         font=self.theme.type.small(),
                         text_color=palette.text, anchor="w", justify="left",
                         wraplength=440).pack(anchor="w", fill="x")

        # --- the three pillars --------------------------------------------
        signals = Card(self.detail, "Corroborating Evidence",
                       "Independent subsystems that support this finding",
                       theme=self.theme)
        signals.pack(fill="x", pady=(0, 10))

        pillars = ctk.CTkFrame(signals.body, fg_color="transparent")
        pillars.pack(fill="x", pady=(0, 10))
        for label, active in (("Assessment", threat.scan_signal),
                              ("Traffic", threat.traffic_signal),
                              ("Detection", threat.ids_signal)):
            chip = ctk.CTkLabel(
                pillars, text=f" {icon('check') if active else '—'} {label} ",
                font=self.theme.type.tiny(),
                text_color=palette.success if active else palette.text_faint,
                fg_color=palette.surface_alt,
                corner_radius=self.theme.radius.pill, height=24)
            chip.pack(side="left", padx=(0, 8))

        for item in detail["evidence"]:
            row = ctk.CTkFrame(signals.body, fg_color="transparent")
            row.pack(fill="x", pady=3)
            ctk.CTkLabel(
                row, text=SIGNAL_NAMES.get(item.evidence_type,
                                           item.evidence_type),
                font=self.theme.type.tiny(), text_color=palette.accent_text,
                width=140, anchor="w").pack(side="left", anchor="n")
            ctk.CTkLabel(row, text=item.description,
                         font=self.theme.type.small(),
                         text_color=palette.text_muted, anchor="w",
                         justify="left", wraplength=300).pack(
                side="left", fill="x", expand=True)

        # --- context ------------------------------------------------------
        context = Card(self.detail, "Details", theme=self.theme)
        context.pack(fill="x", pady=(0, 10))
        KeyValueList(context.body, [
            ("Threat ID", f"#{threat.id}"),
            ("Category", ATTACK_LABELS.get(threat.attack, threat.category)),
            ("Knowledge-base key", threat.threat_key),
            ("Correlation rule", threat.correlation_rule or "-"),
            ("Source", threat.src_ip or "-"),
            ("Target", threat.dst_ip or "-"),
            ("Port", threat.target_port or "-"),
            ("Protocol", threat.protocol or "-"),
            ("First seen", fmt_ts(threat.first_seen)),
            ("Last seen", fmt_ts(threat.last_seen)),
            ("Related alerts", len(detail["alerts"])),
            ("Packets observed", threat.packet_count),
            ("Status", threat.status),
            ("Verdict", threat.verdict or "not reviewed"),
        ], theme=self.theme, key_width=140).pack(fill="x")

        # --- what to do about it ------------------------------------------
        for index, rec in enumerate(detail["mitigations"]):
            card = Card(self.detail,
                        f"Recommended Response {index + 1}: {rec.title}",
                        rec.reason, theme=self.theme)
            card.pack(fill="x", pady=(0, 10))
            for heading, content in rec.sections():
                if not content:
                    continue
                ctk.CTkLabel(card.body, text=heading.upper(),
                             font=self.theme.type.tiny(),
                             text_color=palette.accent_text, anchor="w").pack(
                    anchor="w", pady=(8, 2), fill="x")
                mono = heading.lower().startswith(("reference command",
                                                   "firewall"))
                frame = ctk.CTkFrame(
                    card.body,
                    fg_color=palette.surface_alt if mono else "transparent",
                    corner_radius=self.theme.radius.sm)
                frame.pack(fill="x")
                ctk.CTkLabel(
                    frame, text=content,
                    font=(self.theme.type.code_small() if mono
                          else self.theme.type.small()),
                    text_color=palette.accent_text if mono else palette.text,
                    anchor="w", justify="left", wraplength=430).pack(
                    anchor="w", fill="x",
                    padx=10 if mono else 0, pady=8 if mono else 0)

            ctk.CTkButton(
                card.body, text=f"{icon('check')}  Mark as applied",
                command=lambda r=rec: self._mark_applied(threat.id, r),
                height=30, font=self.theme.type.small(),
                fg_color=palette.surface_alt, hover_color=palette.surface_hover,
                text_color=palette.text, border_width=1,
                border_color=palette.border,
                corner_radius=self.theme.radius.md).pack(anchor="w",
                                                         pady=(12, 0))

        # --- actions ------------------------------------------------------
        actions = ctk.CTkFrame(self.detail, fg_color="transparent")
        actions.pack(fill="x", pady=(2, 14))
        if self.can(Permission.THREAT_MANAGE):
            for label, status, primary in (
                ("Investigating", ThreatStatus.INVESTIGATING, False),
                ("Mitigated", ThreatStatus.MITIGATED, False),
                ("Resolved", ThreatStatus.RESOLVED, True),
            ):
                ctk.CTkButton(
                    actions, text=label,
                    command=lambda s=status: self._set_status(
                        {"id": threat.id}, s),
                    height=32, font=self.theme.type.small(),
                    fg_color=palette.accent if primary else palette.surface_alt,
                    hover_color=(palette.accent_hover if primary
                                 else palette.surface_hover),
                    text_color=(palette.text_inverse if primary
                                else palette.text),
                    corner_radius=self.theme.radius.md).pack(side="left",
                                                             padx=(0, 8))
            ctk.CTkButton(
                actions, text="False positive",
                command=lambda: self._verdict({"id": threat.id},
                                              Verdict.FALSE_POSITIVE),
                height=32, font=self.theme.type.small(),
                fg_color="transparent", hover_color=palette.surface_hover,
                text_color=palette.text_muted, border_width=1,
                border_color=palette.border,
                corner_radius=self.theme.radius.md).pack(side="left")

    # -------------------------------------------------------------- actions --
    def _set_status(self, record: Optional[Dict[str, Any]], status) -> None:
        threat_id = (record or {}).get("id")
        if not threat_id:
            return

        def apply(notes: str = "") -> None:
            if self.safe(self.platform.threats.set_status,
                         int(threat_id), status, notes) is not None:
                self.toast(f"Threat marked {str(status).replace('_', ' ').lower()}")
                self.refresh()
                self._render_detail(int(threat_id))

        if str(status) in (str(ThreatStatus.RESOLVED),
                           str(ThreatStatus.MITIGATED)):
            FormDialog(
                self.window, f"Mark threat #{threat_id} {str(status).lower()}",
                [("notes", "Resolution notes", "multiline", 110)],
                lambda values: apply(values.get("notes", "")),
                description="Record what was done. This is written to the "
                            "audit trail and appears in reports.",
                submit_text="Save", theme=self.theme)
        else:
            apply()

    def _verdict(self, record: Optional[Dict[str, Any]], verdict) -> None:
        threat_id = (record or {}).get("id")
        if not threat_id:
            return

        def apply(values: Dict[str, Any]) -> None:
            if self.safe(self.platform.threats.set_verdict, int(threat_id),
                         verdict, values.get("notes", "")) is not None:
                self.toast("Verdict recorded — detection accuracy metrics "
                           "updated", title="Thank you")
                self.refresh()

        FormDialog(
            self.window, f"Mark as {str(verdict).replace('_', ' ').lower()}",
            [("notes", "Why?", "multiline", 90)], apply,
            description="Analyst verdicts are the only ground truth the "
                        "platform has. They drive the precision, recall and "
                        "false-positive figures in the reports.",
            submit_text="Record", theme=self.theme)

    def _mark_applied(self, threat_id: int, rec) -> None:
        def apply(values: Dict[str, Any]) -> None:
            if self.safe(self.platform.mitigations.mark_applied,
                         threat_id, rec.mitigation.id,
                         values.get("notes", "")) is not None:
                self.toast("Recorded as applied", title="Mitigation tracked")

        FormDialog(
            self.window, f"Applied: {truncate(rec.title, 40)}",
            [("notes", "What did you change?", "multiline", 110)], apply,
            description="Recording what was actually done makes the next "
                        "report a record of work rather than a list of "
                        "problems.",
            submit_text="Record", theme=self.theme)

    def _show_evidence_json(self, record: Optional[Dict[str, Any]]) -> None:
        threat = (record or {}).get("threat")
        if threat is None:
            return
        import json

        try:
            content = json.dumps(threat.evidence_json, indent=2, default=str)
        except Exception:
            content = safe_json(threat.evidence_json)
        TextViewerDialog(self.window, f"Evidence for threat #{threat.id}",
                         content, theme=self.theme)

    # --------------------------------------------------------------- events --
    def handle_events(self, events: Sequence[Event]) -> None:
        if self.events_of(events, Topic.THREAT_RAISED, Topic.THREAT_UPDATED):
            self._load()

    def _export(self) -> None:
        from tkinter import filedialog

        from ...reporting.exporters import export_threats_csv

        path = filedialog.asksaveasfilename(
            parent=self.window, defaultextension=".csv",
            filetypes=[("CSV", "*.csv")], initialfile="threats.csv")
        if not path:
            return
        threats = self.safe(self.platform.threats.threats,
                            limit=10_000, **self._filters) or []
        count = self.safe(export_threats_csv, threats, path)
        if count:
            self.toast(f"Exported {count} threats", title="Export complete")


def _as_category(value) -> AttackCategory:
    try:
        return AttackCategory(str(value).upper())
    except ValueError:
        return AttackCategory.UNKNOWN


def _short_status(status: str) -> str:
    """Table-width labels. The detail pane always shows the full status."""
    return {
        "INVESTIGATING": "Investigating",
        "FALSE_POSITIVE": "False pos.",
        "MITIGATED": "Mitigated",
        "RESOLVED": "Resolved",
        "NEW": "New",
    }.get(str(status).upper(), str(status).title())
