"""Mitigation knowledge-base browser and editor."""
from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

import customtkinter as ctk

from ...core.constants import AttackCategory, Permission, Severity
from ...utils.formatters import fmt_ts, truncate
from ..dialogs import ConfirmDialog, FormDialog
from ..theme import icon
from ..widgets import Card, DataTable, MeterBar, SearchBar
from .base import BaseView

log = logging.getLogger(__name__)

SEVERITIES = ["All", "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]

FIELD_SPECS = [
    ("threat_key", "Threat key (unique identifier)", "text",
     "e.g. EXPOSED_MQTT"),
    ("title", "Title", "text", "Short description of the exposure"),
    ("category", "Category", "choice", [c.value for c in AttackCategory]),
    ("severity", "Severity", "choice",
     ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]),
    ("explanation", "Explanation — what is this?", "multiline", 80),
    ("why_dangerous", "Why it is dangerous", "multiline", 80),
    ("immediate_action", "Immediate action", "multiline", 90),
    ("long_term_fix", "Long-term fix", "multiline", 80),
    ("firewall_recommendation", "Firewall recommendation", "multiline", 80),
    ("monitoring_recommendation", "Monitoring recommendation", "multiline", 70),
    ("verification_steps", "Verification steps", "multiline", 80),
    ("reference_commands", "Reference commands", "multiline", 80),
    ("reference_links", "Reference links", "text", "MITRE / CVE / CIS"),
    ("applies_to_ports", "Applies to ports", "text", "22,3389,445"),
]


class MitigationView(BaseView):
    subtitle = "Curated response guidance for every threat the platform detects"
    auto_refresh = 0

    def build(self) -> None:
        self._filters: Dict[str, Any] = {}
        self._selected = None

        header = self.header(
            "Mitigation Library",
            "Every detection maps to an entry here: what it is, why it "
            "matters, what to do now, and how to prove the fix worked.")
        if self.can(Permission.MITIGATION_MANAGE):
            header.add_button("New Entry", self._create, primary=True,
                              icon_name="check")
        header.add_button("Refresh", self.refresh, icon_name="refresh")

        self._build_coverage()
        self._build_body()

    def _build_coverage(self) -> None:
        palette = self.theme.p
        card = Card(self.container, theme=self.theme, padding=12)
        card.pack(fill="x", pady=(0, 12))
        row = ctk.CTkFrame(card, fg_color="transparent")
        row.pack(fill="x", padx=14, pady=12)

        self._coverage_meter = MeterBar(
            row, "Open threats with guidance attached", 0, theme=self.theme,
            warn_at=101, critical_at=102)
        self._coverage_meter.pack(side="left", fill="x", expand=True,
                                  padx=(0, 30))

        self._coverage_labels: Dict[str, ctk.CTkLabel] = {}
        for key, label in (("knowledge_base_size", "Entries"),
                           ("open_threats", "Open threats"),
                           ("applied", "Applied")):
            cell = ctk.CTkFrame(row, fg_color="transparent")
            cell.pack(side="left", padx=(0, 26))
            ctk.CTkLabel(cell, text=label.upper(),
                         font=self.theme.type.tiny(),
                         text_color=palette.text_faint).pack(anchor="w")
            value = ctk.CTkLabel(
                cell, text="0",
                font=(self.theme.type.family, self.theme.type.size(15), "bold"),
                text_color=palette.text)
            value.pack(anchor="w")
            self._coverage_labels[key] = value

    def _build_body(self) -> None:
        body = ctk.CTkFrame(self.container, fg_color="transparent")
        body.pack(fill="both", expand=True)
        body.grid_columnconfigure(0, weight=2, uniform="mb")
        body.grid_columnconfigure(1, weight=3, uniform="mb")
        body.grid_rowconfigure(0, weight=1)

        left = Card(body, "Knowledge Base", "Select an entry to read it in full",
                    theme=self.theme)
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 10))

        self.search = SearchBar(
            left.body, self._apply_filter, placeholder="Search guidance",
            filters=[("severity", "Severity", SEVERITIES)], theme=self.theme)
        self.search.pack(fill="x", pady=(0, 10))

        menu = [("View full entry", lambda r: self._select(r))]
        if self.can(Permission.MITIGATION_MANAGE):
            menu += [("-", lambda _r: None),
                     ("Edit", self._edit), ("Delete", self._delete)]

        self.table = DataTable(
            left.body,
            [("Severity", 84, "w"), ("Key", 168, "w"), ("Title", 260, "w"),
             ("Built-in", 70, "center")],
            theme=self.theme, height=18, severity_column="severity",
            on_select=self._select, context_menu=menu)
        self.table.pack(fill="both", expand=True)

        self.detail = ctk.CTkScrollableFrame(
            body, fg_color="transparent",
            scrollbar_button_color=self.theme.p.border_strong)
        self.detail.grid(row=0, column=1, sticky="nsew")
        self._placeholder()

    def _placeholder(self) -> None:
        for child in self.detail.winfo_children():
            child.destroy()
        self.empty(self.detail, "Select an entry",
                   "Each entry answers the questions an operator actually has "
                   "when an alert fires.", icon_name="mitigation").pack(
            fill="both", expand=True)

    # ------------------------------------------------------------- refresh --
    def refresh(self) -> None:
        coverage = self.safe(self.platform.mitigations.coverage) or {}
        self._coverage_meter.set_value(
            float(coverage.get("coverage_percent", 0)),
            f"{coverage.get('with_recommendations', 0)}"
            f"/{coverage.get('open_threats', 0)}"
            f"  ({coverage.get('coverage_percent', 0):.0f}%)")
        for key, label in self._coverage_labels.items():
            label.configure(text=str(coverage.get(key, 0)))
        self._load()

    def _load(self) -> None:
        entries = self.safe(self.platform.mitigations.catalogue,
                            **self._filters) or []
        self.table.set_rows([
            {"values": [m.severity, m.threat_key, truncate(m.title, 52),
                        "yes" if m.is_builtin else "custom"],
             "severity": m.severity, "data": {"mitigation": m, "id": m.id}}
            for m in entries])

    def _apply_filter(self, values: Dict[str, Any]) -> None:
        self._filters = {
            "search": values.get("text", ""),
            "severity": values.get("severity", ""),
        }
        self._load()

    # -------------------------------------------------------------- detail --
    def _select(self, record: Optional[Dict[str, Any]]) -> None:
        mitigation = (record or {}).get("mitigation")
        if mitigation is None:
            return
        self._selected = mitigation
        palette = self.theme.p

        for child in self.detail.winfo_children():
            child.destroy()

        head = Card(self.detail, theme=self.theme)
        head.pack(fill="x", pady=(0, 10))
        inner = ctk.CTkFrame(head, fg_color="transparent")
        inner.pack(fill="x", padx=14, pady=14)
        ctk.CTkLabel(inner, text=mitigation.title, font=self.theme.type.h2(),
                     text_color=palette.text, anchor="w", justify="left",
                     wraplength=460).pack(anchor="w")
        meta = (f"{mitigation.threat_key}   ·   {mitigation.category}   ·   "
                f"{mitigation.severity}"
                + (f"   ·   ports {mitigation.applies_to_ports}"
                   if mitigation.applies_to_ports else "")
                + ("   ·   built-in" if mitigation.is_builtin else "   ·   custom"))
        ctk.CTkLabel(inner, text=meta, font=self.theme.type.tiny(),
                     text_color=palette.text_faint, anchor="w").pack(
            anchor="w", pady=(4, 0))

        for heading, content in mitigation.sections():
            if not content:
                continue
            card = Card(self.detail, heading, theme=self.theme)
            card.pack(fill="x", pady=(0, 8))
            mono = heading.lower().startswith(("reference command", "firewall"))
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
                anchor="w", justify="left", wraplength=450).pack(
                anchor="w", fill="x", padx=10 if mono else 0,
                pady=9 if mono else 0)

        if mitigation.reference_links:
            card = Card(self.detail, "References", theme=self.theme)
            card.pack(fill="x", pady=(0, 12))
            ctk.CTkLabel(card.body, text=mitigation.reference_links,
                         font=self.theme.type.small(),
                         text_color=palette.text_muted, anchor="w",
                         justify="left", wraplength=450).pack(anchor="w")

        if self.can(Permission.MITIGATION_MANAGE):
            actions = ctk.CTkFrame(self.detail, fg_color="transparent")
            actions.pack(fill="x", pady=(0, 14))
            ctk.CTkButton(
                actions, text="Edit entry",
                command=lambda: self._edit({"mitigation": mitigation}),
                height=32, font=self.theme.type.small(),
                fg_color=palette.surface_alt, hover_color=palette.surface_hover,
                text_color=palette.text, border_width=1,
                border_color=palette.border,
                corner_radius=self.theme.radius.md).pack(side="left")

    # -------------------------------------------------------------- editing --
    def _create(self) -> None:
        self._open_form({}, "New Knowledge-Base Entry")

    def _edit(self, record: Optional[Dict[str, Any]]) -> None:
        mitigation = (record or {}).get("mitigation") or self._selected
        if mitigation is None:
            self.toast("Select an entry first", severity=Severity.LOW)
            return
        values = {key: getattr(mitigation, key, "")
                  for key, _l, _k, _o in FIELD_SPECS}
        self._open_form(values, f"Edit: {truncate(mitigation.title, 40)}",
                        builtin=mitigation.is_builtin)

    def _open_form(self, values: Dict[str, Any], title: str,
                   builtin: bool = False) -> None:
        description = ("Entries appear automatically wherever the platform "
                       "detects a matching threat. Use placeholders <IP>, "
                       "<target> and <port> in commands — they are replaced "
                       "with the real values from each finding.")
        if builtin:
            description += ("\n\nThis is a built-in entry. Your edits are kept, "
                            "but re-seeding the database will restore the "
                            "shipped text.")

        def submit(data: Dict[str, Any]) -> None:
            result = self.safe(self.platform.mitigations.save, data)
            if result is not None:
                self.toast("Knowledge-base entry saved")
                self.refresh()

        FormDialog(self.window, title, FIELD_SPECS, submit, values=values,
                   description=description, submit_text="Save",
                   theme=self.theme, width=680)

    def _delete(self, record: Optional[Dict[str, Any]]) -> None:
        mitigation = (record or {}).get("mitigation")
        if mitigation is None:
            return
        if mitigation.is_builtin:
            self.toast("Built-in entries cannot be deleted — edit them instead",
                       severity=Severity.LOW)
            return

        def confirmed(yes: bool) -> None:
            if not yes:
                return
            if self.safe(self.platform.mitigations.delete,
                         mitigation.id) is not None:
                self.toast("Entry deleted")
                self.refresh()
                self._placeholder()

        ConfirmDialog(self.window, "Delete knowledge-base entry",
                      f"Delete '{mitigation.title}'?\n\nThreats already linked "
                      "to it keep their record, but future detections will "
                      "fall back to generic guidance.",
                      confirmed, confirm_text="Delete", danger=True,
                      theme=self.theme)
