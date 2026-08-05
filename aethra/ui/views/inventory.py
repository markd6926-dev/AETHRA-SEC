"""Host inventory and network topology views."""
from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional, Sequence

import customtkinter as ctk

from ...core.constants import Permission, Severity, Topic
from ...core.event_bus import Event
from ...utils.formatters import fmt_ts, human_ago, human_bytes, truncate
from ..dialogs import DetailDialog
from ..theme import icon
from ..widgets import BarChart, Card, DataTable, KeyValueList, SearchBar, TopologyCanvas
from .base import BaseView

log = logging.getLogger(__name__)

RISK_LEVELS = ["All", "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]


class HostsView(BaseView):
    subtitle = "Every device ever observed, with its exposure and history"
    auto_refresh = 20.0

    def build(self) -> None:
        self._filters: Dict[str, Any] = {}

        header = self.header(
            "Host Inventory",
            "The persistent asset register. Hosts are added by scanning and "
            "kept even when they go offline, so disappearances are visible.")
        header.add_button("Export", self._export, icon_name="export")
        header.add_button("Refresh", self.refresh, primary=True,
                          icon_name="refresh")

        summary = ctk.CTkFrame(self.container, fg_color="transparent")
        summary.pack(fill="x", pady=(0, 12))
        summary.grid_columnconfigure(0, weight=2, uniform="hs")
        summary.grid_columnconfigure(1, weight=3, uniform="hs")

        risk = Card(summary, "Inventory Risk", "Hosts by risk level",
                    theme=self.theme)
        risk.grid(row=0, column=0, sticky="nsew", padx=(0, 10))
        self.risk_chart = BarChart(risk.body, theme=self.theme, height=120,
                                   severity_colors=True)
        self.risk_chart.pack(fill="both", expand=True)

        risky = Card(summary, "Highest Exposure", "By risk score",
                     theme=self.theme)
        risky.grid(row=0, column=1, sticky="nsew")
        self.risky_chart = BarChart(risky.body, theme=self.theme, height=120,
                                    horizontal=True)
        self.risky_chart.pack(fill="both", expand=True)

        body = ctk.CTkFrame(self.container, fg_color="transparent")
        body.pack(fill="both", expand=True)
        body.grid_columnconfigure(0, weight=3, uniform="hb")
        body.grid_columnconfigure(1, weight=2, uniform="hb")
        body.grid_rowconfigure(0, weight=1)

        left = Card(body, "Hosts", "Select a host for its full record",
                    theme=self.theme)
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 10))

        self.search = SearchBar(
            left.body, self._apply_filter,
            placeholder="Search by IP, hostname, MAC or vendor",
            filters=[("risk_level", "Risk", RISK_LEVELS)], theme=self.theme)
        self.search.pack(fill="x", pady=(0, 10))

        self.table = DataTable(
            left.body,
            [("Risk", 82, "w"), ("IP Address", 124, "w"), ("Hostname", 150, "w"),
             ("Operating System", 180, "w"), ("Vendor", 120, "w"),
             ("Ports", 54, "center"), ("Last seen", 96, "w")],
            theme=self.theme, height=17, severity_column="risk",
            on_select=self._select, on_double_click=self._show_detail)
        self.table.pack(fill="both", expand=True)

        self.detail_card = Card(body, "Host Detail", "Select a host",
                                theme=self.theme)
        self.detail_card.grid(row=0, column=1, sticky="nsew")
        self.properties = KeyValueList(self.detail_card.body, theme=self.theme,
                                       key_width=124)
        self.properties.pack(fill="x")

        ctk.CTkLabel(self.detail_card.body, text="OPEN PORTS",
                     font=self.theme.type.tiny(),
                     text_color=self.theme.p.text_faint, anchor="w").pack(
            anchor="w", pady=(14, 4), fill="x")
        self.port_table = DataTable(
            self.detail_card.body,
            [("Port", 66, "w"), ("Service", 108, "w"), ("Version", 160, "w"),
             ("Risk", 78, "w")],
            theme=self.theme, height=7, severity_column="risk")
        self.port_table.pack(fill="x")

        ctk.CTkLabel(self.detail_card.body, text="RELATED THREATS",
                     font=self.theme.type.tiny(),
                     text_color=self.theme.p.text_faint, anchor="w").pack(
            anchor="w", pady=(14, 4), fill="x")
        self.threat_table = DataTable(
            self.detail_card.body,
            [("Severity", 82, "w"), ("Threat", 250, "w"), ("Seen", 84, "w")],
            theme=self.theme, height=5, severity_column="severity",
            on_double_click=self._open_threat)
        self.threat_table.pack(fill="x")

    # ------------------------------------------------------------- refresh --
    def refresh(self) -> None:
        breakdown = self.platform.repos.hosts.risk_breakdown()
        self.risk_chart.set_data([(k, v) for k, v in breakdown.items() if v])
        risky = self.platform.repos.hosts.top_risky(limit=7)
        self.risky_chart.set_data(
            [(h.hostname or h.ip_address, h.risk_score) for h in risky])
        self._load()

    def _load(self) -> None:
        hosts = self.safe(self.platform.scans.inventory, **self._filters) or []
        self.table.set_rows([
            {"values": [h.risk_level, h.ip_address, h.hostname or "-",
                        truncate(h.os_name or "unknown", 32),
                        h.vendor_name or "-", h.open_port_count,
                        human_ago(h.last_seen)],
             "severity": h.risk_level, "data": {"host": h, "ip": h.ip_address}}
            for h in hosts])

    def _apply_filter(self, values: Dict[str, Any]) -> None:
        self._filters = {
            "search": values.get("text", ""),
            "risk_level": values.get("risk_level", ""),
        }
        self._load()

    # -------------------------------------------------------------- detail --
    def select_host(self, ip: str) -> None:
        self.search.entry.delete(0, "end")
        self.search.entry.insert(0, ip)
        self.search.trigger()
        self.table.select_first()

    def _select(self, record: Dict[str, Any]) -> None:
        ip = (record or {}).get("ip")
        if not ip:
            return
        detail = self.safe(self.platform.scans.host_detail, ip)
        if detail is None:
            return
        host = detail["host"]
        if host is None:
            return

        self.properties.set_items([
            ("IP address", host.ip_address),
            ("Hostname", host.hostname or "unknown"),
            ("MAC address", host.mac_address or "unknown"),
            ("Vendor", host.vendor_name or "unknown"),
            ("Operating system", host.os_display),
            ("Device type", host.device_type or "unknown"),
            ("Gateway", "yes" if host.is_gateway else "no"),
            ("Risk", f"{host.risk_level} ({host.risk_score:.0f}/100)"),
            ("Open ports", host.open_port_count),
            ("First seen", fmt_ts(host.first_seen)),
            ("Last seen", fmt_ts(host.last_seen)),
            ("Last scan", f"#{host.last_scan_id}" if host.last_scan_id else "-"),
        ])

        self.port_table.set_rows([
            {"values": [p.label, p.service_name or "-",
                        truncate(f"{p.product} {p.version}".strip() or "-", 30),
                        p.risk_level],
             "severity": p.risk_level, "data": {"port": p}}
            for p in detail["ports"]])

        self.threat_table.set_rows([
            {"values": [t.severity, truncate(t.title, 44),
                        human_ago(t.last_seen)],
             "severity": t.severity, "data": {"id": t.id}}
            for t in detail["threats"][:20]])

    def _show_detail(self, record: Dict[str, Any]) -> None:
        host = (record or {}).get("host")
        if host is None:
            return
        DetailDialog(
            self.window, f"{host.label} ({host.ip_address})",
            properties=[("IP address", host.ip_address),
                        ("Hostname", host.hostname or "unknown"),
                        ("MAC", host.mac_address or "unknown"),
                        ("Vendor", host.vendor_name or "unknown"),
                        ("OS", host.os_display),
                        ("Device type", host.device_type or "unknown"),
                        ("Risk", f"{host.risk_level} ({host.risk_score:.0f})"),
                        ("Open ports", host.open_port_count),
                        ("First seen", fmt_ts(host.first_seen)),
                        ("Last seen", fmt_ts(host.last_seen))],
            sections=[("Notes", host.notes or "-"),
                      ("Tags", host.tags or "-")],
            severity=host.risk_level, theme=self.theme)

    def _open_threat(self, record: Dict[str, Any]) -> None:
        threat_id = (record or {}).get("id")
        if threat_id:
            self.window.open_threat(int(threat_id))

    def _export(self) -> None:
        from tkinter import filedialog

        from ...reporting.exporters import export_hosts_csv

        path = filedialog.asksaveasfilename(
            parent=self.window, defaultextension=".csv",
            filetypes=[("CSV", "*.csv")], initialfile="host_inventory.csv")
        if not path:
            return
        hosts = self.safe(self.platform.scans.inventory, limit=10_000,
                          **self._filters) or []
        count = self.safe(export_hosts_csv, hosts, path)
        if count:
            self.toast(f"Exported {count} hosts", title="Export complete")


class TopologyView(BaseView):
    subtitle = "Who is talking to whom, and how exposed each endpoint is"
    auto_refresh = 15.0

    def build(self) -> None:
        header = self.header(
            "Network Map",
            "Conversations observed by the traffic monitor, overlaid with the "
            "risk each host carries from the vulnerability assessment.")
        header.add_button("Refresh", self.refresh, primary=True,
                          icon_name="refresh")

        body = ctk.CTkFrame(self.container, fg_color="transparent")
        body.pack(fill="both", expand=True)
        body.grid_columnconfigure(0, weight=3, uniform="tp")
        body.grid_columnconfigure(1, weight=1, uniform="tp")
        body.grid_rowconfigure(0, weight=1)

        map_card = Card(body, "Topology",
                        "Gateway at the centre; ring ordered by risk. "
                        "Click a node to open its inventory record.",
                        theme=self.theme)
        map_card.grid(row=0, column=0, sticky="nsew", padx=(0, 10))
        self.canvas = TopologyCanvas(map_card.body, theme=self.theme,
                                     height=460, on_select=self._open_host)
        self.canvas.pack(fill="both", expand=True)

        side = ctk.CTkFrame(body, fg_color="transparent")
        side.grid(row=0, column=1, sticky="nsew")

        flows = Card(side, "Top Conversations", "By volume", theme=self.theme)
        flows.pack(fill="both", expand=True)
        self.flow_table = DataTable(
            flows.body,
            [("Source", 128, "w"), ("Destination", 128, "w"),
             ("Packets", 74, "center"), ("Bytes", 84, "center")],
            theme=self.theme, height=18)
        self.flow_table.pack(fill="both", expand=True)

    def refresh(self) -> None:
        edges = self.safe(self.platform.monitor.topology, 80) or []
        hosts = self.safe(self.platform.scans.inventory, limit=60) or []

        known = {h.ip_address: h for h in hosts}
        addresses = set(known)
        for edge in edges:
            addresses.add(edge.get("src_ip"))
            addresses.add(edge.get("dst_ip"))
        addresses.discard(None)
        addresses.discard("")

        nodes = []
        for ip in addresses:
            host = known.get(ip)
            nodes.append({
                "ip": ip,
                "label": (host.hostname or ip) if host else ip,
                "risk_level": host.risk_level if host else "INFO",
                "ports": host.open_port_count if host else "",
                "is_gateway": bool(host and host.is_gateway),
            })
        nodes.sort(key=lambda n: Severity.coerce(n["risk_level"]).score,
                   reverse=True)

        self.canvas.set_graph(nodes, edges)
        self.flow_table.set_rows([
            {"values": [e.get("src_ip", ""), e.get("dst_ip", ""),
                        e.get("packets", 0), human_bytes(e.get("bytes", 0))],
             "data": e}
            for e in edges[:60]])

    def _open_host(self, ip: str) -> None:
        self.window.open_host(ip)
