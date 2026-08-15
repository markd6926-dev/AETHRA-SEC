"""Live network traffic monitoring view (PyShark)."""
from __future__ import annotations

import datetime as dt
import logging
from typing import Any, Dict, List, Optional, Sequence

import customtkinter as ctk

from ...core.constants import (
    CAPTURE_PRESETS,
    MAX_LIVE_PACKET_ROWS,
    Permission,
    PROTOCOLS,
    Severity,
    Topic,
)
from ...core.event_bus import Event
from ...utils.formatters import human_bits, human_bytes, human_count, truncate
from ..dialogs import DetailDialog
from ..theme import icon
from ..widgets import (
    BarChart,
    Card,
    DataTable,
    DonutChart,
    LineChart,
    SearchBar,
    TabBar,
)
from .base import BaseView

log = logging.getLogger(__name__)


class TrafficView(BaseView):
    subtitle = "Real-time packet capture, flow tracking and protocol analysis"
    auto_refresh = 4.0

    #: How long a live capture may deliver nothing before the view says so.
    #: Long enough that a genuinely idle segment is not accused prematurely.
    SILENT_CAPTURE_SECONDS = 20.0

    def build(self) -> None:
        self._paused = False
        self._live_rows = 0
        self._points: List[tuple] = []
        self._filters: Dict[str, Any] = {}

        header = self.header(
            "Live Network Traffic",
            "Continuous capture with protocol breakdown, conversation tracking "
            "and per-packet inspection.")
        self.start_button = header.add_button("Start", self._toggle_capture,
                                              primary=True, icon_name="play")
        self.pause_button = header.add_button("Pause", self._toggle_pause,
                                              icon_name="pause")
        header.add_button("Export", self._export, icon_name="export")
        header.add_button("Clear", self._clear, icon_name="close")

        self._build_controls()
        self._build_stats()
        self._build_body()

    # ------------------------------------------------------------ controls --
    def _build_controls(self) -> None:
        palette = self.theme.p
        card = Card(self.container, theme=self.theme, padding=12)
        card.pack(fill="x", pady=(0, 12))

        row = ctk.CTkFrame(card, fg_color="transparent")
        row.pack(fill="x", padx=12, pady=10)

        ctk.CTkLabel(row, text="INTERFACE", font=self.theme.type.tiny(),
                     text_color=palette.text_faint).pack(side="left")
        interfaces = [i["name"] for i in self.platform.monitor.interfaces()]
        self.interface_var = ctk.StringVar(
            value=interfaces[0] if interfaces else "sim0")
        ctk.CTkOptionMenu(
            row, values=interfaces or ["sim0"], variable=self.interface_var,
            width=150, height=32, font=self.theme.type.small(),
            fg_color=palette.surface_alt, button_color=palette.surface_alt,
            button_hover_color=palette.surface_hover, text_color=palette.text,
            dropdown_fg_color=palette.elevated, dropdown_text_color=palette.text,
            dropdown_hover_color=palette.surface_hover,
            corner_radius=self.theme.radius.md).pack(side="left", padx=(8, 16))

        ctk.CTkLabel(row, text="CAPTURE FILTER", font=self.theme.type.tiny(),
                     text_color=palette.text_faint).pack(side="left")
        self.filter_var = ctk.StringVar(value="All traffic")
        ctk.CTkOptionMenu(
            row, values=list(CAPTURE_PRESETS.keys()), variable=self.filter_var,
            width=160, height=32, font=self.theme.type.small(),
            fg_color=palette.surface_alt, button_color=palette.surface_alt,
            button_hover_color=palette.surface_hover, text_color=palette.text,
            dropdown_fg_color=palette.elevated, dropdown_text_color=palette.text,
            dropdown_hover_color=palette.surface_hover,
            corner_radius=self.theme.radius.md,
            command=self._preset_changed).pack(side="left", padx=(8, 8))

        self.bpf_entry = ctk.CTkEntry(
            row, width=230, height=32, font=self.theme.type.code_small(),
            placeholder_text="custom BPF, e.g. tcp port 22",
            fg_color=palette.surface_alt, border_color=palette.border,
            text_color=palette.text, corner_radius=self.theme.radius.md)
        self.bpf_entry.pack(side="left")

        self.status_label = ctk.CTkLabel(
            row, text="Stopped", font=self.theme.type.small(),
            text_color=palette.text_faint)
        self.status_label.pack(side="right")

    def _preset_changed(self, label: str) -> None:
        self.bpf_entry.delete(0, "end")
        expression = CAPTURE_PRESETS.get(label, "")
        if expression:
            self.bpf_entry.insert(0, expression)

    # ---------------------------------------------------------------- stats --
    def _build_stats(self) -> None:
        row = ctk.CTkFrame(self.container, fg_color="transparent")
        row.pack(fill="x", pady=(0, 12))
        for index in range(6):
            row.grid_columnconfigure(index, weight=1, uniform="stats")

        self._stat_labels: Dict[str, ctk.CTkLabel] = {}
        specs = [("pps", "PACKETS / SEC"), ("bandwidth", "BANDWIDTH"),
                 ("packets", "TOTAL PACKETS"), ("volume", "DATA CAPTURED"),
                 ("flows", "ACTIVE FLOWS"), ("endpoints", "ENDPOINTS")]
        palette = self.theme.p
        for index, (key, label) in enumerate(specs):
            cell = ctk.CTkFrame(row, fg_color=palette.surface,
                                corner_radius=self.theme.radius.md,
                                border_width=1, border_color=palette.border)
            cell.grid(row=0, column=index, sticky="ew",
                      padx=(0 if index == 0 else 6, 0))
            ctk.CTkLabel(cell, text=label, font=self.theme.type.tiny(),
                         text_color=palette.text_faint).pack(pady=(10, 0))
            value = ctk.CTkLabel(
                cell, text="0",
                font=(self.theme.type.family, self.theme.type.size(17), "bold"),
                text_color=palette.text)
            value.pack(pady=(1, 10))
            self._stat_labels[key] = value

    # ----------------------------------------------------------------- body --
    def _build_body(self) -> None:
        body = ctk.CTkFrame(self.container, fg_color="transparent")
        body.pack(fill="both", expand=True)
        body.grid_columnconfigure(0, weight=3, uniform="body")
        body.grid_columnconfigure(1, weight=1, uniform="body")
        body.grid_rowconfigure(0, weight=1)

        left = ctk.CTkFrame(body, fg_color="transparent")
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 10))

        packets = Card(left, "Packet Stream",
                       f"Newest first, up to {MAX_LIVE_PACKET_ROWS} rows retained",
                       theme=self.theme)
        packets.pack(fill="both", expand=True)

        self.search = SearchBar(
            packets.body, self._apply_filter,
            placeholder="Filter by address or info text",
            filters=[("protocol", "Protocol", ["All"] + PROTOCOLS)],
            theme=self.theme)
        self.search.pack(fill="x", pady=(0, 10))

        self.packet_table = DataTable(
            packets.body,
            [("Time", 106, "w"), ("Source", 168, "w"),
             ("Destination", 168, "w"), ("Protocol", 76, "w"),
             ("Length", 62, "center"), ("TTL", 48, "center"),
             ("Flags", 94, "w"), ("Info", 280, "w")],
            theme=self.theme, height=17, max_rows=MAX_LIVE_PACKET_ROWS,
            on_double_click=self._show_packet,
            context_menu=[("Filter on source", self._filter_source),
                          ("Filter on destination", self._filter_destination),
                          ("-", lambda _r: None),
                          ("Open host inventory", self._open_host)])
        self.packet_table.pack(fill="both", expand=True)

        right = ctk.CTkFrame(body, fg_color="transparent")
        right.grid(row=0, column=1, sticky="nsew")

        throughput = Card(right, "Throughput", "Packets per second",
                          theme=self.theme)
        throughput.pack(fill="x", pady=(0, 10))
        self.rate_chart = LineChart(throughput.body, theme=self.theme,
                                    height=120, y_label="pps")
        self.rate_chart.pack(fill="both", expand=True)

        protocols = Card(right, "Protocols", "Live distribution", theme=self.theme)
        protocols.pack(fill="x", pady=(0, 10))
        self.protocol_chart = DonutChart(protocols.body, theme=self.theme,
                                         height=150, centre_label="packets")
        self.protocol_chart.pack(fill="both", expand=True)

        talkers = Card(right, "Top Talkers", "By packet count", theme=self.theme)
        talkers.pack(fill="both", expand=True)
        self.talker_chart = BarChart(talkers.body, theme=self.theme,
                                     height=150, horizontal=True)
        self.talker_chart.pack(fill="both", expand=True)

    # -------------------------------------------------------------- actions --
    def _toggle_capture(self) -> None:
        engine = self.platform.capture_engine
        if engine.is_running:
            self.safe(self.platform.monitor.stop)
            self.toast("Capture stopped")
        else:
            bpf = self.bpf_entry.get().strip()
            started = self.safe(self.platform.monitor.start,
                                self.interface_var.get(), bpf)
            if started:
                message = f"Capturing on {engine.interface}"
                if engine.is_simulated:
                    message += " (simulated traffic)"
                self.toast(message, title="Capture started")
        self._update_buttons()
        self.refresh()

    def _toggle_pause(self) -> None:
        if not self.platform.capture_engine.is_running:
            return
        self._paused = bool(self.safe(self.platform.monitor.toggle_pause))
        self.pause_button.configure(
            text=f"{icon('play') if self._paused else icon('pause')}  "
                 f"{'Resume' if self._paused else 'Pause'}")
        self.toast("Display paused — capture continues" if self._paused
                   else "Display resumed", severity=Severity.INFO)

    def _clear(self) -> None:
        self.packet_table.clear()
        self.platform.monitor.clear_buffer()
        self._live_rows = 0

    def _update_buttons(self) -> None:
        running = self.platform.capture_engine.is_running
        self.start_button.configure(
            text=f"{icon('stop') if running else icon('play')}  "
                 f"{'Stop' if running else 'Start'}")
        self.pause_button.configure(state="normal" if running else "disabled")

    def _apply_filter(self, values: Dict[str, Any]) -> None:
        self._filters = {
            "text": values.get("text", ""),
            "protocol": values.get("protocol", ""),
        }
        self._reload_table()

    def _reload_table(self) -> None:
        packets = self.safe(
            self.platform.monitor.live_packets, 600,
            protocol=self._filters.get("protocol", ""),
            text=self._filters.get("text", "")) or []
        self.packet_table.set_rows([self._row(p) for p in reversed(packets)])
        self._live_rows = len(packets)

    # -------------------------------------------------------------- refresh --
    def refresh(self) -> None:
        self._update_buttons()
        stats = self.safe(self.platform.monitor.statistics)
        if stats is None:
            return
        self._render_stats(stats)
        if not self._paused and self.packet_table.row_count == 0:
            self._reload_table()

    def _render_stats(self, stats: Dict[str, Any]) -> None:
        palette = self.theme.p
        self._stat_labels["pps"].configure(text=f"{stats.get('pps', 0):.0f}")
        self._stat_labels["bandwidth"].configure(
            text=human_bits(stats.get("bps", 0)))
        self._stat_labels["packets"].configure(
            text=human_count(stats.get("packets", 0)))
        self._stat_labels["volume"].configure(
            text=human_bytes(stats.get("bytes", 0)))
        self._stat_labels["flows"].configure(
            text=human_count(stats.get("active_flows", 0)))
        self._stat_labels["endpoints"].configure(
            text=f"{stats.get('unique_src', 0)}→{stats.get('unique_dst', 0)}")

        running = stats.get("running")
        text = "Stopped"
        colour = palette.text_faint
        if stats.get("degraded"):
            # Alive but its cycles are failing, so no packets are arriving.
            # Saying "Stopped" here sends the operator to press Start, which
            # cannot help; naming the fault points at what actually needs
            # fixing.
            error = stats.get("last_error") or "the capture cycle is failing"
            text = f"Capture error  ·  {error}  ·  press Stop, then Start"
            colour = palette.critical
        elif running:
            text = (f"Capturing on {stats.get('interface', '?')}"
                    + (f"  ·  filter: {stats['filter']}" if stats.get("filter") else "")
                    + (f"  ·  baseline {stats.get('baseline_pps', 0):.0f} pps"))
            colour = palette.success
            if stats.get("simulated"):
                text += "  ·  SIMULATED"
                colour = palette.medium
            elif (not stats.get("packets")
                  and stats.get("uptime", 0) > self.SILENT_CAPTURE_SECONDS
                  and not self._paused):
                # A live capture delivering nothing looks exactly like a quiet
                # network, and the operator has no way to tell which they are
                # looking at. After this long on a real segment, silence is
                # the more likely reading.
                text = (f"No packets on {stats.get('interface', '?')} after "
                        f"{stats.get('uptime', 0):.0f}s  ·  check Npcap is "
                        f"installed and the adapter is connected")
                colour = palette.medium
            if self._paused:
                text += "  ·  display paused"
                colour = palette.medium
            if stats.get("dropped"):
                text += f"  ·  {stats['dropped']} dropped"
        self.status_label.configure(text=text, text_color=colour)

        if stats.get("protocol_counts"):
            self.protocol_chart.set_data(stats["protocol_counts"])
        if stats.get("top_talkers"):
            self.talker_chart.set_data(
                [(ip, count) for ip, count in stats["top_talkers"][:7]])

    # --------------------------------------------------------------- events --
    def handle_events(self, events: Sequence[Event]) -> None:
        if self._paused:
            return

        packets = self.events_of(events, Topic.CAPTURE_PACKET)
        for event in packets:
            packet = event.payload
            if not isinstance(packet, dict) or not self._passes(packet):
                continue
            self.packet_table.append(self._row(packet), at_top=True)

        for event in self.events_of(events, Topic.CAPTURE_STATS):
            stamp = dt.datetime.now().strftime("%H:%M:%S")
            self._points.append((stamp, float(event.get("pps") or 0)))
            self._points = self._points[-90:]
            self.rate_chart.set_data(self._points)
            self._stat_labels["pps"].configure(
                text=f"{float(event.get('pps') or 0):.0f}")
            self._stat_labels["bandwidth"].configure(
                text=human_bits(event.get("bps") or 0))
            self._stat_labels["packets"].configure(
                text=human_count(event.get("packets") or 0))
            self._stat_labels["volume"].configure(
                text=human_bytes(event.get("bytes") or 0))
            self._stat_labels["flows"].configure(
                text=human_count(event.get("active_flows") or 0))
            self._stat_labels["endpoints"].configure(
                text=f"{event.get('unique_src', 0)}→{event.get('unique_dst', 0)}")
            if event.get("protocol_counts"):
                self.protocol_chart.set_data(event["protocol_counts"])
            if event.get("top_talkers"):
                self.talker_chart.set_data(
                    [(ip, count) for ip, count in event["top_talkers"][:7]])

        for _event in self.events_of(events, Topic.CAPTURE_STARTED,
                                     Topic.CAPTURE_STOPPED):
            self._update_buttons()

    def _passes(self, packet: Dict[str, Any]) -> bool:
        protocol = self._filters.get("protocol", "")
        if protocol and (packet.get("protocol") or "").upper() != protocol.upper():
            return False
        text = self._filters.get("text", "")
        if text:
            haystack = " ".join(str(packet.get(k, "")) for k in
                                ("src_ip", "dst_ip", "info", "protocol")).lower()
            if text.lower() not in haystack:
                return False
        return True

    def _row(self, packet: Dict[str, Any]) -> Dict[str, Any]:
        ts = packet.get("ts")
        stamp = ts.strftime("%H:%M:%S.%f")[:-3] if hasattr(ts, "strftime") else ""
        source = packet.get("src_ip", "")
        if packet.get("src_port"):
            source = f"{source}:{packet['src_port']}"
        destination = packet.get("dst_ip", "")
        if packet.get("dst_port"):
            destination = f"{destination}:{packet['dst_port']}"
        return {
            "values": [stamp, source, destination, packet.get("protocol", ""),
                       packet.get("length", 0), packet.get("ttl") or "",
                       packet.get("tcp_flags", ""),
                       truncate(packet.get("info", ""), 44)],
            "tags": ["flagged"] if packet.get("is_flagged") else [],
            "data": packet,
        }

    # -------------------------------------------------------------- dialogs --
    def _show_packet(self, packet: Dict[str, Any]) -> None:
        if not packet:
            return
        ts = packet.get("ts")
        DetailDialog(
            self.window,
            f"Packet {packet.get('frame_number', '')} — {packet.get('protocol', '')}",
            properties=[
                ("Timestamp", ts.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
                 if hasattr(ts, "strftime") else "-"),
                ("Source", f"{packet.get('src_ip', '')}:{packet.get('src_port', '')}"),
                ("Destination", f"{packet.get('dst_ip', '')}:{packet.get('dst_port', '')}"),
                ("Protocol", packet.get("protocol", "")),
                ("Highest layer", packet.get("highest_layer", "")),
                ("Length", f"{packet.get('length', 0)} bytes"),
                ("TTL", packet.get("ttl") or "-"),
                ("TCP flags", packet.get("tcp_flags") or "-"),
                ("Source MAC", packet.get("src_mac") or "-"),
                ("Destination MAC", packet.get("dst_mac") or "-"),
                ("Flagged", "yes" if packet.get("is_flagged") else "no"),
            ],
            sections=[("Summary", packet.get("info", "")),
                      ("Flag reason", packet.get("flag_reason", ""))],
            theme=self.theme, height=560)

    def _filter_source(self, packet: Optional[Dict[str, Any]]) -> None:
        if packet and packet.get("src_ip"):
            self.search.entry.delete(0, "end")
            self.search.entry.insert(0, packet["src_ip"])
            self.search.trigger()

    def _filter_destination(self, packet: Optional[Dict[str, Any]]) -> None:
        if packet and packet.get("dst_ip"):
            self.search.entry.delete(0, "end")
            self.search.entry.insert(0, packet["dst_ip"])
            self.search.trigger()

    def _open_host(self, packet: Optional[Dict[str, Any]]) -> None:
        if packet and packet.get("dst_ip"):
            self.window.open_host(packet["dst_ip"])

    def _export(self) -> None:
        from tkinter import filedialog

        path = filedialog.asksaveasfilename(
            parent=self.window, defaultextension=".csv",
            filetypes=[("CSV", "*.csv")], initialfile="packets.csv")
        if not path:
            return
        count = self.safe(self.platform.monitor.export_packets, path)
        if count:
            self.toast(f"Exported {count} packets", title="Export complete")
