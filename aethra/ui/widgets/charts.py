"""Charts drawn directly on a Tk canvas.

Deliberately not matplotlib. Embedding a matplotlib figure in Tk costs roughly
80-150 ms per redraw, which is fine for a report and far too slow for a
dashboard refreshing every few seconds with half a dozen charts on screen.
Drawing on a plain :class:`tkinter.Canvas` redraws in about a millisecond, has
no import cost, and lets the charts inherit the theme exactly.

matplotlib is still used for report charts, where the render happens once and
print quality matters.
"""
from __future__ import annotations

import math
import tkinter as tk
from typing import Any, Dict, List, Optional, Sequence, Tuple

import customtkinter as ctk

from ...core.constants import Severity
from ...utils.formatters import human_count, round_up_nice
from ..theme import Theme, get_theme



class ChartBase(ctk.CTkFrame):
    """Shared canvas plumbing: sizing, redraw-on-resize, empty state."""

    def __init__(self, master, *, theme: Optional[Theme] = None,
                 height: int = 180, title: str = "", **kwargs):
        self.theme = theme or get_theme()
        palette = self.theme.p
        kwargs.setdefault("fg_color", "transparent")
        super().__init__(master, **kwargs)

        self.title = title
        if title:
            ctk.CTkLabel(self, text=title, font=self.theme.type.tiny(),
                         text_color=palette.text_faint, anchor="w").pack(
                anchor="w", pady=(0, 4))

        self.canvas = tk.Canvas(self, height=height, bd=0, highlightthickness=0,
                                bg=palette.surface)
        self.canvas.pack(fill="both", expand=True)
        self.canvas.bind("<Configure>", lambda _e: self.redraw())
        self._data: Any = None
        self._empty_message = "No data yet"

    @property
    def width(self) -> int:
        return max(self.canvas.winfo_width(), 120)

    @property
    def height(self) -> int:
        return max(self.canvas.winfo_height(), 80)

    def set_data(self, data: Any) -> None:
        self._data = data
        self.redraw()

    def redraw(self) -> None:
        self.canvas.delete("all")
        self.canvas.configure(bg=self.theme.p.surface)
        if not self._has_data():
            self._draw_empty()
            return
        try:
            self.draw()
        except Exception:            # a chart must never break a whole view
            self._draw_empty("Chart could not be drawn")

    def _has_data(self) -> bool:
        return bool(self._data)

    # ------------------------------------------------------------ metrics --
    def text_width(self, text: str, size: int) -> int:
        """Actual rendered width of ``text``, in pixels.

        Guessing an average character width is what makes chart labels
        overflow their gutter: proportional fonts vary by more than 2x between
        'i' and 'W'. Tk can measure the real string, so ask it and cache the
        font object.
        """
        key = f"_font_{size}"
        font = getattr(self, key, None)
        if font is None:
            import tkinter.font as tkfont

            try:
                font = tkfont.Font(family=self.theme.type.family, size=size)
            except Exception:
                font = None
            setattr(self, key, font)
        if font is None:
            return int(len(text) * size * 0.62)
        try:
            return int(font.measure(text))
        except Exception:
            return int(len(text) * size * 0.62)

    def fit_text(self, text: str, available: float, size: int) -> str:
        """Ellipsise ``text`` so it renders within ``available`` pixels."""
        text = str(text)
        if available <= 8:
            return ""
        if self.text_width(text, size) <= available:
            return text
        for length in range(len(text) - 1, 0, -1):
            candidate = text[:length] + "…"
            if self.text_width(candidate, size) <= available:
                return candidate
        return "…"

    def _draw_empty(self, message: Optional[str] = None) -> None:
        self.canvas.create_text(
            self.width / 2, self.height / 2,
            text=message or self._empty_message,
            fill=self.theme.p.text_faint,
            font=(self.theme.type.family, self.theme.type.size(10)))

    def draw(self) -> None:                       # pragma: no cover - abstract
        raise NotImplementedError


class LineChart(ChartBase):
    """Time series with an optional filled area -- traffic and alert rates."""

    def __init__(self, master, *, color: Optional[str] = None,
                 fill: bool = True, y_label: str = "",
                 show_last_value: bool = True, **kwargs):
        super().__init__(master, **kwargs)
        self.color = color or self.theme.p.accent
        self.fill = fill
        self.y_label = y_label
        self.show_last_value = show_last_value
        self._empty_message = "Waiting for data"

    def draw(self) -> None:
        points: List[Tuple[str, float]] = list(self._data)
        values = [float(v) for _label, v in points]
        if not values:
            return self._draw_empty()

        width, height = self.width, self.height
        left, right, top, bottom = 44, 10, 12, 22
        plot_w = max(1, width - left - right)
        plot_h = max(1, height - top - bottom)

        peak = round_up_nice(max(values) if max(values) > 0 else 1)
        palette = self.theme.p

        # Horizontal grid and y-axis labels.
        for step in range(5):
            y = top + plot_h - (plot_h * step / 4)
            self.canvas.create_line(left, y, width - right, y,
                                    fill=palette.border, width=1)
            self.canvas.create_text(
                left - 6, y, text=human_count(peak * step / 4), anchor="e",
                fill=palette.text_faint,
                font=(self.theme.type.family, self.theme.type.size(9)))

        step_x = plot_w / max(1, len(values) - 1)
        coords: List[float] = []
        for index, value in enumerate(values):
            x = left + index * step_x
            y = top + plot_h - (value / peak * plot_h if peak else 0)
            coords.extend([x, y])

        if self.fill and len(coords) >= 4:
            polygon = coords + [left + plot_w, top + plot_h, left, top + plot_h]
            self.canvas.create_polygon(polygon, fill=self.color, outline="",
                                       stipple="gray25")
        if len(coords) >= 4:
            self.canvas.create_line(coords, fill=self.color, width=2,
                                    smooth=True, capstyle="round")

        # Latest value marker.
        if self.show_last_value and coords:
            x, y = coords[-2], coords[-1]
            self.canvas.create_oval(x - 3, y - 3, x + 3, y + 3,
                                    fill=self.color, outline=palette.surface,
                                    width=1)
            self.canvas.create_text(
                width - right, top, anchor="ne",
                text=f"{human_count(values[-1])}{(' ' + self.y_label) if self.y_label else ''}",
                fill=self.color,
                font=(self.theme.type.family, self.theme.type.size(10), "bold"))

        # X labels at the ends only -- more would not fit legibly.
        if points:
            self.canvas.create_text(
                left, height - 8, text=str(points[0][0]), anchor="w",
                fill=palette.text_faint,
                font=(self.theme.type.family, self.theme.type.size(9)))
            self.canvas.create_text(
                width - right, height - 8, text=str(points[-1][0]), anchor="e",
                fill=palette.text_faint,
                font=(self.theme.type.family, self.theme.type.size(9)))


class BarChart(ChartBase):
    """Vertical bars, coloured by severity when the labels are severities."""

    def __init__(self, master, *, severity_colors: bool = False,
                 horizontal: bool = False, **kwargs):
        super().__init__(master, **kwargs)
        self.severity_colors = severity_colors
        self.horizontal = horizontal

    def draw(self) -> None:
        items: List[Tuple[str, float]] = list(self._data)
        items = [(str(k), float(v)) for k, v in items if float(v) > 0]
        if not items:
            return self._draw_empty("Nothing recorded")

        if self.horizontal:
            self._draw_horizontal(items)
        else:
            self._draw_vertical(items)

    def _color_for(self, index: int, label: str) -> str:
        if self.severity_colors:
            try:
                return self.theme.severity(Severity(label.upper()))
            except ValueError:
                pass
        return self.theme.series_color(index)

    def _draw_vertical(self, items: List[Tuple[str, float]]) -> None:
        width, height = self.width, self.height
        left, right, top, bottom = 12, 12, 18, 26
        plot_w = max(1, width - left - right)
        plot_h = max(1, height - top - bottom)
        peak = max(v for _k, v in items)

        slot = plot_w / len(items)
        bar_w = min(52, slot * 0.62)
        palette = self.theme.p

        for index, (label, value) in enumerate(items):
            centre = left + slot * index + slot / 2
            bar_h = max(2, (value / peak) * plot_h) if peak else 2
            y0 = top + plot_h - bar_h
            colour = self._color_for(index, label)

            self.canvas.create_rectangle(
                centre - bar_w / 2, y0, centre + bar_w / 2, top + plot_h,
                fill=colour, outline="")
            self.canvas.create_text(
                centre, y0 - 7, text=human_count(value), fill=palette.text,
                font=(self.theme.type.family, self.theme.type.size(10), "bold"))
            size = self.theme.type.size(9)
            self.canvas.create_text(
                centre, height - 12,
                text=self.fit_text(label.title(), slot - 4, size),
                fill=palette.text_faint,
                font=(self.theme.type.family, size))

    def _draw_horizontal(self, items: List[Tuple[str, float]]) -> None:
        width, height = self.width, self.height
        palette = self.theme.p
        size = self.theme.type.size(10)

        # Size the label gutter to the measured text, capped so the bars never
        # lose more than 45% of the canvas. Anything still too long is
        # ellipsised -- previously labels overflowed off the left edge and the
        # first characters were simply lost.
        longest = max(self.text_width(str(k), size) for k, _v in items)
        label_w = int(min(max(72, longest + 12), width * 0.45))
        available = label_w - 10

        left, right, top, bottom = label_w, 48, 6, 6
        plot_w = max(1, width - left - right)
        peak = max(v for _k, v in items)

        slot = (height - top - bottom) / len(items)
        bar_h = min(20, slot * 0.66)

        for index, (label, value) in enumerate(items):
            centre = top + slot * index + slot / 2
            bar_w = max(2, (value / peak) * plot_w) if peak else 2
            colour = self._color_for(index, label)

            self.canvas.create_text(
                label_w - 8, centre,
                text=self.fit_text(label, available, size), anchor="e",
                fill=palette.text_muted,
                font=(self.theme.type.family, size))
            self.canvas.create_rectangle(
                left, centre - bar_h / 2, left + bar_w, centre + bar_h / 2,
                fill=colour, outline="")
            self.canvas.create_text(
                left + bar_w + 7, centre, text=human_count(value), anchor="w",
                fill=palette.text,
                font=(self.theme.type.family, self.theme.type.size(10), "bold"))


class DonutChart(ChartBase):
    """Protocol distribution and similar part-to-whole breakdowns."""

    def __init__(self, master, *, show_legend: bool = True,
                 centre_label: str = "", **kwargs):
        super().__init__(master, **kwargs)
        self.show_legend = show_legend
        self.centre_label = centre_label

    def draw(self) -> None:
        items = [(str(k), float(v)) for k, v in dict(self._data).items()
                 if float(v) > 0]
        if not items:
            return self._draw_empty("No traffic")
        items.sort(key=lambda kv: kv[1], reverse=True)
        if len(items) > 7:
            other = sum(v for _k, v in items[7:])
            items = items[:7] + [("Other", other)]

        total = sum(v for _k, v in items)
        width, height = self.width, self.height
        palette = self.theme.p

        legend_w = 118 if self.show_legend and width > 260 else 0
        size = min(width - legend_w - 16, height - 12)
        size = max(60, size)
        cx = 8 + size / 2
        cy = height / 2
        outer = size / 2
        inner = outer * 0.58

        start = 90.0
        for index, (label, value) in enumerate(items):
            extent = -(value / total) * 360 if total else 0
            colour = self.theme.series_color(index)
            self.canvas.create_arc(
                cx - outer, cy - outer, cx + outer, cy + outer,
                start=start, extent=extent, fill=colour, outline=palette.surface,
                width=2, style="pieslice")
            start += extent

        self.canvas.create_oval(cx - inner, cy - inner, cx + inner, cy + inner,
                                fill=palette.surface, outline="")
        self.canvas.create_text(
            cx, cy - 7, text=human_count(total), fill=palette.text,
            font=(self.theme.type.family, self.theme.type.size(15), "bold"))
        self.canvas.create_text(
            cx, cy + 10, text=self.centre_label or "total",
            fill=palette.text_faint,
            font=(self.theme.type.family, self.theme.type.size(9)))

        if legend_w:
            x = width - legend_w + 6
            y = max(12, cy - len(items) * 9)
            for index, (label, value) in enumerate(items):
                colour = self.theme.series_color(index)
                self.canvas.create_rectangle(x, y - 4, x + 8, y + 4,
                                             fill=colour, outline="")
                share = (value / total * 100) if total else 0
                size = self.theme.type.size(9)
                suffix = f" {share:.0f}%"
                room = legend_w - 19 - self.text_width(suffix, size)
                self.canvas.create_text(
                    x + 13, y, anchor="w",
                    text=self.fit_text(label, room, size) + suffix,
                    fill=palette.text_muted,
                    font=(self.theme.type.family, size))
                y += 18


class GaugeChart(ChartBase):
    """A 240-degree arc gauge for the overall threat level."""

    def __init__(self, master, *, maximum: float = 100.0,
                 label: str = "", **kwargs):
        kwargs.setdefault("height", 150)
        super().__init__(master, **kwargs)
        self.maximum = maximum
        self.label = label
        self._data = 0.0

    def _has_data(self) -> bool:
        return self._data is not None

    def draw(self) -> None:
        value = float(self._data or 0)
        width, height = self.width, self.height
        palette = self.theme.p

        size = min(width - 20, (height - 18) * 1.55)
        size = max(80, size)
        cx = width / 2
        cy = height - 18
        radius = size / 2
        thickness = max(9, radius * 0.20)

        bands = [(0, 15, palette.success), (15, 35, palette.low),
                 (35, 60, palette.medium), (60, 85, palette.high),
                 (85, 100, palette.critical)]
        span = 240.0
        origin = 210.0

        for low, high, colour in bands:
            start = origin - (low / 100) * span
            extent = -((high - low) / 100) * span
            self.canvas.create_arc(
                cx - radius, cy - radius, cx + radius, cy + radius,
                start=start, extent=extent, outline=colour, width=thickness,
                style="arc")

        # Needle.
        fraction = max(0.0, min(1.0, value / self.maximum if self.maximum else 0))
        angle = math.radians(origin - fraction * span)
        needle = radius - thickness * 0.4
        self.canvas.create_line(
            cx, cy, cx + math.cos(angle) * needle, cy - math.sin(angle) * needle,
            fill=palette.text, width=3, capstyle="round")
        self.canvas.create_oval(cx - 5, cy - 5, cx + 5, cy + 5,
                                fill=palette.text, outline="")

        colour = next((c for low, high, c in bands if low <= value <= high),
                      palette.info)
        self.canvas.create_text(
            cx, cy - radius * 0.42, text=f"{value:.0f}", fill=colour,
            font=(self.theme.type.family, self.theme.type.size(22), "bold"))
        if self.label:
            self.canvas.create_text(
                cx, cy - radius * 0.16, text=self.label, fill=palette.text_muted,
                font=(self.theme.type.family, self.theme.type.size(10), "bold"))


class SparklineBar(ChartBase):
    """A compact bar strip for the alert timeline."""

    def __init__(self, master, *, color: Optional[str] = None, **kwargs):
        kwargs.setdefault("height", 60)
        super().__init__(master, **kwargs)
        self.color = color or self.theme.p.accent

    def draw(self) -> None:
        items = [(str(k), float(v)) for k, v in self._data]
        if not items:
            return self._draw_empty()
        width, height = self.width, self.height
        peak = max(v for _k, v in items) or 1
        slot = width / len(items)
        bar_w = max(2, slot * 0.7)

        for index, (_label, value) in enumerate(items):
            x = slot * index + slot / 2
            bar_h = max(1, (value / peak) * (height - 14))
            self.canvas.create_rectangle(
                x - bar_w / 2, height - bar_h - 2, x + bar_w / 2, height - 2,
                fill=self.color, outline="")


class TopologyCanvas(ChartBase):
    """A force-free radial network map.

    A full force-directed layout would be prettier and would also stutter at
    every refresh. A radial arrangement -- gateway in the centre, hosts on a
    ring ordered by risk -- is stable between redraws, which matters far more
    when an operator is trying to keep track of which node is which.
    """

    def __init__(self, master, *, on_select=None, **kwargs):
        kwargs.setdefault("height", 420)
        super().__init__(master, **kwargs)
        self.on_select = on_select
        self._nodes: Dict[str, Tuple[float, float]] = {}
        self._empty_message = "No conversations recorded yet"
        self.canvas.bind("<Button-1>", self._handle_click)

    def set_graph(self, nodes: Sequence[Dict[str, Any]],
                  edges: Sequence[Dict[str, Any]]) -> None:
        self._data = {"nodes": list(nodes), "edges": list(edges)}
        self.redraw()

    def _has_data(self) -> bool:
        return bool(self._data and self._data.get("nodes"))

    def draw(self) -> None:
        nodes = self._data["nodes"]
        edges = self._data["edges"]
        width, height = self.width, self.height
        palette = self.theme.p
        cx, cy = width / 2, height / 2
        radius = min(width, height) / 2 - 54

        centre_node = next((n for n in nodes if n.get("is_gateway")), None)
        ring = [n for n in nodes if n is not centre_node][:26]

        self._nodes.clear()
        positions: Dict[str, Tuple[float, float]] = {}

        if centre_node:
            positions[centre_node["ip"]] = (cx, cy)

        for index, node in enumerate(ring):
            angle = (2 * math.pi * index / max(1, len(ring))) - math.pi / 2
            positions[node["ip"]] = (cx + math.cos(angle) * radius,
                                     cy + math.sin(angle) * radius)
        self._nodes = positions

        peak = max((float(e.get("bytes") or e.get("packets") or 1)
                    for e in edges), default=1)
        for edge in edges:
            src = positions.get(edge.get("src_ip"))
            dst = positions.get(edge.get("dst_ip"))
            if not src or not dst:
                continue
            weight = float(edge.get("bytes") or edge.get("packets") or 1)
            thickness = 1 + min(4.0, (weight / peak) * 4)
            self.canvas.create_line(
                src[0], src[1], dst[0], dst[1],
                fill=palette.border_strong, width=thickness)

        for node in nodes:
            position = positions.get(node["ip"])
            if not position:
                continue
            x, y = position
            severity = Severity.coerce(node.get("risk_level", "INFO"))
            colour = self.theme.severity(severity)
            size = 20 if node.get("is_gateway") else 13

            self.canvas.create_oval(x - size - 3, y - size - 3,
                                    x + size + 3, y + size + 3,
                                    outline=colour, width=1.4, fill="")
            self.canvas.create_oval(x - size, y - size, x + size, y + size,
                                    fill=palette.elevated, outline=colour,
                                    width=2, tags=("node", node["ip"]))
            self.canvas.create_text(
                x, y, text=str(node.get("ports", "")) or "•", fill=colour,
                font=(self.theme.type.family, self.theme.type.size(9), "bold"))
            self.canvas.create_text(
                x, y + size + 11,
                text=str(node.get("label") or node["ip"])[:18],
                fill=palette.text_muted,
                font=(self.theme.type.family, self.theme.type.size(9)))

        self._legend()

    def _legend(self) -> None:
        palette = self.theme.p
        x, y = 12, 12
        for severity in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM,
                         Severity.LOW, Severity.INFO):
            colour = self.theme.severity(severity)
            self.canvas.create_oval(x, y - 4, x + 8, y + 4, fill=colour,
                                    outline="")
            self.canvas.create_text(
                x + 13, y, text=str(severity).title(), anchor="w",
                fill=palette.text_faint,
                font=(self.theme.type.family, self.theme.type.size(9)))
            y += 16

    def _handle_click(self, event) -> None:
        if not self.on_select:
            return
        for ip, (x, y) in self._nodes.items():
            if abs(event.x - x) < 20 and abs(event.y - y) < 20:
                try:
                    self.on_select(ip)
                except Exception:
                    pass
                return


class StackedBarChart(ChartBase):
    """Severity-stacked bars for the alert timeline."""

    def __init__(self, master, **kwargs):
        kwargs.setdefault("height", 150)
        super().__init__(master, **kwargs)

    def _has_data(self) -> bool:
        return bool(self._data and self._data.get("buckets"))

    def draw(self) -> None:
        buckets: List[str] = self._data["buckets"]
        series: Dict[str, List[float]] = self._data["series"]
        width, height = self.width, self.height
        top, bottom, left, right = 10, 22, 10, 10
        plot_h = max(1, height - top - bottom)
        plot_w = max(1, width - left - right)

        totals = [sum(series.get(s, [0] * len(buckets))[i]
                      for s in series) for i in range(len(buckets))]
        peak = max(totals) if totals and max(totals) > 0 else 1

        slot = plot_w / max(1, len(buckets))
        bar_w = max(2, slot * 0.74)
        palette = self.theme.p

        for index in range(len(buckets)):
            x = left + slot * index + slot / 2
            y = top + plot_h
            for severity in (Severity.INFO, Severity.LOW, Severity.MEDIUM,
                             Severity.HIGH, Severity.CRITICAL):
                values = series.get(str(severity), [])
                value = values[index] if index < len(values) else 0
                if not value:
                    continue
                segment = (value / peak) * plot_h
                self.canvas.create_rectangle(
                    x - bar_w / 2, y - segment, x + bar_w / 2, y,
                    fill=self.theme.severity(severity), outline="")
                y -= segment

        step = max(1, len(buckets) // 8)
        for index in range(0, len(buckets), step):
            self.canvas.create_text(
                left + slot * index + slot / 2, height - 9,
                text=str(buckets[index]), fill=palette.text_faint,
                font=(self.theme.type.family, self.theme.type.size(9)))
