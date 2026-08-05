"""Chart rendering for reports.

Charts are drawn with matplotlib into PNG bytes for embedding in PDFs. Every
function degrades to ``None`` when matplotlib is unavailable, and the PDF
generator then writes a data table in place of the chart -- the information is
never lost just because a plotting library is missing.

Colours match the application's dark SOC theme so a printed report and the
screen agree with each other.
"""
from __future__ import annotations

import io
import logging
from typing import Any, Dict, List, Optional, Sequence, Tuple

log = logging.getLogger(__name__)

try:  # pragma: no cover - environment dependent
    import matplotlib

    matplotlib.use("Agg")               # never try to open a window
    import matplotlib.pyplot as plt
    from matplotlib.figure import Figure

    MATPLOTLIB_AVAILABLE = True
except Exception:  # pragma: no cover
    MATPLOTLIB_AVAILABLE = False

SEVERITY_COLORS = {
    "CRITICAL": "#ef4444",
    "HIGH": "#f97316",
    "MEDIUM": "#eab308",
    "LOW": "#3b82f6",
    "INFO": "#64748b",
}

PALETTE = ["#22d3ee", "#a78bfa", "#34d399", "#fbbf24", "#f472b6",
           "#60a5fa", "#fb923c", "#4ade80", "#e879f9", "#94a3b8"]

BACKGROUND = "#ffffff"
FOREGROUND = "#1f2937"
GRID = "#e5e7eb"


def _figure(width: float = 6.0, height: float = 3.2):
    figure = Figure(figsize=(width, height), dpi=130, facecolor=BACKGROUND)
    axes = figure.add_subplot(111)
    axes.set_facecolor(BACKGROUND)
    for spine in ("top", "right"):
        axes.spines[spine].set_visible(False)
    for spine in ("left", "bottom"):
        axes.spines[spine].set_color(GRID)
    axes.tick_params(colors=FOREGROUND, labelsize=8)
    axes.yaxis.label.set_color(FOREGROUND)
    axes.xaxis.label.set_color(FOREGROUND)
    axes.title.set_color(FOREGROUND)
    axes.grid(True, axis="y", color=GRID, linewidth=0.6, alpha=0.8)
    axes.set_axisbelow(True)
    return figure, axes


def _render(figure) -> Optional[bytes]:
    try:
        buffer = io.BytesIO()
        figure.savefig(buffer, format="png", bbox_inches="tight",
                       facecolor=BACKGROUND)
        buffer.seek(0)
        return buffer.getvalue()
    except Exception:
        log.warning("Chart rendering failed", exc_info=True)
        return None


# --------------------------------------------------------------------------- #
# Chart types
# --------------------------------------------------------------------------- #
def severity_bar(counts: Dict[str, int], title: str = "Findings by severity",
                 width: float = 6.0, height: float = 3.0) -> Optional[bytes]:
    if not MATPLOTLIB_AVAILABLE or not counts:
        return None
    order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    labels = [s for s in order if counts.get(s)]
    if not labels:
        return None
    values = [counts[s] for s in labels]
    colors = [SEVERITY_COLORS[s] for s in labels]

    figure, axes = _figure(width, height)
    bars = axes.bar(labels, values, color=colors, width=0.62)
    axes.set_title(title, fontsize=11, pad=12, loc="left")
    axes.set_ylabel("Count", fontsize=9)
    for bar, value in zip(bars, values):
        axes.text(bar.get_x() + bar.get_width() / 2, bar.get_height(),
                  f"{value:,}", ha="center", va="bottom",
                  fontsize=9, color=FOREGROUND)
    axes.set_ylim(0, max(values) * 1.18)
    return _render(figure)


def category_barh(rows: List[Dict[str, Any]], title: str = "Attack categories",
                  limit: int = 10, width: float = 6.0,
                  height: float = 3.4) -> Optional[bytes]:
    if not MATPLOTLIB_AVAILABLE or not rows:
        return None
    data = [(str(r.get("label") or "UNKNOWN").replace("_", " ").title(),
             int(r.get("total") or 0)) for r in rows[:limit]]
    data = [d for d in data if d[1] > 0]
    if not data:
        return None
    data.reverse()
    labels = [d[0] for d in data]
    values = [d[1] for d in data]

    figure, axes = _figure(width, height)
    axes.barh(labels, values, color=PALETTE[:len(values)][::-1], height=0.62)
    axes.set_title(title, fontsize=11, pad=12, loc="left")
    axes.grid(True, axis="x", color=GRID, linewidth=0.6)
    axes.grid(False, axis="y")
    for index, value in enumerate(values):
        axes.text(value, index, f" {value:,}", va="center",
                  fontsize=8, color=FOREGROUND)
    axes.set_xlim(0, max(values) * 1.15)
    return _render(figure)


def protocol_pie(distribution: Dict[str, int],
                 title: str = "Protocol distribution",
                 limit: int = 8, width: float = 4.6,
                 height: float = 3.4) -> Optional[bytes]:
    if not MATPLOTLIB_AVAILABLE or not distribution:
        return None
    items = sorted(distribution.items(), key=lambda kv: kv[1], reverse=True)
    items = [(k, v) for k, v in items if v > 0][:limit]
    if not items:
        return None
    other = sum(v for k, v in sorted(distribution.items(),
                                     key=lambda kv: kv[1], reverse=True)[limit:])
    if other:
        items.append(("Other", other))

    figure = Figure(figsize=(width, height), dpi=130, facecolor=BACKGROUND)
    axes = figure.add_subplot(111)
    wedges, _texts, autotexts = axes.pie(
        [v for _, v in items],
        labels=[k for k, _ in items],
        colors=PALETTE[:len(items)],
        autopct=lambda pct: f"{pct:.0f}%" if pct >= 4 else "",
        startangle=110,
        wedgeprops={"edgecolor": BACKGROUND, "linewidth": 1.4},
        textprops={"fontsize": 8, "color": FOREGROUND},
    )
    for text in autotexts:
        text.set_color("#ffffff")
        text.set_fontsize(8)
    axes.set_title(title, fontsize=11, pad=12)
    axes.axis("equal")
    return _render(figure)


def timeline_line(points: Sequence[Tuple[str, float]],
                  title: str = "Activity timeline",
                  ylabel: str = "Events", width: float = 7.0,
                  height: float = 2.8, fill: bool = True) -> Optional[bytes]:
    if not MATPLOTLIB_AVAILABLE or not points:
        return None
    labels = [str(p[0]) for p in points]
    values = [float(p[1]) for p in points]
    if not any(values):
        return None

    figure, axes = _figure(width, height)
    axes.plot(range(len(values)), values, color="#22d3ee", linewidth=1.8)
    if fill:
        axes.fill_between(range(len(values)), values, color="#22d3ee", alpha=0.16)
    axes.set_title(title, fontsize=11, pad=12, loc="left")
    axes.set_ylabel(ylabel, fontsize=9)

    # Only label a readable number of ticks, whatever the series length.
    step = max(1, len(labels) // 10)
    positions = list(range(0, len(labels), step))
    axes.set_xticks(positions)
    axes.set_xticklabels([labels[i] for i in positions], rotation=45,
                         ha="right", fontsize=7)
    axes.set_ylim(0, max(values) * 1.2 or 1)
    return _render(figure)


def top_list_barh(rows: List[Dict[str, Any]], title: str,
                  label_key: str = "label", value_key: str = "total",
                  limit: int = 8, color: str = "#f97316",
                  width: float = 6.0, height: float = 3.0) -> Optional[bytes]:
    if not MATPLOTLIB_AVAILABLE or not rows:
        return None
    data = [(str(r.get(label_key) or "unknown"), int(r.get(value_key) or 0))
            for r in rows[:limit]]
    data = [d for d in data if d[1] > 0]
    if not data:
        return None
    data.reverse()

    figure, axes = _figure(width, height)
    axes.barh([d[0] for d in data], [d[1] for d in data],
              color=color, height=0.6)
    axes.set_title(title, fontsize=11, pad=12, loc="left")
    axes.grid(True, axis="x", color=GRID, linewidth=0.6)
    axes.grid(False, axis="y")
    values = [d[1] for d in data]
    for index, value in enumerate(values):
        axes.text(value, index, f" {value:,}", va="center", fontsize=8,
                  color=FOREGROUND)
    axes.set_xlim(0, max(values) * 1.15)
    return _render(figure)


def risk_gauge(score: float, title: str = "Overall risk",
               width: float = 3.4, height: float = 2.2) -> Optional[bytes]:
    """Horizontal risk meter -- easier to read in print than a dial."""
    if not MATPLOTLIB_AVAILABLE:
        return None
    score = max(0.0, min(100.0, float(score)))
    figure = Figure(figsize=(width, height), dpi=130, facecolor=BACKGROUND)
    axes = figure.add_subplot(111)
    axes.set_facecolor(BACKGROUND)

    bands = [(0, 15, "#22c55e"), (15, 35, "#3b82f6"), (35, 60, "#eab308"),
             (60, 85, "#f97316"), (85, 100, "#ef4444")]
    for start, end, color in bands:
        axes.barh([0], [end - start], left=start, color=color, height=0.42,
                  alpha=0.85)

    axes.plot([score, score], [-0.32, 0.32], color=FOREGROUND, linewidth=2.4)
    axes.text(score, 0.52, f"{score:.0f}", ha="center", fontsize=13,
              fontweight="bold", color=FOREGROUND)
    axes.set_xlim(0, 100)
    axes.set_ylim(-0.8, 0.95)
    axes.set_yticks([])
    axes.set_xticks([0, 25, 50, 75, 100])
    axes.tick_params(colors=FOREGROUND, labelsize=8)
    for spine in axes.spines.values():
        spine.set_visible(False)
    axes.set_title(title, fontsize=10, pad=10)
    return _render(figure)


def stacked_severity_timeline(buckets: List[str],
                              series: Dict[str, List[int]],
                              title: str = "Alerts over time",
                              width: float = 7.0,
                              height: float = 3.0) -> Optional[bytes]:
    if not MATPLOTLIB_AVAILABLE or not buckets:
        return None
    figure, axes = _figure(width, height)
    bottom = [0.0] * len(buckets)
    plotted = False
    for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        values = series.get(severity)
        if not values or not any(values):
            continue
        axes.bar(range(len(buckets)), values, bottom=bottom,
                 color=SEVERITY_COLORS[severity], label=severity.title(),
                 width=0.75)
        bottom = [b + v for b, v in zip(bottom, values)]
        plotted = True
    if not plotted:
        return None

    axes.set_title(title, fontsize=11, pad=12, loc="left")
    step = max(1, len(buckets) // 12)
    positions = list(range(0, len(buckets), step))
    axes.set_xticks(positions)
    axes.set_xticklabels([buckets[i] for i in positions], rotation=45,
                         ha="right", fontsize=7)
    axes.legend(fontsize=7, frameon=False, ncol=5, loc="upper left",
                bbox_to_anchor=(0, 1.02))
    return _render(figure)
