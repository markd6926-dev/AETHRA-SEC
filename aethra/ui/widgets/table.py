"""Data table built on ``ttk.Treeview``.

CustomTkinter has no table widget. Rather than build one out of frames -- which
becomes unusable past a few hundred rows -- this wraps ``ttk.Treeview``, which
is virtualised by Tk and stays responsive with tens of thousands of rows, and
restyles it to match the SOC theme.

Features the views rely on: click-to-sort, severity row tinting, selection
callbacks, a context menu, incremental append for live streams, and a bounded
row count so a running capture cannot grow the table without limit.
"""
from __future__ import annotations

import logging
import tkinter as tk
from tkinter import ttk
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

import customtkinter as ctk

from ...core.constants import Severity
from ..theme import Theme, get_theme

log = logging.getLogger(__name__)

#: (heading, width, anchor)
Column = Tuple[str, int, str]


class DataTable(ctk.CTkFrame):
    def __init__(self, master, columns: Sequence[Column], *,
                 theme: Optional[Theme] = None,
                 on_select: Optional[Callable[[Dict[str, Any]], None]] = None,
                 on_double_click: Optional[Callable[[Dict[str, Any]], None]] = None,
                 severity_column: Optional[str] = None,
                 max_rows: int = 0,
                 height: int = 18,
                 context_menu: Optional[Sequence[Tuple[str, Callable]]] = None,
                 **kwargs):
        self.theme = theme or get_theme()
        palette = self.theme.p
        kwargs.setdefault("fg_color", "transparent")
        super().__init__(master, **kwargs)

        self.columns = list(columns)
        self.column_ids = [self._identifier(c[0]) for c in self.columns]
        self.severity_column = severity_column
        self.on_select = on_select
        self.on_double_click = on_double_click
        self.max_rows = max_rows

        self._rows: Dict[str, Dict[str, Any]] = {}
        self._sort_column: Optional[str] = None
        self._sort_reverse = False

        self._style_name = f"Aethra.Treeview.{id(self)}"
        self._apply_style()

        container = tk.Frame(self, bg=palette.surface, highlightthickness=0, bd=0)
        container.pack(fill="both", expand=True)

        self.tree = ttk.Treeview(
            container, columns=self.column_ids, show="headings",
            style=self._style_name, height=height, selectmode="browse")

        for (heading, width, anchor), identifier in zip(self.columns,
                                                        self.column_ids):
            self.tree.heading(identifier, text=heading, anchor="w",
                              command=lambda c=identifier: self.sort_by(c))
            self.tree.column(identifier, width=width, anchor=anchor,
                             minwidth=max(40, width // 2),
                             stretch=(width >= 160))

        vertical = ttk.Scrollbar(container, orient="vertical",
                                 command=self.tree.yview,
                                 style=f"{self._style_name}.Vertical.TScrollbar")
        horizontal = ttk.Scrollbar(container, orient="horizontal",
                                   command=self.tree.xview,
                                   style=f"{self._style_name}.Horizontal.TScrollbar")
        self.tree.configure(yscrollcommand=vertical.set,
                            xscrollcommand=horizontal.set)

        self.tree.grid(row=0, column=0, sticky="nsew")
        vertical.grid(row=0, column=1, sticky="ns")
        horizontal.grid(row=1, column=0, sticky="ew")
        container.grid_rowconfigure(0, weight=1)
        container.grid_columnconfigure(0, weight=1)

        self._configure_tags()

        # Columns are declared at a comfortable width; when the pane is
        # narrower than their sum, shrink them proportionally rather than
        # leaving the operator to discover a horizontal scrollbar and a
        # half-hidden column.
        self._base_widths = [c[1] for c in self.columns]
        self.tree.bind("<Configure>", self._fit_columns)

        self.tree.bind("<<TreeviewSelect>>", self._handle_select)
        if on_double_click:
            self.tree.bind("<Double-1>", self._handle_double_click)

        self._menu: Optional[tk.Menu] = None
        if context_menu:
            self._build_context_menu(context_menu)

    # -------------------------------------------------------------- style --
    @staticmethod
    def _identifier(heading: str) -> str:
        return heading.lower().replace(" ", "_").replace("/", "_").replace(".", "")

    def _apply_style(self) -> None:
        palette = self.theme.p
        style = ttk.Style()
        try:
            style.theme_use("clam")     # the only built-in theme that restyles cleanly
        except tk.TclError:
            pass

        row_height = max(22, int(24 * self.theme.type.scale))
        style.configure(
            self._style_name,
            background=palette.surface,
            fieldbackground=palette.surface,
            foreground=palette.text,
            rowheight=row_height,
            borderwidth=0,
            font=(self.theme.type.family, self.theme.type.size(11)))
        style.configure(
            f"{self._style_name}.Heading",
            background=palette.surface_alt,
            foreground=palette.text_muted,
            relief="flat",
            borderwidth=0,
            padding=(8, 7),
            font=(self.theme.type.family, self.theme.type.size(10), "bold"))
        style.map(f"{self._style_name}.Heading",
                  background=[("active", palette.surface_hover)],
                  foreground=[("active", palette.text)])
        style.map(self._style_name,
                  background=[("selected", palette.accent_soft)],
                  foreground=[("selected", palette.text)])
        style.layout(self._style_name, [
            (f"{self._style_name}.treearea", {"sticky": "nswe"})
        ])

        for orientation in ("Vertical", "Horizontal"):
            style.configure(
                f"{self._style_name}.{orientation}.TScrollbar",
                background=palette.surface_alt,
                troughcolor=palette.surface,
                bordercolor=palette.surface,
                arrowcolor=palette.text_faint,
                relief="flat", borderwidth=0)
            style.map(f"{self._style_name}.{orientation}.TScrollbar",
                      background=[("active", palette.border_strong)])

    def _configure_tags(self) -> None:
        palette = self.theme.p
        self.tree.tag_configure("odd", background=palette.surface)
        self.tree.tag_configure("even", background=palette.surface_alt)
        for severity in Severity:
            colour = self.theme.severity(severity)
            self.tree.tag_configure(f"sev_{severity.value}", foreground=colour)
        self.tree.tag_configure("muted", foreground=palette.text_faint)
        self.tree.tag_configure("flagged", foreground=palette.medium)

    # --------------------------------------------------------------- data --
    def set_rows(self, rows: Sequence[Dict[str, Any]], *,
                 values_key: str = "values") -> None:
        """Replace the entire contents.

        Each row is ``{"values": [...], "severity": ..., "data": {...}}``.
        ``data`` is whatever the view wants back in the selection callback.
        """
        self.clear()
        for index, row in enumerate(rows):
            self._insert(row, index, values_key)

    def append(self, row: Dict[str, Any], *, values_key: str = "values",
               at_top: bool = True) -> str:
        """Add one row -- used by the live packet and alert streams."""
        index = len(self._rows)
        item = self._insert(row, index, values_key,
                            position=0 if at_top else "end")
        if self.max_rows and len(self._rows) > self.max_rows:
            self._trim()
        return item

    def _insert(self, row: Dict[str, Any], index: int, values_key: str,
                position: Any = "end") -> str:
        values = row.get(values_key, [])
        tags: List[str] = ["even" if index % 2 else "odd"]

        severity = row.get("severity")
        if severity is not None:
            tags.append(f"sev_{Severity.coerce(severity).value}")
        for extra in row.get("tags", []):
            tags.append(str(extra))

        item = self.tree.insert("", position, values=tuple(
            "" if v is None else str(v) for v in values), tags=tuple(tags))
        self._rows[item] = row.get("data", row)
        return item

    def _trim(self) -> None:
        children = self.tree.get_children()
        excess = len(children) - self.max_rows
        if excess <= 0:
            return
        for item in children[-excess:]:
            self.tree.delete(item)
            self._rows.pop(item, None)

    def clear(self) -> None:
        for item in self.tree.get_children():
            self.tree.delete(item)
        self._rows.clear()

    @property
    def row_count(self) -> int:
        return len(self.tree.get_children())

    # ---------------------------------------------------------- selection --
    def selected(self) -> Optional[Dict[str, Any]]:
        selection = self.tree.selection()
        if not selection:
            return None
        return self._rows.get(selection[0])

    def select_first(self) -> None:
        children = self.tree.get_children()
        if children:
            self.tree.selection_set(children[0])
            self.tree.focus(children[0])

    def _handle_select(self, _event=None) -> None:
        if not self.on_select:
            return
        record = self.selected()
        if record is not None:
            try:
                self.on_select(record)
            except Exception:
                log.exception("Table selection handler failed")

    def _handle_double_click(self, _event=None) -> None:
        record = self.selected()
        if record is not None and self.on_double_click:
            try:
                self.on_double_click(record)
            except Exception:
                log.exception("Table double-click handler failed")

    # ------------------------------------------------------ context menu --
    def _build_context_menu(self, entries: Sequence[Tuple[str, Callable]]) -> None:
        palette = self.theme.p
        self._menu = tk.Menu(self, tearoff=0,
                             bg=palette.elevated, fg=palette.text,
                             activebackground=palette.accent_soft,
                             activeforeground=palette.text,
                             bd=0, relief="flat",
                             font=(self.theme.type.family,
                                   self.theme.type.size(10)))
        for label, command in entries:
            if label == "-":
                self._menu.add_separator()
            else:
                self._menu.add_command(
                    label=label,
                    command=lambda c=command: self._invoke_menu(c))
        self.tree.bind("<Button-3>", self._show_menu)
        self.tree.bind("<Button-2>", self._show_menu)     # macOS

    def _invoke_menu(self, command: Callable) -> None:
        record = self.selected()
        try:
            command(record) if record is not None else command(None)
        except Exception:
            log.exception("Context-menu action failed")

    def _show_menu(self, event) -> None:
        if self._menu is None:
            return
        item = self.tree.identify_row(event.y)
        if item:
            self.tree.selection_set(item)
            self.tree.focus(item)
        try:
            self._menu.tk_popup(event.x_root, event.y_root)
        finally:
            self._menu.grab_release()

    # ------------------------------------------------------------ sorting --
    def sort_by(self, column: str) -> None:
        if column not in self.column_ids:
            return
        self._sort_reverse = (not self._sort_reverse
                              if self._sort_column == column else False)
        self._sort_column = column

        rows = [(self.tree.set(item, column), item)
                for item in self.tree.get_children("")]
        rows.sort(key=lambda pair: _sort_key(pair[0]), reverse=self._sort_reverse)
        for index, (_value, item) in enumerate(rows):
            self.tree.move(item, "", index)
            tags = [t for t in self.tree.item(item, "tags")
                    if t not in ("odd", "even")]
            tags.append("even" if index % 2 else "odd")
            self.tree.item(item, tags=tuple(tags))

        arrow = " ▲" if not self._sort_reverse else " ▼"
        for (heading, _w, _a), identifier in zip(self.columns, self.column_ids):
            self.tree.heading(identifier,
                              text=heading + (arrow if identifier == column else ""))

    def _column_minimums(self) -> List[int]:
        """Smallest width each column may take without cutting its header.

        ``ttk.Treeview`` clips cell text without an ellipsis, so a column that
        shrinks past its header shows "CRITICA" and the operator cannot tell
        whether that is a truncation or a different value. Measuring the header
        gives every column a floor that keeps it self-explanatory.
        """
        cached = getattr(self, "_minimums_cache", None)
        if cached is not None:
            return cached

        import tkinter.font as tkfont

        try:
            font = tkfont.Font(family=self.theme.type.family,
                               size=self.theme.type.size(10), weight="bold")
            measure = font.measure
        except Exception:
            measure = lambda text: len(text) * 8      # noqa: E731

        minimums = []
        for (heading, base, _anchor) in self.columns:
            floor = min(base, measure(str(heading)) + 26)
            minimums.append(max(38, int(floor)))
        self._minimums_cache = minimums
        return minimums

    def _fit_columns(self, _event=None) -> None:
        """Scale column widths to the available space.

        Only shrinks: growing every column to fill a wide window turns a dense
        table into whitespace. Wide text columns give up proportionally more
        than narrow numeric ones, which are already at their minimum.
        """
        available = self.tree.winfo_width()
        if available <= 1:
            return
        total = sum(self._base_widths)
        if total <= available:
            for width, identifier in zip(self._base_widths, self.column_ids):
                self.tree.column(identifier, width=width)
            return

        minimums = self._column_minimums()
        slack = total - sum(minimums)
        deficit = total - available
        if slack <= 0:
            return
        ratio = min(1.0, deficit / slack)

        for base, minimum, identifier in zip(self._base_widths, minimums,
                                             self.column_ids):
            width = int(base - (base - minimum) * ratio)
            self.tree.column(identifier, width=max(minimum, width))

    def autosize(self, sample: int = 120) -> None:
        """Widen columns to fit their content, within sensible bounds."""
        font_width = max(6, int(7 * self.theme.type.scale))
        for (heading, width, _anchor), identifier in zip(self.columns,
                                                         self.column_ids):
            longest = len(heading)
            for item in self.tree.get_children("")[:sample]:
                longest = max(longest, len(str(self.tree.set(item, identifier))))
            self.tree.column(identifier,
                             width=min(460, max(width, longest * font_width + 18)))


def _sort_key(value: str):
    """Sort numerically when possible, then by date, then lexically."""
    text = str(value).strip()
    if not text or text == "-":
        return (2, "")
    cleaned = text.replace(",", "").replace("%", "").rstrip("KMB")
    try:
        return (0, float(cleaned))
    except ValueError:
        pass
    return (1, text.lower())
