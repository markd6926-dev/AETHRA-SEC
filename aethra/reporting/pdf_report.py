"""PDF report generation with ReportLab.

The report is written for two audiences in one document: an executive summary
that a department head can read in ninety seconds, followed by the technical
detail an administrator needs to act. Mitigation guidance is included inline
with the findings rather than in an appendix, because an appendix does not get
read.
"""
from __future__ import annotations

import datetime as dt
import io
import logging
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from ..core.constants import APP_NAME, APP_VERSION, Severity, ThreatLevel
from ..core.exceptions import ReportError
from ..utils.formatters import human_bytes, human_count, truncate
from . import charts

log = logging.getLogger(__name__)

try:  # pragma: no cover - environment dependent
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_CENTER, TA_LEFT
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import (
        HRFlowable,
        Image,
        KeepTogether,
        PageBreak,
        Paragraph,
        SimpleDocTemplate,
        Spacer,
        Table,
        TableStyle,
    )

    REPORTLAB_AVAILABLE = True
except Exception:  # pragma: no cover
    REPORTLAB_AVAILABLE = False

# Print palette: dark enough to read on paper, related to the screen theme.
NAVY = "#0f172a"
SLATE = "#334155"
MUTED = "#64748b"
ACCENT = "#0e7490"
LINE = "#cbd5e1"
SEVERITY_HEX = {
    "CRITICAL": "#b91c1c", "HIGH": "#c2410c", "MEDIUM": "#a16207",
    "LOW": "#1d4ed8", "INFO": "#475569",
}


class PDFReportBuilder:
    """Builds an AETHRA-SEC assessment report."""

    def __init__(self, title: str, *, subtitle: str = "",
                 author: str = "", organisation: str = "Security Operations"):
        if not REPORTLAB_AVAILABLE:
            raise ReportError(
                "PDF generation is unavailable",
                detail="The reportlab package is not installed.",
                hint="pip install reportlab, or export the report as CSV or Excel.")
        self.title = title
        self.subtitle = subtitle
        self.author = author
        self.organisation = organisation
        self.generated_at = dt.datetime.now()
        self.story: List[Any] = []
        self._styles = self._build_styles()

    # ------------------------------------------------------------- styles --
    def _build_styles(self) -> Dict[str, Any]:
        base = getSampleStyleSheet()
        return {
            "title": ParagraphStyle(
                "AethraTitle", parent=base["Title"], fontSize=26, leading=30,
                textColor=colors.HexColor(NAVY), spaceAfter=4, alignment=TA_LEFT),
            "subtitle": ParagraphStyle(
                "AethraSubtitle", parent=base["Normal"], fontSize=11.5, leading=16,
                textColor=colors.HexColor(MUTED), spaceAfter=16),
            "h1": ParagraphStyle(
                "AethraH1", parent=base["Heading1"], fontSize=16, leading=20,
                textColor=colors.HexColor(NAVY), spaceBefore=16, spaceAfter=8),
            "h2": ParagraphStyle(
                "AethraH2", parent=base["Heading2"], fontSize=12.5, leading=16,
                textColor=colors.HexColor(ACCENT), spaceBefore=12, spaceAfter=6),
            "h3": ParagraphStyle(
                "AethraH3", parent=base["Heading3"], fontSize=11, leading=14,
                textColor=colors.HexColor(SLATE), spaceBefore=8, spaceAfter=4),
            "body": ParagraphStyle(
                "AethraBody", parent=base["BodyText"], fontSize=9.5, leading=14,
                textColor=colors.HexColor(SLATE), spaceAfter=6),
            "small": ParagraphStyle(
                "AethraSmall", parent=base["BodyText"], fontSize=8, leading=11,
                textColor=colors.HexColor(MUTED)),
            "cell": ParagraphStyle(
                "AethraCell", parent=base["BodyText"], fontSize=8, leading=10.5,
                textColor=colors.HexColor(SLATE), spaceAfter=0),
            "mono": ParagraphStyle(
                "AethraMono", parent=base["BodyText"], fontName="Courier",
                fontSize=7.6, leading=10, textColor=colors.HexColor(NAVY),
                backColor=colors.HexColor("#f1f5f9"), borderPadding=5,
                spaceAfter=6),
            "kicker": ParagraphStyle(
                "AethraKicker", parent=base["Normal"], fontSize=8,
                textColor=colors.HexColor(MUTED), alignment=TA_CENTER),
        }

    # ------------------------------------------------------------ content --
    def cover(self, summary_lines: Optional[Sequence[str]] = None,
              posture: Optional[Dict[str, Any]] = None) -> "PDFReportBuilder":
        styles = self._styles
        self.story.append(Spacer(1, 12 * mm))
        self.story.append(Paragraph(
            f'<font color="{ACCENT}"><b>{APP_NAME}</b></font>', styles["h2"]))
        self.story.append(Paragraph(self.title, styles["title"]))
        if self.subtitle:
            self.story.append(Paragraph(self.subtitle, styles["subtitle"]))
        self.story.append(HRFlowable(width="100%", thickness=1.2,
                                     color=colors.HexColor(LINE),
                                     spaceBefore=2, spaceAfter=12))

        meta = [
            ["Generated", self.generated_at.strftime("%d %B %Y at %H:%M")],
            ["Prepared by", self.author or "AETHRA-SEC"],
            ["Organisation", self.organisation],
            ["Platform version", f"{APP_NAME} {APP_VERSION}"],
        ]
        table = Table(meta, colWidths=[38 * mm, 120 * mm])
        table.setStyle(TableStyle([
            ("FONTSIZE", (0, 0), (-1, -1), 9),
            ("TEXTCOLOR", (0, 0), (0, -1), colors.HexColor(MUTED)),
            ("TEXTCOLOR", (1, 0), (1, -1), colors.HexColor(SLATE)),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ]))
        self.story.append(table)
        self.story.append(Spacer(1, 8 * mm))

        if posture:
            self._posture_block(posture)
        if summary_lines:
            self.story.append(Paragraph("Executive summary", styles["h1"]))
            for line in summary_lines:
                self.story.append(Paragraph(f"&bull;&nbsp;&nbsp;{line}", styles["body"]))
        return self

    def _posture_block(self, posture: Dict[str, Any]) -> None:
        level = posture.get("threat_level", "GREEN")
        score = float(posture.get("threat_score") or 0)
        try:
            label = ThreatLevel(str(level)).label
        except ValueError:
            label = str(level)

        image = self._image(charts.risk_gauge(score, "Overall network risk"),
                            width=76 * mm)
        stats = [
            ["Posture", label],
            ["Risk index", f"{score:.0f} / 100"],
            ["Open threats", human_count(posture.get("open_threats", 0))],
            ["Critical findings", human_count(posture.get("critical", 0))],
            ["Hosts assessed", human_count(posture.get("hosts", 0))],
        ]
        stat_table = Table(stats, colWidths=[34 * mm, 30 * mm])
        stat_table.setStyle(TableStyle([
            ("FONTSIZE", (0, 0), (-1, -1), 9),
            ("TEXTCOLOR", (0, 0), (0, -1), colors.HexColor(MUTED)),
            ("TEXTCOLOR", (1, 0), (1, -1), colors.HexColor(NAVY)),
            ("FONTNAME", (1, 0), (1, -1), "Helvetica-Bold"),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ]))
        layout = Table([[stat_table, image or ""]],
                       colWidths=[68 * mm, 90 * mm])
        layout.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP")]))
        self.story.append(layout)
        self.story.append(Spacer(1, 6 * mm))

    def heading(self, text: str, level: int = 1) -> "PDFReportBuilder":
        self.story.append(Paragraph(text, self._styles[f"h{min(level, 3)}"]))
        return self

    def paragraph(self, text: str, style: str = "body") -> "PDFReportBuilder":
        self.story.append(Paragraph(text, self._styles[style]))
        return self

    def bullets(self, items: Sequence[str]) -> "PDFReportBuilder":
        for item in items:
            self.story.append(Paragraph(f"&bull;&nbsp;&nbsp;{item}",
                                        self._styles["body"]))
        return self

    def code(self, text: str) -> "PDFReportBuilder":
        escaped = (str(text).replace("&", "&amp;").replace("<", "&lt;")
                   .replace(">", "&gt;").replace("\n", "<br/>"))
        self.story.append(Paragraph(escaped, self._styles["mono"]))
        return self

    def spacer(self, millimetres: float = 4) -> "PDFReportBuilder":
        self.story.append(Spacer(1, millimetres * mm))
        return self

    def page_break(self) -> "PDFReportBuilder":
        self.story.append(PageBreak())
        return self

    def table(self, headers: Sequence[str], rows: Sequence[Sequence[Any]],
              *, col_widths: Optional[Sequence[float]] = None,
              severity_column: Optional[int] = None,
              wrap_columns: Sequence[int] = (),
              empty_message: str = "No records.") -> "PDFReportBuilder":
        if not rows:
            self.story.append(Paragraph(f"<i>{empty_message}</i>",
                                        self._styles["small"]))
            self.story.append(Spacer(1, 3 * mm))
            return self

        styles = self._styles
        data: List[List[Any]] = [
            [Paragraph(f"<b>{h}</b>", styles["cell"]) for h in headers]]
        for row in rows:
            rendered = []
            for index, value in enumerate(row):
                text = "" if value is None else str(value)
                if index in wrap_columns:
                    rendered.append(Paragraph(_escape(text), styles["cell"]))
                else:
                    rendered.append(Paragraph(_escape(truncate(text, 60)),
                                              styles["cell"]))
            data.append(rendered)

        table = Table(data, colWidths=col_widths, repeatRows=1, hAlign="LEFT")
        style = [
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e2e8f0")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.HexColor(NAVY)),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor(LINE)),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 5),
            ("RIGHTPADDING", (0, 0), (-1, -1), 5),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1),
             [colors.white, colors.HexColor("#f8fafc")]),
        ]
        if severity_column is not None:
            for index, row in enumerate(rows, start=1):
                if severity_column < len(row):
                    hex_color = SEVERITY_HEX.get(str(row[severity_column]).upper())
                    if hex_color:
                        style.append(("TEXTCOLOR", (severity_column, index),
                                      (severity_column, index),
                                      colors.HexColor(hex_color)))
                        style.append(("FONTNAME", (severity_column, index),
                                      (severity_column, index), "Helvetica-Bold"))
        table.setStyle(TableStyle(style))
        self.story.append(table)
        self.story.append(Spacer(1, 4 * mm))
        return self

    def chart(self, png: Optional[bytes], width: float = 150,
              caption: str = "") -> "PDFReportBuilder":
        image = self._image(png, width=width * mm / 150 * mm if width < 10 else width * mm)
        if image is None:
            if caption:
                self.story.append(Paragraph(
                    f"<i>Chart unavailable: {caption}</i>", self._styles["small"]))
            return self
        self.story.append(image)
        if caption:
            self.story.append(Paragraph(caption, self._styles["kicker"]))
        self.story.append(Spacer(1, 4 * mm))
        return self

    def _image(self, png: Optional[bytes], width: float = 150 * mm):
        if not png:
            return None
        try:
            buffer = io.BytesIO(png)
            image = Image(buffer)
            ratio = image.imageHeight / float(image.imageWidth or 1)
            image.drawWidth = width
            image.drawHeight = width * ratio
            image.hAlign = "LEFT"
            return image
        except Exception:
            log.debug("Failed to embed chart image", exc_info=True)
            return None

    def keep_together(self, builder_fn) -> "PDFReportBuilder":
        """Render a block that must not be split across a page boundary."""
        marker = len(self.story)
        builder_fn(self)
        block = self.story[marker:]
        del self.story[marker:]
        self.story.append(KeepTogether(block))
        return self

    # -------------------------------------------------------------- build --
    def save(self, path: str) -> str:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        document = SimpleDocTemplate(
            str(target), pagesize=A4,
            leftMargin=18 * mm, rightMargin=18 * mm,
            topMargin=16 * mm, bottomMargin=18 * mm,
            title=self.title, author=self.author or APP_NAME,
            subject=self.subtitle, creator=f"{APP_NAME} {APP_VERSION}")
        try:
            document.build(self.story, onFirstPage=self._decorate,
                           onLaterPages=self._decorate)
        except Exception as exc:
            raise ReportError("Failed to build the PDF report",
                              detail=str(exc)) from exc
        log.info("Wrote PDF report to %s", target)
        return str(target)

    def _decorate(self, canvas, document) -> None:
        canvas.saveState()
        width, _height = A4

        canvas.setStrokeColor(colors.HexColor(LINE))
        canvas.setLineWidth(0.5)
        canvas.line(18 * mm, 12 * mm, width - 18 * mm, 12 * mm)

        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(colors.HexColor(MUTED))
        canvas.drawString(18 * mm, 7.5 * mm,
                          f"{APP_NAME} {APP_VERSION}  |  {self.title}")
        canvas.drawRightString(width - 18 * mm, 7.5 * mm,
                               f"Page {canvas.getPageNumber()}")
        canvas.drawCentredString(
            width / 2, 7.5 * mm,
            self.generated_at.strftime("%Y-%m-%d %H:%M"))

        if document.page > 1:
            canvas.setFont("Helvetica-Bold", 7.5)
            canvas.setFillColor(colors.HexColor(ACCENT))
            canvas.drawString(18 * mm, A4[1] - 10 * mm, APP_NAME.upper())
        canvas.restoreState()


def _escape(text: str) -> str:
    return (str(text).replace("&", "&amp;").replace("<", "&lt;")
            .replace(">", "&gt;"))
