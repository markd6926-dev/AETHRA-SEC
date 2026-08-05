"""Report generation.

Five report types, each answering a different question:

============  ===========================================================
Type          Question it answers
============  ===========================================================
FULL          What is the overall security posture of this network?
SCAN          What did this specific assessment find, and what do I fix?
THREAT        What has been detected, and what should we do about it?
TRAFFIC       What is actually on the wire?
EXECUTIVE     What does management need to know in two pages?
============  ===========================================================

Every report is written to disk, checksummed, and recorded in the ``reports``
table so it can be reopened later and so the audit trail shows who generated
what.
"""
from __future__ import annotations

import datetime as dt
import logging
import os
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..core.config import AppConfig, get_config
from ..core.constants import APP_NAME, Permission, Severity, ThreatLevel, Topic
from ..core.event_bus import EventBus, get_bus
from ..core.exceptions import ReportError, ValidationError
from ..database.repositories import RepositoryBundle
from ..engines.mitigation import MitigationRecommender
from ..models.security import Report
from ..reporting import charts
from ..reporting.exporters import (
    export_alerts_csv,
    export_hosts_csv,
    export_scan_csv,
    export_threats_csv,
    export_vulnerabilities_csv,
    export_workbook,
)
from ..reporting.pdf_report import PDFReportBuilder
from ..utils import crypto
from ..utils.formatters import (
    fmt_ts,
    human_bytes,
    human_count,
    human_duration,
    sanitise_filename,
    timestamp_slug,
    truncate,
)
from .auth_service import AuthService
from .security_services import _GuardedService

log = logging.getLogger(__name__)

REPORT_TYPES = {
    "FULL": "Full Security Assessment",
    "EXECUTIVE": "Executive Summary",
    "SCAN": "Vulnerability Assessment",
    "THREAT": "Threat and Incident Report",
    "TRAFFIC": "Network Traffic Analysis",
}

FORMATS = ["PDF", "CSV", "XLSX"]


class ReportService(_GuardedService):
    def __init__(self, repos: RepositoryBundle, auth: AuthService,
                 recommender: MitigationRecommender, *,
                 cfg: Optional[AppConfig] = None,
                 bus: Optional[EventBus] = None,
                 dashboard: Any = None):
        super().__init__(repos, auth, cfg=cfg)
        self.recommender = recommender
        self.bus = bus or get_bus()
        self.dashboard = dashboard

    # ------------------------------------------------------------ entry --
    def generate(self, report_type: str = "FULL", fmt: str = "PDF", *,
                 days: int = 7, scan_id: Optional[int] = None,
                 title: str = "", organisation: str = "") -> Report:
        self._guard(Permission.REPORT_GENERATE)

        report_type = (report_type or "FULL").upper()
        fmt = (fmt or "PDF").upper()
        if report_type not in REPORT_TYPES:
            raise ValidationError(f"Unknown report type '{report_type}'")
        if fmt not in FORMATS:
            raise ValidationError(f"Unsupported format '{fmt}'")
        if report_type == "SCAN" and not scan_id:
            raise ValidationError("Select a scan to report on")

        period_end = dt.datetime.now()
        period_start = period_end - dt.timedelta(days=max(1, days))
        title = title or REPORT_TYPES[report_type]

        filename = (f"{sanitise_filename(report_type.lower())}_"
                    f"{timestamp_slug(period_end)}.{fmt.lower()}")
        path = Path(self.cfg.paths.reports_dir) / filename

        data = self._gather(report_type, period_start, period_end, scan_id)

        if fmt == "PDF":
            self._build_pdf(path, report_type, title, organisation, data)
        elif fmt == "XLSX":
            self._build_xlsx(path, report_type, data)
        else:
            self._build_csv(path, report_type, data)

        size = path.stat().st_size if path.exists() else 0
        checksum = crypto.file_checksum(str(path)) if path.exists() else ""

        report_id = self.repos.reports.record(
            user_id=self._user_id, title=title, report_type=report_type,
            fmt=fmt, file_path=str(path), period_start=period_start,
            period_end=period_end, size_bytes=size, checksum=checksum,
            summary=data.get("summary", {}))

        self.repos.logs.write(
            level="INFO", category="REPORT", source="report_service",
            user_id=self._user_id,
            message=f"{title} generated as {fmt} ({human_bytes(size)})",
            details={"path": str(path), "type": report_type})
        self._audit("REPORT_GENERATE", entity_type="report", entity_id=report_id,
                    detail=f"{report_type}/{fmt} -> {filename}")

        self.bus.publish(Topic.REPORT_READY, {
            "report_id": report_id, "title": title, "path": str(path),
            "format": fmt, "size": size}, source="report")

        return self.repos.reports.find(report_id)

    # ---------------------------------------------------------- gathering --
    def _gather(self, report_type: str, start: dt.datetime, end: dt.datetime,
                scan_id: Optional[int]) -> Dict[str, Any]:
        data: Dict[str, Any] = {"start": start, "end": end,
                                "report_type": report_type}

        data["threat_severity"] = self.repos.threats.severity_breakdown()
        data["threats"] = self.repos.threats.search(since=start, limit=200)
        data["open_threats"] = self.repos.threats.count_open()
        data["risk_index"] = self.repos.threats.risk_index()
        data["threat_level"] = ThreatLevel.from_score(data["risk_index"])

        data["alerts"] = self.repos.alerts.search(since=start, limit=500)
        data["alert_severity"] = self.repos.alerts.severity_breakdown(since=start)
        data["alert_categories"] = self.repos.alerts.category_breakdown(since=start)
        data["top_attackers"] = self.repos.alerts.top_attackers(since=start, limit=10)
        data["top_targets"] = self.repos.alerts.top_targets(since=start, limit=10)
        data["alert_timeline"] = self.repos.alerts.timeline(
            hours=int((end - start).total_seconds() // 3600) or 24, bucket="hour")

        data["hosts"] = self.repos.hosts.inventory(limit=300)
        data["host_risk"] = self.repos.hosts.risk_breakdown()
        data["risky_hosts"] = self.repos.hosts.top_risky(limit=15)

        data["scan_stats"] = self.repos.scans.statistics(since=start)
        data["scans"] = self.repos.scans.history(since=start, limit=50)
        data["vuln_severity"] = self.repos.scans.vulnerability_breakdown()
        data["vulnerabilities"] = self.repos.scans.recent_vulnerabilities(limit=100)

        data["protocols"] = self.repos.packets.protocol_distribution(since=start)
        data["traffic_totals"] = self.repos.packets.totals(since=start)
        data["traffic_series"] = self.repos.traffic.series(
            minutes=min(720, int((end - start).total_seconds() // 60)), limit=400)
        data["talkers"] = self.repos.packets.top_talkers(since=start, limit=10)
        data["flows"] = self.repos.flows.top_flows(limit=20)

        data["accuracy"] = self.repos.feedback.accuracy(since=start)
        data["coverage"] = self.recommender.coverage()

        if scan_id:
            scan = self.repos.scans.with_details(scan_id)
            if scan is None:
                raise ValidationError(f"No scan with id {scan_id}")
            data["scan"] = scan
            data["scan_vulns"] = self.repos.scans.vulns_for_scan(scan_id)
            data["scan_recommendations"] = \
                self.recommender.recommendations_for_scan(scan_id)

        data["summary"] = self._summary_stats(data)
        return data

    def _summary_stats(self, data: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "risk_index": data["risk_index"],
            "threat_level": str(data["threat_level"]),
            "open_threats": data["open_threats"],
            "critical_threats": data["threat_severity"].get("CRITICAL", 0),
            "alerts": len(data["alerts"]),
            "hosts": len(data["hosts"]),
            "open_findings": sum(data["vuln_severity"].values()),
            "critical_findings": data["vuln_severity"].get("CRITICAL", 0),
            "packets": data["traffic_totals"].get("packets", 0),
            "bytes": data["traffic_totals"].get("bytes", 0),
            "scans": data["scan_stats"].get("scans", 0),
        }

    def _narrative(self, data: Dict[str, Any]) -> List[str]:
        """Executive summary bullets, written from the actual numbers."""
        summary = data["summary"]
        level = data["threat_level"]
        lines: List[str] = []

        lines.append(
            f"The network's overall posture is <b>{level.label}</b> with a risk "
            f"index of {summary['risk_index']:.0f} out of 100, derived from "
            f"{summary['open_threats']} open threat(s) weighted by severity.")

        if summary["critical_threats"]:
            lines.append(
                f"<b>{summary['critical_threats']} critical threat(s) require "
                f"attention now.</b> These are detections corroborated by more "
                f"than one subsystem and should be actioned before any "
                f"lower-priority work.")
        elif summary["open_threats"]:
            lines.append(
                f"{summary['open_threats']} threat(s) are open but none are "
                f"rated critical. Work through them in risk order.")
        else:
            lines.append(
                "No open threats were correlated during this period. That is a "
                "good result, but it depends on monitoring having been running "
                "throughout -- confirm the capture and IDS uptime below.")

        if summary["critical_findings"]:
            lines.append(
                f"Vulnerability assessment found <b>{summary['critical_findings']} "
                f"critical exposure(s)</b> among {summary['open_findings']} open "
                f"finding(s) across {summary['hosts']} known host(s). Exposures "
                f"are cheaper to fix before they are attacked than after.")
        elif summary["open_findings"]:
            lines.append(
                f"{summary['open_findings']} open finding(s) were recorded across "
                f"{summary['hosts']} host(s), none rated critical.")

        lines.append(
            f"{human_count(summary['alerts'])} intrusion-detection alert(s) were "
            f"recorded and {human_count(summary['packets'])} packets "
            f"({human_bytes(summary['bytes'])}) were analysed over the reporting "
            f"period.")

        accuracy = data["accuracy"]
        if accuracy["samples"]:
            lines.append(
                f"Detection quality, measured against {accuracy['samples']} "
                f"analyst verdict(s): precision {accuracy['precision']}%, recall "
                f"{accuracy['recall']}%, false-positive rate "
                f"{accuracy['false_positive_rate']}%.")
        else:
            lines.append(
                "No analyst verdicts were recorded this period, so detection "
                "accuracy cannot be measured. Marking alerts as true or false "
                "positives in the threat view is what makes these figures "
                "meaningful.")

        coverage = data["coverage"]
        if coverage:
            lines.append(
                f"Mitigation guidance is attached to {coverage.get('coverage_percent', 0)}% "
                f"of open threats, drawn from a knowledge base of "
                f"{coverage.get('knowledge_base_size', 0)} entries.")

        return lines

    # ---------------------------------------------------------------- PDF --
    def _build_pdf(self, path: Path, report_type: str, title: str,
                   organisation: str, data: Dict[str, Any]) -> None:
        user = self.auth.current_user
        builder = PDFReportBuilder(
            title=title,
            subtitle=(f"Reporting period "
                      f"{data['start'].strftime('%d %b %Y')} to "
                      f"{data['end'].strftime('%d %b %Y')}"),
            author=(user.display_name if user else APP_NAME),
            organisation=organisation or "Security Operations")

        builder.cover(
            summary_lines=self._narrative(data),
            posture={
                "threat_level": str(data["threat_level"]),
                "threat_score": data["risk_index"],
                "open_threats": data["open_threats"],
                "critical": data["summary"]["critical_findings"],
                "hosts": data["summary"]["hosts"],
            })

        if report_type == "EXECUTIVE":
            self._pdf_executive(builder, data)
        elif report_type == "SCAN":
            self._pdf_scan(builder, data)
        elif report_type == "THREAT":
            self._pdf_threats(builder, data)
            self._pdf_alerts(builder, data)
        elif report_type == "TRAFFIC":
            self._pdf_traffic(builder, data)
        else:                                   # FULL
            self._pdf_posture(builder, data)
            self._pdf_assessment(builder, data)
            self._pdf_threats(builder, data)
            self._pdf_alerts(builder, data)
            self._pdf_traffic(builder, data)
            self._pdf_mitigations(builder, data)
            self._pdf_metrics(builder, data)

        builder.page_break()
        builder.heading("Notes and limitations", 1)
        builder.bullets([
            "Findings reflect what was observable from the monitoring point at "
            "the time of collection. A host that was powered off during a scan "
            "does not appear here.",
            "Severity ratings combine service exposure, software version and "
            "corroboration between subsystems. They are a prioritisation aid, "
            "not a substitute for reviewing each finding in context.",
            "Detection accuracy figures are computed only from verdicts an "
            "analyst has recorded. Unreviewed alerts are excluded rather than "
            "assumed correct.",
            f"This report was generated by {APP_NAME} for an educational "
            "laboratory environment. Active scanning must only be performed "
            "against systems you are authorised to test.",
        ])
        builder.save(str(path))

    def _pdf_executive(self, builder: PDFReportBuilder,
                       data: Dict[str, Any]) -> None:
        builder.page_break().heading("Security posture at a glance", 1)
        builder.chart(charts.severity_bar(data["threat_severity"],
                                          "Open threats by severity"), width=150)
        builder.chart(charts.severity_bar(data["vuln_severity"],
                                          "Open findings by severity"), width=150)
        builder.heading("Highest-risk items", 2)
        builder.table(
            ["Severity", "Risk", "Title", "Target", "Status"],
            [[t.severity, f"{t.risk_score:.0f}", truncate(t.title, 58),
              t.dst_ip or t.src_ip or "-", t.status]
             for t in sorted(data["threats"], key=lambda t: t.risk_score,
                             reverse=True)[:12]],
            col_widths=[62, 34, 250, 90, 68],
            severity_column=0, wrap_columns=(2,),
            empty_message="No threats were raised during this period.")

    def _pdf_posture(self, builder: PDFReportBuilder, data: Dict[str, Any]) -> None:
        builder.page_break().heading("1. Security posture", 1)
        builder.paragraph(
            "The posture score aggregates every open threat, weighted by "
            "severity. It rises as new threats are correlated and falls as they "
            "are resolved, so it reflects current exposure rather than a "
            "historical total.")
        builder.chart(charts.severity_bar(data["threat_severity"],
                                          "Open threats by severity"), width=150)
        builder.chart(charts.category_barh(data["alert_categories"],
                                           "Alert volume by attack category"),
                      width=150)

    def _pdf_assessment(self, builder: PDFReportBuilder,
                        data: Dict[str, Any]) -> None:
        builder.page_break().heading("2. Vulnerability assessment", 1)
        stats = data["scan_stats"]
        builder.paragraph(
            f"{stats.get('scans', 0)} scan(s) were run during the period, "
            f"assessing {stats.get('hosts_up', 0)} live host(s) and identifying "
            f"{stats.get('ports_open', 0)} open port(s) and "
            f"{stats.get('vulns', 0)} finding(s). Mean scan duration was "
            f"{human_duration(stats.get('avg_duration', 0), short=True)}.")

        builder.chart(charts.severity_bar(data["vuln_severity"],
                                          "Findings by severity"), width=150)

        builder.heading("Highest-risk hosts", 2)
        builder.table(
            ["IP address", "Hostname", "Operating system", "Open", "Risk", "Score"],
            [[h.ip_address, truncate(h.hostname or "-", 22),
              truncate(h.os_display, 30), h.open_port_count, h.risk_level,
              f"{h.risk_score:.0f}"] for h in data["risky_hosts"]],
            col_widths=[80, 96, 150, 40, 60, 40],
            severity_column=4,
            empty_message="No hosts have been assessed yet.")

        builder.heading("Open findings", 2)
        builder.table(
            ["Severity", "CVSS", "Host", "Finding"],
            [[v.get("severity"), v.get("cvss_score") or "-",
              v.get("ip_address") or "-", truncate(v.get("title", ""), 70)]
             for v in data["vulnerabilities"][:40]],
            col_widths=[62, 40, 84, 280],
            severity_column=0, wrap_columns=(3,),
            empty_message="No open findings.")

    def _pdf_scan(self, builder: PDFReportBuilder, data: Dict[str, Any]) -> None:
        scan = data.get("scan")
        if scan is None:
            return
        builder.page_break().heading(f"Assessment of {scan.target}", 1)
        builder.table(
            ["Property", "Value"],
            [["Scan ID", f"#{scan.id}"],
             ["Target", scan.target],
             ["Profile", scan.profile or scan.scan_type],
             ["Arguments", scan.arguments],
             ["Started", fmt_ts(scan.started_at)],
             ["Duration", scan.duration_display],
             ["Hosts up", f"{scan.hosts_up} of {scan.hosts_total}"],
             ["Open ports", str(scan.ports_open)],
             ["Findings", str(scan.vulns_found)],
             ["Maximum severity", scan.max_severity],
             ["Data source", "SIMULATED" if scan.is_simulated else "Live Nmap"],
             ["Command", scan.command_line or "-"]],
            col_widths=[110, 340], wrap_columns=(1,))

        if scan.is_simulated:
            builder.paragraph(
                "<b>Note:</b> this assessment ran in simulation mode. The results "
                "were generated by AETHRA-SEC to demonstrate the workflow and do "
                "not describe a real network. Install Nmap to perform a live "
                "assessment.")

        for host in scan.hosts:
            def block(b: PDFReportBuilder, host=host) -> None:
                b.heading(f"{host.ip_address} "
                          f"{('(' + host.hostname + ')') if host.hostname else ''}", 2)
                b.paragraph(
                    f"<b>Operating system:</b> {host.os_name or 'unknown'} &nbsp;|&nbsp; "
                    f"<b>MAC:</b> {host.mac_address or 'unknown'} &nbsp;|&nbsp; "
                    f"<b>Risk:</b> {host.risk_level} ({host.risk_score:.0f}) "
                    f"&nbsp;|&nbsp; <b>Ports:</b> {host.open_ports} open, "
                    f"{host.closed_ports} closed, {host.filtered_ports} filtered")
                if host.recommended_action:
                    b.paragraph(f"<i>{host.recommended_action}</i>")
                b.table(
                    ["Port", "State", "Service", "Product / version", "Risk",
                     "Recommended action"],
                    [[p.label, p.state, p.service_name,
                      truncate(f"{p.product} {p.version}".strip() or "-", 28),
                      p.risk_level, p.recommended_action]
                     for p in host.ports],
                    col_widths=[46, 44, 66, 110, 52, 190],
                    severity_column=4, wrap_columns=(5,),
                    empty_message="No open ports detected on this host.")

            builder.keep_together(block)

        recommendations = data.get("scan_recommendations", {})
        if recommendations:
            builder.page_break().heading("Recommended mitigations", 1)
            for ip, recs in recommendations.items():
                builder.heading(ip, 2)
                for rec in recs[:3]:
                    builder.heading(rec.title, 3)
                    builder.paragraph(rec.section("explanation"))
                    builder.paragraph(f"<b>Immediate action:</b> "
                                      f"{rec.section('immediate_action')}")
                    builder.paragraph(f"<b>Long-term fix:</b> "
                                      f"{rec.section('long_term_fix')}")
                    if rec.section("firewall_recommendation"):
                        builder.paragraph("<b>Firewall:</b>")
                        builder.code(rec.section("firewall_recommendation"))

    def _pdf_threats(self, builder: PDFReportBuilder, data: Dict[str, Any]) -> None:
        builder.page_break().heading("Correlated threats", 1)
        builder.paragraph(
            "A threat is raised when evidence from more than one subsystem "
            "points at the same conclusion. The <i>Signals</i> column shows which "
            "pillars contributed: S = vulnerability assessment, T = traffic "
            "monitoring, I = intrusion detection. More signals means higher "
            "confidence.")
        builder.table(
            ["Severity", "Risk", "Conf.", "Signals", "Title", "Source", "Target",
             "Status"],
            [[t.severity, f"{t.risk_score:.0f}", f"{t.confidence}%",
              t.signal_badge, truncate(t.title, 44), t.src_ip or "-",
              t.dst_ip or "-", t.status]
             for t in sorted(data["threats"], key=lambda t: t.risk_score,
                             reverse=True)[:30]],
            col_widths=[58, 32, 34, 42, 168, 74, 74, 60],
            severity_column=0, wrap_columns=(4,),
            empty_message="No threats were correlated during this period.")

        top = sorted(data["threats"], key=lambda t: t.risk_score, reverse=True)[:6]
        if top:
            builder.heading("Threat detail", 2)
            for threat in top:
                def block(b: PDFReportBuilder, threat=threat) -> None:
                    b.heading(f"[{threat.severity}] {threat.title}", 3)
                    b.paragraph(
                        f"<b>Risk {threat.risk_score:.0f}/100</b> &nbsp;|&nbsp; "
                        f"Confidence {threat.confidence}% &nbsp;|&nbsp; "
                        f"Signals {threat.signal_badge} &nbsp;|&nbsp; "
                        f"First seen {fmt_ts(threat.first_seen)} &nbsp;|&nbsp; "
                        f"{threat.alert_count} alert(s)")
                    if threat.narrative:
                        b.paragraph(threat.narrative)
                    mitigations = self.repos.mitigations.for_threat(threat.id)
                    if mitigations:
                        b.paragraph(
                            "<b>Immediate action:</b> "
                            f"{truncate(mitigations[0].immediate_action, 700)}")

                builder.keep_together(block)

    def _pdf_alerts(self, builder: PDFReportBuilder, data: Dict[str, Any]) -> None:
        builder.page_break().heading("Intrusion detection", 1)
        builder.chart(charts.severity_bar(data["alert_severity"],
                                          "Alerts by severity"), width=150)
        builder.chart(charts.top_list_barh(data["top_attackers"],
                                           "Most active sources"), width=150)
        builder.chart(charts.timeline_line(
            [(str(r.get("bucket", ""))[-8:-3], float(r.get("total", 0)))
             for r in data["alert_timeline"]],
            "Alert volume over time", "Alerts"), width=150)

        builder.heading("Recent alerts", 2)
        builder.table(
            ["Time", "Severity", "Category", "Signature", "Source", "Target"],
            [[fmt_ts(a.ts, "%d/%m %H:%M:%S"), a.severity,
              a.category.replace("_", " ").title(), truncate(a.signature, 46),
              a.src_display or "-", a.dst_display or "-"]
             for a in data["alerts"][:40]],
            col_widths=[74, 58, 84, 180, 84, 84],
            severity_column=1, wrap_columns=(3,),
            empty_message="No alerts recorded during this period.")

    def _pdf_traffic(self, builder: PDFReportBuilder, data: Dict[str, Any]) -> None:
        builder.page_break().heading("Network traffic analysis", 1)
        totals = data["traffic_totals"]
        builder.paragraph(
            f"{human_count(totals.get('packets', 0))} packets "
            f"({human_bytes(totals.get('bytes', 0))}) were captured from "
            f"{totals.get('sources', 0)} distinct source(s) to "
            f"{totals.get('destinations', 0)} destination(s).")

        builder.chart(charts.protocol_pie(data["protocols"],
                                          "Protocol distribution"), width=110)
        series = [(s.bucket_ts.strftime("%H:%M") if s.bucket_ts else "", s.pps)
                  for s in data["traffic_series"]]
        builder.chart(charts.timeline_line(series, "Throughput (packets/second)",
                                           "pps"), width=150)

        builder.heading("Top talkers", 2)
        builder.table(
            ["Source address", "Packets", "Bytes"],
            [[t.get("label", "-"), human_count(t.get("total", 0)),
              human_bytes(t.get("bytes", 0))] for t in data["talkers"]],
            col_widths=[140, 80, 90],
            empty_message="No traffic captured during this period.")

        builder.heading("Largest conversations", 2)
        builder.table(
            ["Source", "Destination", "Protocol", "Packets", "Bytes", "State"],
            [[f.src_ip, f.dst_ip, f.protocol, human_count(f.packet_count),
              human_bytes(f.byte_count), f.state or "-"]
             for f in data["flows"]],
            col_widths=[96, 96, 56, 60, 70, 74],
            empty_message="No flows recorded.")

    def _pdf_mitigations(self, builder: PDFReportBuilder,
                         data: Dict[str, Any]) -> None:
        builder.page_break().heading("Mitigation plan", 1)
        builder.paragraph(
            "Recommendations are ordered by the risk of the threat they address. "
            "Work down the list: the first entries close the largest exposure "
            "for the least effort.")

        top = sorted(data["threats"], key=lambda t: t.risk_score, reverse=True)[:8]
        if not top:
            builder.paragraph("<i>No open threats require mitigation.</i>")
            return

        for index, threat in enumerate(top, start=1):
            recommendations = self.recommender.detailed_for_threat(threat, limit=2)
            if not recommendations:
                continue

            def block(b: PDFReportBuilder, index=index, threat=threat,
                      recommendations=recommendations) -> None:
                b.heading(f"{index}. {threat.title}  [{threat.severity}]", 2)
                b.paragraph(f"<i>{threat.summary}</i>")
                for rec in recommendations:
                    b.heading(rec.title, 3)
                    b.paragraph(f"<b>Why it matters:</b> "
                                f"{truncate(rec.section('why_dangerous'), 600)}")
                    b.paragraph(f"<b>Immediate action:</b> "
                                f"{truncate(rec.section('immediate_action'), 900)}")
                    b.paragraph(f"<b>Long-term fix:</b> "
                                f"{truncate(rec.section('long_term_fix'), 700)}")
                    if rec.section("firewall_recommendation"):
                        b.paragraph("<b>Firewall configuration:</b>")
                        b.code(truncate(rec.section("firewall_recommendation"), 700))
                    if rec.section("verification_steps"):
                        b.paragraph(f"<b>Verify the fix:</b> "
                                    f"{truncate(rec.section('verification_steps'), 700)}")

            builder.keep_together(block)

    def _pdf_metrics(self, builder: PDFReportBuilder, data: Dict[str, Any]) -> None:
        builder.page_break().heading("Performance metrics", 1)
        accuracy = data["accuracy"]
        coverage = data["coverage"]

        builder.heading("Detection quality", 2)
        if accuracy["samples"]:
            builder.table(
                ["Metric", "Value", "Meaning"],
                [["Precision", f"{accuracy['precision']}%",
                  "Of the threats raised, how many were real"],
                 ["Recall", f"{accuracy['recall']}%",
                  "Of the real attacks, how many were caught"],
                 ["F1 score", f"{accuracy['f1']}%",
                  "Balance of precision and recall"],
                 ["Accuracy", f"{accuracy['accuracy']}%",
                  "Correct verdicts as a share of all verdicts"],
                 ["False-positive rate", f"{accuracy['false_positive_rate']}%",
                  "Share of benign activity wrongly flagged"],
                 ["True positives", str(accuracy["true_positive"]), ""],
                 ["False positives", str(accuracy["false_positive"]), ""],
                 ["False negatives", str(accuracy["false_negative"]), ""],
                 ["Verdicts recorded", str(accuracy["samples"]), ""]],
                col_widths=[120, 70, 250], wrap_columns=(2,))
        else:
            builder.paragraph(
                "<b>Not measurable.</b> Detection accuracy is computed from "
                "analyst verdicts, and none have been recorded for this period. "
                "Marking alerts and threats as true or false positives in the "
                "threat view is what populates these figures. The platform "
                "deliberately does not estimate its own accuracy in the absence "
                "of ground truth.")

        builder.heading("Throughput and coverage", 2)
        totals = data["traffic_totals"]
        stats = data["scan_stats"]
        builder.table(
            ["Metric", "Value"],
            [["Packets processed", human_count(totals.get("packets", 0))],
             ["Data analysed", human_bytes(totals.get("bytes", 0))],
             ["Alerts raised", human_count(len(data["alerts"]))],
             ["Threats correlated", human_count(len(data["threats"]))],
             ["Correlation ratio",
              f"{len(data['threats']) / len(data['alerts']):.3f}"
              if data["alerts"] else "n/a"],
             ["Scans completed", str(stats.get("scans", 0))],
             ["Mean scan duration",
              human_duration(stats.get("avg_duration", 0), short=True)],
             ["Hosts in inventory", str(len(data["hosts"]))],
             ["Mitigation coverage",
              f"{coverage.get('coverage_percent', 0)}% of open threats"],
             ["Knowledge-base entries",
              str(coverage.get("knowledge_base_size", 0))],
             ["Mitigations applied", str(coverage.get("applied", 0))]],
            col_widths=[170, 160])

    # -------------------------------------------------------------- Excel --
    def _build_xlsx(self, path: Path, report_type: str,
                    data: Dict[str, Any]) -> None:
        summary = data["summary"]
        sheets: Dict[str, Dict[str, Any]] = {
            "Summary": {
                "headers": ["Metric", "Value"],
                "rows": [
                    ["Report type", REPORT_TYPES.get(report_type, report_type)],
                    ["Period start", fmt_ts(data["start"])],
                    ["Period end", fmt_ts(data["end"])],
                    ["Threat level", data["threat_level"].label],
                    ["Risk index", f"{summary['risk_index']:.0f}"],
                    ["Open threats", summary["open_threats"]],
                    ["Critical threats", summary["critical_threats"]],
                    ["Alerts", summary["alerts"]],
                    ["Open findings", summary["open_findings"]],
                    ["Critical findings", summary["critical_findings"]],
                    ["Known hosts", summary["hosts"]],
                    ["Packets analysed", summary["packets"]],
                    ["Data analysed", human_bytes(summary["bytes"])],
                    ["Scans run", summary["scans"]],
                ],
            },
            "Threats": {
                "headers": ["ID", "Severity", "Risk", "Confidence", "Signals",
                            "Title", "Category", "Source", "Target", "Port",
                            "Status", "First seen", "Last seen", "Alerts"],
                "rows": [[t.id, t.severity, t.risk_score, t.confidence,
                          t.signal_badge, t.title, t.category, t.src_ip,
                          t.dst_ip, t.target_port or "", t.status,
                          fmt_ts(t.first_seen), fmt_ts(t.last_seen),
                          t.alert_count] for t in data["threats"]],
                "severity_column": 1,
            },
            "Alerts": {
                "headers": ["ID", "Time", "Severity", "Category", "Source system",
                            "Rule", "Signature", "Src IP", "Src port", "Dst IP",
                            "Dst port", "Protocol", "Status"],
                "rows": [[a.id, fmt_ts(a.ts), a.severity, a.category, a.source,
                          a.rule_id, a.signature, a.src_ip, a.src_port or "",
                          a.dst_ip, a.dst_port or "", a.protocol, a.status]
                         for a in data["alerts"]],
                "severity_column": 2,
            },
            "Hosts": {
                "headers": ["IP", "Hostname", "MAC", "Vendor", "OS", "Type",
                            "Open ports", "Risk level", "Risk score",
                            "First seen", "Last seen"],
                "rows": [[h.ip_address, h.hostname, h.mac_address, h.vendor_name,
                          h.os_name, h.device_type, h.open_port_count,
                          h.risk_level, h.risk_score, fmt_ts(h.first_seen),
                          fmt_ts(h.last_seen)] for h in data["hosts"]],
                "severity_column": 7,
            },
            "Findings": {
                "headers": ["ID", "Detected", "Host", "Severity", "CVSS", "CVE",
                            "Title", "Category", "Status"],
                "rows": [[v.get("id"), fmt_ts(v.get("detected_at")),
                          v.get("ip_address"), v.get("severity"),
                          v.get("cvss_score"), v.get("cve_id"), v.get("title"),
                          v.get("category"), v.get("status")]
                         for v in data["vulnerabilities"]],
                "severity_column": 3,
            },
            "Traffic": {
                "headers": ["Protocol", "Packets"],
                "rows": sorted(data["protocols"].items(),
                               key=lambda kv: kv[1], reverse=True),
            },
            "Top talkers": {
                "headers": ["Address", "Packets", "Bytes"],
                "rows": [[t.get("label"), t.get("total"), t.get("bytes", 0)]
                         for t in data["talkers"]],
            },
            "Metrics": {
                "headers": ["Metric", "Value"],
                "rows": [[k.replace("_", " ").title(), v]
                         for k, v in data["accuracy"].items()]
                        + [["Mitigation coverage %",
                            data["coverage"].get("coverage_percent", 0)],
                           ["Knowledge base entries",
                            data["coverage"].get("knowledge_base_size", 0)]],
            },
        }

        if data.get("scan"):
            scan = data["scan"]
            rows = []
            for host in scan.hosts:
                for port in host.ports:
                    rows.append([host.ip_address, host.hostname, host.os_name,
                                 port.port_number, port.protocol, port.state,
                                 port.service_name, port.product, port.version,
                                 port.risk_level, port.recommended_action])
            sheets["Scan detail"] = {
                "headers": ["Host", "Hostname", "OS", "Port", "Protocol", "State",
                            "Service", "Product", "Version", "Risk", "Action"],
                "rows": rows,
                "severity_column": 9,
            }

        export_workbook(str(path), sheets)

    # ---------------------------------------------------------------- CSV --
    def _build_csv(self, path: Path, report_type: str,
                   data: Dict[str, Any]) -> None:
        """CSV holds one table, so each report type exports its primary table."""
        if report_type == "SCAN" and data.get("scan"):
            export_scan_csv(data["scan"], str(path))
        elif report_type == "TRAFFIC":
            export_hosts_csv(data["hosts"], str(path))
        elif report_type in ("THREAT", "EXECUTIVE"):
            export_threats_csv(data["threats"], str(path))
        elif report_type == "FULL":
            export_vulnerabilities_csv(data["vulnerabilities"], str(path))
        else:
            export_alerts_csv(data["alerts"], str(path))

    # ------------------------------------------------------------ history --
    def history(self, limit: int = 100) -> List[Report]:
        self._guard(Permission.REPORT_VIEW)
        user_id = None if self.auth.can(Permission.SCAN_VIEW_ALL) else self._user_id
        return self.repos.reports.history(user_id=user_id, limit=limit)

    def open_report(self, report_id: int) -> str:
        """Open a generated report with the operating system's default handler."""
        self._guard(Permission.REPORT_VIEW)
        report = self.repos.reports.find(report_id)
        if report is None:
            raise ValidationError(f"No report with id {report_id}")
        if not report.file_path or not os.path.isfile(report.file_path):
            raise ReportError(
                "The report file is missing",
                detail=report.file_path or "(no path recorded)",
                hint="It may have been moved or deleted. Generate it again.")
        _open_with_os(report.file_path)
        return report.file_path

    def delete(self, report_id: int, *, remove_file: bool = True) -> None:
        self._guard(Permission.REPORT_DELETE)
        report = self.repos.reports.find(report_id)
        if report is None:
            return
        if remove_file and report.file_path and os.path.isfile(report.file_path):
            reports_dir = Path(self.cfg.paths.reports_dir).resolve()
            if str(Path(report.file_path).resolve()).startswith(str(reports_dir)):
                try:
                    os.remove(report.file_path)
                except OSError:
                    log.warning("Could not delete report file %s", report.file_path)
        self.repos.reports.delete(report_id)
        self._audit("REPORT_DELETE", entity_type="report", entity_id=report_id)

    @staticmethod
    def types() -> Dict[str, str]:
        return REPORT_TYPES

    @staticmethod
    def formats() -> List[str]:
        return FORMATS


def _open_with_os(path: str) -> None:
    import subprocess
    import sys

    try:
        if sys.platform.startswith("win"):
            os.startfile(path)                       # type: ignore[attr-defined]
        elif sys.platform == "darwin":
            subprocess.Popen(["open", path])
        else:
            subprocess.Popen(["xdg-open", path])
    except Exception as exc:
        raise ReportError("Could not open the report",
                          detail=str(exc),
                          hint=f"Open it manually from {path}") from exc
