"""CSV and Excel exporters.

CSV writing uses ``utf-8-sig`` so Excel on Windows opens the file with the
correct encoding without the operator having to run the import wizard --
a small thing that saves a support question every single time.
"""
from __future__ import annotations

import csv
import logging
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence

from ..core.exceptions import ReportError
from ..utils.formatters import fmt_ts, safe_json

log = logging.getLogger(__name__)

try:  # pragma: no cover - environment dependent
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Font, PatternFill
    from openpyxl.utils import get_column_letter

    OPENPYXL_AVAILABLE = True
except Exception:  # pragma: no cover
    OPENPYXL_AVAILABLE = False


def write_csv(path: str, headers: Sequence[str],
              rows: Iterable[Sequence[Any]]) -> int:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    try:
        with open(target, "w", newline="", encoding="utf-8-sig") as handle:
            writer = csv.writer(handle)
            writer.writerow(headers)
            for row in rows:
                writer.writerow(row)
                count += 1
    except OSError as exc:
        raise ReportError("Could not write the CSV file",
                          detail=str(exc), hint=f"Path: {path}") from exc
    log.info("Exported %d rows to %s", count, target)
    return count


# --------------------------------------------------------------------------- #
# Domain exporters
# --------------------------------------------------------------------------- #
def export_packets_csv(packets: List[Any], path: str) -> int:
    headers = ["Timestamp", "Source IP", "Src Port", "Destination IP", "Dst Port",
               "Protocol", "Length", "TTL", "TCP Flags", "Source MAC",
               "Destination MAC", "Info", "Flagged", "Flag Reason"]
    rows = [[
        fmt_ts(p.ts, "%Y-%m-%d %H:%M:%S.%f"), p.src_ip, p.src_port or "",
        p.dst_ip, p.dst_port or "", p.protocol, p.length, p.ttl or "",
        p.flags_display, p.src_mac, p.dst_mac, p.info,
        "yes" if p.is_flagged else "", p.flag_reason,
    ] for p in packets]
    return write_csv(path, headers, rows)


def export_alerts_csv(alerts: List[Any], path: str) -> int:
    headers = ["ID", "Timestamp", "Source", "Rule", "Signature", "Classification",
               "Category", "Severity", "Priority", "Protocol", "Src IP", "Src Port",
               "Dst IP", "Dst Port", "Status", "Verdict"]
    rows = [[
        a.id, fmt_ts(a.ts), a.source, a.rule_id, a.signature, a.classification,
        a.category, a.severity, a.priority, a.protocol, a.src_ip, a.src_port or "",
        a.dst_ip, a.dst_port or "", a.status, a.verdict,
    ] for a in alerts]
    return write_csv(path, headers, rows)


def export_threats_csv(threats: List[Any], path: str) -> int:
    headers = ["ID", "First Seen", "Last Seen", "Title", "Key", "Category",
               "Severity", "Risk Score", "Confidence", "Signals", "Status",
               "Source IP", "Target IP", "Port", "Alerts", "Summary"]
    rows = [[
        t.id, fmt_ts(t.first_seen), fmt_ts(t.last_seen), t.title, t.threat_key,
        t.category, t.severity, t.risk_score, f"{t.confidence}%", t.signal_badge,
        t.status, t.src_ip, t.dst_ip, t.target_port or "", t.alert_count,
        t.summary,
    ] for t in threats]
    return write_csv(path, headers, rows)


def export_scan_csv(scan: Any, path: str) -> int:
    headers = ["Host", "Hostname", "MAC", "Vendor", "Operating System", "State",
               "Port", "Protocol", "Port State", "Service", "Product", "Version",
               "Risk Level", "Risk Score", "Recommended Action"]
    rows: List[List[Any]] = []
    for host in getattr(scan, "hosts", []):
        if not host.ports:
            rows.append([host.ip_address, host.hostname, host.mac_address,
                         host.vendor, host.os_name, host.state, "", "", "",
                         "", "", "", host.risk_level, host.risk_score,
                         host.recommended_action])
            continue
        for port in host.ports:
            rows.append([
                host.ip_address, host.hostname, host.mac_address, host.vendor,
                host.os_name, host.state, port.port_number, port.protocol,
                port.state, port.service_name, port.product, port.version,
                port.risk_level, port.risk_score, port.recommended_action,
            ])
    return write_csv(path, headers, rows)


def export_vulnerabilities_csv(vulns: List[Any], path: str) -> int:
    headers = ["ID", "Detected", "Host", "Title", "Key", "Severity", "CVSS",
               "CVE", "Category", "Status", "Confidence", "Evidence", "Description"]
    rows = []
    for v in vulns:
        host = v.get("ip_address", "") if isinstance(v, dict) else ""
        get = (lambda k, d="": v.get(k, d)) if isinstance(v, dict) \
            else (lambda k, d="": getattr(v, k, d))
        rows.append([
            get("id"), fmt_ts(get("detected_at")), host, get("title"),
            get("vuln_key"), get("severity"), get("cvss_score", ""),
            get("cve_id"), get("category"), get("status"), get("confidence"),
            str(get("evidence", ""))[:500], str(get("description", ""))[:1000],
        ])
    return write_csv(path, headers, rows)


def export_logs_csv(entries: List[Any], path: str) -> int:
    headers = ["ID", "Timestamp", "Level", "Category", "Source", "User",
               "Message", "IP Address", "Details"]
    rows = [[
        e.id, fmt_ts(e.ts), e.level, e.category, e.source,
        e.username or (e.user_id or ""), e.message, e.ip_address,
        safe_json(e.details_json),
    ] for e in entries]
    return write_csv(path, headers, rows)


def export_audit_csv(entries: List[Any], path: str) -> int:
    headers = ["ID", "Timestamp", "User", "Action", "Entity Type", "Entity ID",
               "Result", "IP Address", "Detail", "Before", "After"]
    rows = [[
        e.id, fmt_ts(e.ts), e.username or (e.user_id or ""), e.action,
        e.entity_type, e.entity_id, e.result, e.ip_address, e.detail,
        safe_json(e.before_json), safe_json(e.after_json),
    ] for e in entries]
    return write_csv(path, headers, rows)


def export_hosts_csv(hosts: List[Any], path: str) -> int:
    headers = ["IP Address", "Hostname", "MAC", "Vendor", "Operating System",
               "Device Type", "Open Ports", "Risk Level", "Risk Score",
               "First Seen", "Last Seen"]
    rows = [[
        h.ip_address, h.hostname, h.mac_address, h.vendor_name, h.os_display,
        h.device_type, h.open_port_count, h.risk_level, h.risk_score,
        fmt_ts(h.first_seen), fmt_ts(h.last_seen),
    ] for h in hosts]
    return write_csv(path, headers, rows)


# --------------------------------------------------------------------------- #
# Excel
# --------------------------------------------------------------------------- #
HEADER_FILL = "1F2A37"
SEVERITY_FILLS = {
    "CRITICAL": "7F1D1D",
    "HIGH": "9A3412",
    "MEDIUM": "854D0E",
    "LOW": "1E3A5F",
    "INFO": "1F2937",
}


def export_workbook(path: str, sheets: Dict[str, Dict[str, Any]]) -> str:
    """Write a multi-sheet workbook.

    ``sheets`` maps a sheet name to ``{"headers": [...], "rows": [[...]]}``.
    An optional ``"severity_column"`` index tints rows by severity so a reader
    can see the shape of the data before reading a single cell.
    """
    if not OPENPYXL_AVAILABLE:
        raise ReportError(
            "Excel export is unavailable",
            detail="The openpyxl package is not installed.",
            hint="pip install openpyxl, or export to CSV instead.")

    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)

    workbook = Workbook()
    workbook.remove(workbook.active)

    for name, spec in sheets.items():
        sheet = workbook.create_sheet(title=name[:31])
        headers = spec.get("headers", [])
        rows = spec.get("rows", [])
        severity_column = spec.get("severity_column")

        sheet.append(headers)
        for cell in sheet[1]:
            cell.font = Font(bold=True, color="FFFFFF", size=11)
            cell.fill = PatternFill("solid", fgColor=HEADER_FILL)
            cell.alignment = Alignment(horizontal="left", vertical="center")
        sheet.freeze_panes = "A2"

        for row in rows:
            sheet.append(list(row))
            if severity_column is not None and severity_column < len(row):
                fill = SEVERITY_FILLS.get(str(row[severity_column]).upper())
                if fill:
                    for cell in sheet[sheet.max_row]:
                        cell.fill = PatternFill("solid", fgColor=fill)
                        cell.font = Font(color="F3F4F6")

        for index, header in enumerate(headers, start=1):
            width = max(len(str(header)) + 2, 12)
            for row in rows[:200]:
                if index - 1 < len(row):
                    width = max(width, min(len(str(row[index - 1])) + 2, 60))
            sheet.column_dimensions[get_column_letter(index)].width = width

        if headers and rows:
            sheet.auto_filter.ref = (
                f"A1:{get_column_letter(len(headers))}{len(rows) + 1}")

    try:
        workbook.save(target)
    except OSError as exc:
        raise ReportError("Could not write the Excel file",
                          detail=str(exc), hint=f"Path: {path}") from exc
    log.info("Wrote workbook with %d sheet(s) to %s", len(sheets), target)
    return str(target)
