"""Single-source database schema for AETHRA-SEC.

The schema is declared once, in Python, and rendered to whichever dialect is in
use. MySQL is the production target; SQLite is the zero-install fallback used
in labs without a database server. Declaring it once means the two can never
drift -- a class of bug that is otherwise guaranteed the first time somebody
adds a column.

``python -m aethra.database.schema --dialect mysql`` prints the DDL, which is
how ``docs/schema_mysql.sql`` is generated.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence

MYSQL = "mysql"
SQLITE = "sqlite"

# Logical type -> dialect type
TYPE_MAP = {
    "pk":        {MYSQL: "INT UNSIGNED NOT NULL AUTO_INCREMENT", SQLITE: "INTEGER PRIMARY KEY AUTOINCREMENT"},
    "bigpk":     {MYSQL: "BIGINT UNSIGNED NOT NULL AUTO_INCREMENT", SQLITE: "INTEGER PRIMARY KEY AUTOINCREMENT"},
    "fk":        {MYSQL: "INT UNSIGNED", SQLITE: "INTEGER"},
    "bigfk":     {MYSQL: "BIGINT UNSIGNED", SQLITE: "INTEGER"},
    "int":       {MYSQL: "INT", SQLITE: "INTEGER"},
    "uint":      {MYSQL: "INT UNSIGNED", SQLITE: "INTEGER"},
    "bigint":    {MYSQL: "BIGINT", SQLITE: "INTEGER"},
    "smallint":  {MYSQL: "SMALLINT", SQLITE: "INTEGER"},
    "tinyint":   {MYSQL: "TINYINT", SQLITE: "INTEGER"},
    "bool":      {MYSQL: "TINYINT(1)", SQLITE: "INTEGER"},
    "float":     {MYSQL: "FLOAT", SQLITE: "REAL"},
    "decimal":   {MYSQL: "DECIMAL(10,2)", SQLITE: "REAL"},
    "datetime":  {MYSQL: "DATETIME", SQLITE: "TEXT"},
    "date":      {MYSQL: "DATE", SQLITE: "TEXT"},
    "timestamp": {MYSQL: "TIMESTAMP", SQLITE: "TEXT"},
    "text":      {MYSQL: "TEXT", SQLITE: "TEXT"},
    "mediumtext": {MYSQL: "MEDIUMTEXT", SQLITE: "TEXT"},
    "json":      {MYSQL: "JSON", SQLITE: "TEXT"},
    "blob":      {MYSQL: "BLOB", SQLITE: "BLOB"},
    "ip":        {MYSQL: "VARCHAR(45)", SQLITE: "TEXT"},     # fits IPv6
    "mac":       {MYSQL: "VARCHAR(17)", SQLITE: "TEXT"},
}


@dataclass
class Column:
    name: str
    type: str
    length: Optional[int] = None
    null: bool = True
    default: Optional[str] = None
    comment: str = ""

    def render(self, dialect: str) -> str:
        if self.type in ("varchar", "char"):
            base = f"{self.type.upper()}({self.length or 255})" if dialect == MYSQL else "TEXT"
        else:
            base = TYPE_MAP[self.type][dialect]

        parts = [f"`{self.name}`" if dialect == MYSQL else f'"{self.name}"', base]

        if self.type in ("pk", "bigpk"):
            return " ".join(parts)          # PK clause carries its own modifiers

        if not self.null:
            parts.append("NOT NULL")
        if self.default is not None:
            parts.append(f"DEFAULT {self._default_for(dialect)}")
        if self.comment and dialect == MYSQL:
            escaped = self.comment.replace("'", "''")
            parts.append(f"COMMENT '{escaped}'")
        return " ".join(parts)

    def _default_for(self, dialect: str) -> str:
        value = self.default
        if value == "CURRENT_TIMESTAMP":
            return "CURRENT_TIMESTAMP"
        if value == "NULL":
            return "NULL"
        if self.type in ("bool", "tinyint") and value in ("TRUE", "FALSE"):
            return "1" if value == "TRUE" else "0"
        if self.type in ("int", "uint", "bigint", "smallint", "tinyint", "bool",
                         "float", "decimal", "fk", "bigfk"):
            return str(value)
        return f"'{value}'"


@dataclass
class ForeignKey:
    columns: Sequence[str]
    ref_table: str
    ref_columns: Sequence[str] = ("id",)
    on_delete: str = "CASCADE"
    on_update: str = "CASCADE"

    def render(self, dialect: str, table: str) -> str:
        q = "`" if dialect == MYSQL else '"'
        cols = ", ".join(f"{q}{c}{q}" for c in self.columns)
        refs = ", ".join(f"{q}{c}{q}" for c in self.ref_columns)
        name = f"fk_{table}_{'_'.join(self.columns)}"
        prefix = f"CONSTRAINT {q}{name}{q} " if dialect == MYSQL else ""
        return (f"{prefix}FOREIGN KEY ({cols}) REFERENCES {q}{self.ref_table}{q} ({refs}) "
                f"ON DELETE {self.on_delete} ON UPDATE {self.on_update}")


@dataclass
class Index:
    columns: Sequence[str]
    unique: bool = False
    name: str = ""

    def index_name(self, table: str) -> str:
        return self.name or f"{'uq' if self.unique else 'ix'}_{table}_{'_'.join(self.columns)}"


@dataclass
class Table:
    name: str
    columns: List[Column]
    primary_key: Sequence[str] = ("id",)
    foreign_keys: List[ForeignKey] = field(default_factory=list)
    indexes: List[Index] = field(default_factory=list)
    comment: str = ""

    def render(self, dialect: str) -> str:
        q = "`" if dialect == MYSQL else '"'
        lines = [c.render(dialect) for c in self.columns]

        auto_pk = any(c.type in ("pk", "bigpk") for c in self.columns)
        if dialect == MYSQL or not auto_pk:
            pk_cols = ", ".join(f"{q}{c}{q}" for c in self.primary_key)
            if pk_cols:
                lines.append(f"PRIMARY KEY ({pk_cols})")

        for fk in self.foreign_keys:
            lines.append(fk.render(dialect, self.name))

        if dialect == MYSQL:
            for idx in self.indexes:
                cols = ", ".join(f"`{c}`" for c in idx.columns)
                kind = "UNIQUE KEY" if idx.unique else "KEY"
                lines.append(f"{kind} `{idx.index_name(self.name)}` ({cols})")

        body = ",\n    ".join(lines)
        suffix = ""
        if dialect == MYSQL:
            suffix = " ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
            if self.comment:
                suffix += f" COMMENT='{self.comment.replace(chr(39), chr(39) * 2)}'"
        return f"CREATE TABLE IF NOT EXISTS {q}{self.name}{q} (\n    {body}\n){suffix};"

    def render_indexes(self, dialect: str) -> List[str]:
        """SQLite needs indexes as separate statements."""
        if dialect == MYSQL:
            return []
        out = []
        for idx in self.indexes:
            cols = ", ".join(f'"{c}"' for c in idx.columns)
            kind = "CREATE UNIQUE INDEX" if idx.unique else "CREATE INDEX"
            out.append(f'{kind} IF NOT EXISTS "{idx.index_name(self.name)}" '
                       f'ON "{self.name}" ({cols});')
        return out


def C(name, type_, length=None, null=True, default=None, comment="") -> Column:
    return Column(name, type_, length, null, default, comment)


# =========================================================================== #
# Table definitions
# =========================================================================== #
TABLES: List[Table] = [

    # ------------------------------------------------------------- identity --
    Table(
        "roles",
        [
            C("id", "pk"),
            C("name", "varchar", 32, null=False),
            C("description", "varchar", 255),
            C("is_system", "bool", default="TRUE"),
            C("created_at", "datetime", default="CURRENT_TIMESTAMP"),
        ],
        indexes=[Index(["name"], unique=True)],
        comment="Access roles: ADMIN and USER ship built in",
    ),

    Table(
        "permissions",
        [
            C("id", "pk"),
            C("code", "varchar", 64, null=False),
            C("description", "varchar", 255),
            C("category", "varchar", 32),
        ],
        indexes=[Index(["code"], unique=True), Index(["category"])],
        comment="Fine-grained capabilities granted to roles",
    ),

    Table(
        "role_permissions",
        [
            C("id", "pk"),
            C("role_id", "fk", null=False),
            C("permission_id", "fk", null=False),
        ],
        foreign_keys=[
            ForeignKey(["role_id"], "roles"),
            ForeignKey(["permission_id"], "permissions"),
        ],
        indexes=[Index(["role_id", "permission_id"], unique=True)],
    ),

    Table(
        "users",
        [
            C("id", "pk"),
            C("username", "varchar", 32, null=False),
            C("email", "varchar", 254),
            C("full_name", "varchar", 128),
            C("password_hash", "varchar", 255, null=False),
            C("role_id", "fk", null=False),
            C("is_active", "bool", default="TRUE"),
            C("must_change_password", "bool", default="FALSE"),
            C("failed_attempts", "int", default="0"),
            C("locked_until", "datetime"),
            C("last_login_at", "datetime"),
            C("last_login_ip", "ip"),
            C("password_changed_at", "datetime"),
            C("theme", "varchar", 16, default="dark"),
            C("created_at", "datetime", default="CURRENT_TIMESTAMP"),
            C("updated_at", "datetime", default="CURRENT_TIMESTAMP"),
            C("created_by", "fk"),
        ],
        foreign_keys=[ForeignKey(["role_id"], "roles", on_delete="RESTRICT")],
        indexes=[
            Index(["username"], unique=True),
            Index(["email"]),
            Index(["role_id"]),
            Index(["is_active"]),
        ],
        comment="Operator accounts",
    ),

    Table(
        "user_sessions",
        [
            C("id", "pk"),
            C("user_id", "fk", null=False),
            C("token", "varchar", 64, null=False),
            C("ip_address", "ip"),
            C("hostname", "varchar", 128),
            C("started_at", "datetime", default="CURRENT_TIMESTAMP"),
            C("last_seen_at", "datetime"),
            C("expires_at", "datetime"),
            C("ended_at", "datetime"),
            C("end_reason", "varchar", 32),
            C("is_active", "bool", default="TRUE"),
        ],
        foreign_keys=[ForeignKey(["user_id"], "users")],
        indexes=[
            Index(["token"], unique=True),
            Index(["user_id", "is_active"]),
            Index(["expires_at"]),
        ],
    ),

    # ----------------------------------------------------------- inventory --
    Table(
        "hosts",
        [
            C("id", "pk"),
            C("ip_address", "ip", null=False),
            C("mac_address", "mac"),
            C("hostname", "varchar", 255),
            C("vendor", "varchar", 128),
            C("os_name", "varchar", 128),
            C("os_family", "varchar", 64),
            C("os_accuracy", "int"),
            C("device_type", "varchar", 64),
            C("is_gateway", "bool", default="FALSE"),
            C("is_monitored", "bool", default="TRUE"),
            C("risk_score", "float", default="0"),
            C("risk_level", "varchar", 16, default="INFO"),
            C("open_port_count", "int", default="0"),
            C("first_seen", "datetime", default="CURRENT_TIMESTAMP"),
            C("last_seen", "datetime", default="CURRENT_TIMESTAMP"),
            C("last_scan_id", "fk"),
            C("notes", "text"),
            C("tags", "varchar", 255),
        ],
        indexes=[
            Index(["ip_address"], unique=True),
            Index(["mac_address"]),
            Index(["risk_level"]),
            Index(["last_seen"]),
        ],
        comment="Persistent inventory of every host ever observed",
    ),

    # ------------------------------------------------------------ scanning --
    Table(
        "scans",
        [
            C("id", "pk"),
            C("user_id", "fk"),
            C("scan_type", "varchar", 32, null=False, default="standard"),
            C("profile", "varchar", 32),
            C("target", "varchar", 512, null=False),
            C("arguments", "varchar", 512),
            C("status", "varchar", 16, null=False, default="QUEUED"),
            C("source_mode", "varchar", 16, default="REAL"),
            C("started_at", "datetime", default="CURRENT_TIMESTAMP"),
            C("finished_at", "datetime"),
            C("duration_seconds", "float", default="0"),
            C("hosts_total", "int", default="0"),
            C("hosts_up", "int", default="0"),
            C("ports_open", "int", default="0"),
            C("vulns_found", "int", default="0"),
            C("max_severity", "varchar", 16, default="INFO"),
            C("risk_score", "float", default="0"),
            C("error_message", "varchar", 512),
            C("command_line", "varchar", 512),
            C("nmap_version", "varchar", 32),
        ],
        foreign_keys=[ForeignKey(["user_id"], "users", on_delete="SET NULL")],
        indexes=[
            Index(["user_id"]),
            Index(["status"]),
            Index(["started_at"]),
            Index(["scan_type"]),
        ],
        comment="One row per Nmap execution",
    ),

    Table(
        "scan_hosts",
        [
            C("id", "pk"),
            C("scan_id", "fk", null=False),
            C("host_id", "fk"),
            C("ip_address", "ip", null=False),
            C("hostname", "varchar", 255),
            C("mac_address", "mac"),
            C("vendor", "varchar", 128),
            C("state", "varchar", 16, default="up"),
            C("latency_ms", "float"),
            C("os_name", "varchar", 128),
            C("os_accuracy", "int"),
            C("open_ports", "int", default="0"),
            C("closed_ports", "int", default="0"),
            C("filtered_ports", "int", default="0"),
            C("risk_score", "float", default="0"),
            C("risk_level", "varchar", 16, default="INFO"),
            C("recommended_action", "varchar", 512),
        ],
        foreign_keys=[
            ForeignKey(["scan_id"], "scans"),
            ForeignKey(["host_id"], "hosts", on_delete="SET NULL"),
        ],
        indexes=[
            Index(["scan_id"]),
            Index(["host_id"]),
            Index(["ip_address"]),
            Index(["risk_level"]),
        ],
    ),

    Table(
        "ports",
        [
            C("id", "pk"),
            C("scan_host_id", "fk", null=False),
            C("port_number", "int", null=False),
            C("protocol", "varchar", 8, null=False, default="tcp"),
            C("state", "varchar", 16, null=False, default="open"),
            C("reason", "varchar", 32),
            C("service_name", "varchar", 64),
            C("product", "varchar", 128),
            C("version", "varchar", 64),
            C("extra_info", "varchar", 255),
            C("cpe", "varchar", 255),
            C("tunnel", "varchar", 32),
            C("risk_level", "varchar", 16, default="INFO"),
            C("risk_score", "float", default="0"),
            C("recommended_action", "varchar", 512),
            C("banner", "text"),
        ],
        foreign_keys=[ForeignKey(["scan_host_id"], "scan_hosts")],
        indexes=[
            Index(["scan_host_id"]),
            Index(["port_number", "protocol"]),
            Index(["state"]),
            Index(["service_name"]),
        ],
    ),

    Table(
        "vulnerabilities",
        [
            C("id", "pk"),
            C("scan_host_id", "fk"),
            C("port_id", "fk"),
            C("host_id", "fk"),
            C("vuln_key", "varchar", 96, null=False),
            C("title", "varchar", 255, null=False),
            C("description", "text"),
            C("severity", "varchar", 16, null=False, default="MEDIUM"),
            C("cvss_score", "float"),
            C("cve_id", "varchar", 32),
            C("category", "varchar", 48),
            C("evidence", "text"),
            C("confidence", "int", default="70"),
            C("status", "varchar", 24, default="OPEN"),
            C("detected_at", "datetime", default="CURRENT_TIMESTAMP"),
            C("resolved_at", "datetime"),
        ],
        foreign_keys=[
            ForeignKey(["scan_host_id"], "scan_hosts"),
            ForeignKey(["port_id"], "ports"),
            ForeignKey(["host_id"], "hosts", on_delete="SET NULL"),
        ],
        indexes=[
            Index(["scan_host_id"]),
            Index(["severity"]),
            Index(["vuln_key"]),
            Index(["cve_id"]),
            Index(["status"]),
        ],
        comment="Findings derived from port/service data and NSE output",
    ),

    # ------------------------------------------------------------- capture --
    Table(
        "capture_sessions",
        [
            C("id", "pk"),
            C("user_id", "fk"),
            C("interface", "varchar", 128),
            C("bpf_filter", "varchar", 512),
            C("status", "varchar", 16, default="RUNNING"),
            C("source_mode", "varchar", 16, default="REAL"),
            C("started_at", "datetime", default="CURRENT_TIMESTAMP"),
            C("stopped_at", "datetime"),
            C("packets_captured", "bigint", default="0"),
            C("bytes_captured", "bigint", default="0"),
            C("packets_dropped", "bigint", default="0"),
            C("pcap_path", "varchar", 512),
            C("notes", "varchar", 255),
        ],
        foreign_keys=[ForeignKey(["user_id"], "users", on_delete="SET NULL")],
        indexes=[Index(["user_id"]), Index(["status"]), Index(["started_at"])],
    ),

    Table(
        "packets",
        [
            C("id", "bigpk"),
            C("capture_id", "fk", null=False),
            C("ts", "datetime", null=False),
            C("frame_number", "bigint"),
            C("src_ip", "ip"),
            C("dst_ip", "ip"),
            C("src_port", "int"),
            C("dst_port", "int"),
            C("protocol", "varchar", 16),
            C("highest_layer", "varchar", 24),
            C("length", "int", default="0"),
            C("ttl", "int"),
            C("tcp_flags", "varchar", 32),
            C("src_mac", "mac"),
            C("dst_mac", "mac"),
            C("info", "varchar", 255),
            C("is_flagged", "bool", default="FALSE"),
            C("flag_reason", "varchar", 128),
        ],
        foreign_keys=[ForeignKey(["capture_id"], "capture_sessions")],
        indexes=[
            Index(["capture_id", "ts"]),
            Index(["src_ip"]),
            Index(["dst_ip"]),
            Index(["protocol"]),
            Index(["is_flagged"]),
        ],
        comment="Packet metadata. Payloads are never stored.",
    ),

    Table(
        "flows",
        [
            C("id", "bigpk"),
            C("capture_id", "fk", null=False),
            C("src_ip", "ip", null=False),
            C("dst_ip", "ip", null=False),
            C("src_port", "int"),
            C("dst_port", "int"),
            C("protocol", "varchar", 16),
            C("first_seen", "datetime"),
            C("last_seen", "datetime"),
            C("packet_count", "bigint", default="0"),
            C("byte_count", "bigint", default="0"),
            C("duration_ms", "float", default="0"),
            C("state", "varchar", 24),
            C("is_suspicious", "bool", default="FALSE"),
        ],
        foreign_keys=[ForeignKey(["capture_id"], "capture_sessions")],
        indexes=[
            Index(["capture_id"]),
            Index(["src_ip", "dst_ip"]),
            Index(["protocol"]),
            Index(["last_seen"]),
        ],
        comment="Bidirectional conversations aggregated from packets",
    ),

    Table(
        "traffic_stats",
        [
            C("id", "bigpk"),
            C("capture_id", "fk"),
            C("bucket_ts", "datetime", null=False),
            C("protocol", "varchar", 16, default="ALL"),
            C("packets", "bigint", default="0"),
            C("bytes", "bigint", default="0"),
            C("pps", "float", default="0"),
            C("bps", "float", default="0"),
            C("unique_src", "int", default="0"),
            C("unique_dst", "int", default="0"),
            C("tcp_packets", "bigint", default="0"),
            C("udp_packets", "bigint", default="0"),
            C("icmp_packets", "bigint", default="0"),
            C("other_packets", "bigint", default="0"),
        ],
        foreign_keys=[ForeignKey(["capture_id"], "capture_sessions")],
        indexes=[Index(["capture_id", "bucket_ts"]), Index(["bucket_ts"])],
        comment="Per-second rollups powering the traffic graphs",
    ),

    # ----------------------------------------------------------- detection --
    Table(
        "alerts",
        [
            C("id", "bigpk"),
            C("source", "varchar", 24, null=False, default="SNORT"),
            C("source_mode", "varchar", 16, default="REAL"),
            C("gid", "int", default="1"),
            C("sid", "int"),
            C("rev", "int", default="1"),
            C("signature", "varchar", 255, null=False),
            C("classification", "varchar", 128),
            C("priority", "int", default="3"),
            C("severity", "varchar", 16, default="MEDIUM"),
            C("category", "varchar", 32, default="UNKNOWN"),
            C("protocol", "varchar", 16),
            C("src_ip", "ip"),
            C("src_port", "int"),
            C("dst_ip", "ip"),
            C("dst_port", "int"),
            C("ts", "datetime", null=False),
            C("capture_id", "fk"),
            C("host_id", "fk"),
            C("threat_id", "fk"),
            C("status", "varchar", 16, default="NEW"),
            C("acknowledged_by", "fk"),
            C("acknowledged_at", "datetime"),
            C("verdict", "varchar", 20),
            C("raw", "text"),
        ],
        foreign_keys=[
            ForeignKey(["capture_id"], "capture_sessions", on_delete="SET NULL"),
            ForeignKey(["host_id"], "hosts", on_delete="SET NULL"),
            ForeignKey(["acknowledged_by"], "users", on_delete="SET NULL"),
        ],
        indexes=[
            Index(["ts"]),
            Index(["severity"]),
            Index(["category"]),
            Index(["src_ip"]),
            Index(["dst_ip"]),
            Index(["status"]),
            Index(["sid"]),
            Index(["threat_id"]),
        ],
        comment="IDS alerts from Snort and from built-in heuristic detectors",
    ),

    # --------------------------------------------------- threats & fixes --
    Table(
        "threats",
        [
            C("id", "pk"),
            C("threat_key", "varchar", 128, null=False),
            C("title", "varchar", 255, null=False),
            C("category", "varchar", 32, null=False, default="UNKNOWN"),
            C("severity", "varchar", 16, null=False, default="MEDIUM"),
            C("risk_score", "float", default="0"),
            C("confidence", "int", default="50"),
            C("status", "varchar", 24, default="NEW"),
            C("summary", "text"),
            C("narrative", "text"),
            C("src_ip", "ip"),
            C("dst_ip", "ip"),
            C("target_port", "int"),
            C("protocol", "varchar", 16),
            C("host_id", "fk"),
            C("scan_id", "fk"),
            C("capture_id", "fk"),
            C("correlation_rule", "varchar", 64),
            C("evidence_json", "json"),
            C("alert_count", "int", default="0"),
            C("packet_count", "bigint", default="0"),
            C("scan_signal", "bool", default="FALSE"),
            C("traffic_signal", "bool", default="FALSE"),
            C("ids_signal", "bool", default="FALSE"),
            C("first_seen", "datetime", default="CURRENT_TIMESTAMP"),
            C("last_seen", "datetime", default="CURRENT_TIMESTAMP"),
            C("assigned_to", "fk"),
            C("resolved_at", "datetime"),
            C("resolution_notes", "text"),
            C("verdict", "varchar", 20),
        ],
        foreign_keys=[
            ForeignKey(["host_id"], "hosts", on_delete="SET NULL"),
            ForeignKey(["scan_id"], "scans", on_delete="SET NULL"),
            ForeignKey(["capture_id"], "capture_sessions", on_delete="SET NULL"),
            ForeignKey(["assigned_to"], "users", on_delete="SET NULL"),
        ],
        indexes=[
            Index(["threat_key"]),
            Index(["severity"]),
            Index(["status"]),
            Index(["category"]),
            Index(["last_seen"]),
            Index(["src_ip"]),
        ],
        comment="Correlated findings -- the output of the correlation engine",
    ),

    Table(
        "threat_evidence",
        [
            C("id", "bigpk"),
            C("threat_id", "fk", null=False),
            C("evidence_type", "varchar", 24, null=False),
            C("ref_table", "varchar", 32),
            C("ref_id", "bigint"),
            C("weight", "float", default="1"),
            C("description", "varchar", 512),
            C("observed_at", "datetime", default="CURRENT_TIMESTAMP"),
        ],
        foreign_keys=[ForeignKey(["threat_id"], "threats")],
        indexes=[Index(["threat_id"]), Index(["evidence_type"])],
        comment="Individual signals that contributed to a correlated threat",
    ),

    Table(
        "mitigations",
        [
            C("id", "pk"),
            C("threat_key", "varchar", 96, null=False),
            C("title", "varchar", 255, null=False),
            C("category", "varchar", 32, default="UNKNOWN"),
            C("severity", "varchar", 16, default="MEDIUM"),
            C("explanation", "text"),
            C("why_dangerous", "text"),
            C("immediate_action", "text"),
            C("long_term_fix", "text"),
            C("firewall_recommendation", "text"),
            C("monitoring_recommendation", "text"),
            C("verification_steps", "text"),
            C("reference_commands", "text"),
            C("reference_links", "text"),
            C("applies_to_ports", "varchar", 255),
            C("is_builtin", "bool", default="TRUE"),
            C("is_active", "bool", default="TRUE"),
            C("created_by", "fk"),
            C("created_at", "datetime", default="CURRENT_TIMESTAMP"),
            C("updated_at", "datetime", default="CURRENT_TIMESTAMP"),
        ],
        foreign_keys=[ForeignKey(["created_by"], "users", on_delete="SET NULL")],
        indexes=[
            Index(["threat_key"], unique=True),
            Index(["category"]),
            Index(["severity"]),
        ],
        comment="Mitigation knowledge base",
    ),

    Table(
        "threat_mitigations",
        [
            C("id", "pk"),
            C("threat_id", "fk", null=False),
            C("mitigation_id", "fk", null=False),
            C("relevance", "float", default="1"),
            C("applied", "bool", default="FALSE"),
            C("applied_by", "fk"),
            C("applied_at", "datetime"),
            C("notes", "text"),
            C("created_at", "datetime", default="CURRENT_TIMESTAMP"),
        ],
        foreign_keys=[
            ForeignKey(["threat_id"], "threats"),
            ForeignKey(["mitigation_id"], "mitigations"),
            ForeignKey(["applied_by"], "users", on_delete="SET NULL"),
        ],
        indexes=[Index(["threat_id", "mitigation_id"], unique=True)],
    ),

    # ------------------------------------------------- logs and reporting --
    Table(
        "logs",
        [
            C("id", "bigpk"),
            C("ts", "datetime", null=False, default="CURRENT_TIMESTAMP"),
            C("level", "varchar", 12, null=False, default="INFO"),
            C("category", "varchar", 32, default="SYSTEM"),
            C("source", "varchar", 96),
            C("user_id", "fk"),
            C("message", "varchar", 1024, null=False),
            C("details_json", "json"),
            C("ip_address", "ip"),
        ],
        foreign_keys=[ForeignKey(["user_id"], "users", on_delete="SET NULL")],
        indexes=[Index(["ts"]), Index(["level"]), Index(["category"]), Index(["user_id"])],
    ),

    Table(
        "audit_logs",
        [
            C("id", "bigpk"),
            C("ts", "datetime", null=False, default="CURRENT_TIMESTAMP"),
            C("user_id", "fk"),
            C("username", "varchar", 32),
            C("action", "varchar", 64, null=False),
            C("entity_type", "varchar", 32),
            C("entity_id", "varchar", 64),
            C("result", "varchar", 16, default="SUCCESS"),
            C("ip_address", "ip"),
            C("before_json", "json"),
            C("after_json", "json"),
            C("detail", "varchar", 512),
        ],
        foreign_keys=[ForeignKey(["user_id"], "users", on_delete="SET NULL")],
        indexes=[Index(["ts"]), Index(["user_id"]), Index(["action"]), Index(["entity_type"])],
        comment="Tamper-evident trail of privileged actions",
    ),

    Table(
        "reports",
        [
            C("id", "pk"),
            C("user_id", "fk"),
            C("title", "varchar", 255, null=False),
            C("report_type", "varchar", 32, null=False, default="FULL"),
            C("format", "varchar", 12, null=False, default="PDF"),
            C("file_path", "varchar", 512),
            C("period_start", "datetime"),
            C("period_end", "datetime"),
            C("generated_at", "datetime", default="CURRENT_TIMESTAMP"),
            C("size_bytes", "bigint", default="0"),
            C("checksum", "varchar", 64),
            C("status", "varchar", 16, default="READY"),
            C("summary_json", "json"),
        ],
        foreign_keys=[ForeignKey(["user_id"], "users", on_delete="SET NULL")],
        indexes=[Index(["user_id"]), Index(["generated_at"]), Index(["report_type"])],
    ),

    # ------------------------------------------------- system and metrics --
    Table(
        "settings",
        [
            C("id", "pk"),
            C("setting_key", "varchar", 96, null=False),
            C("setting_value", "text"),
            C("value_type", "varchar", 16, default="string"),
            C("category", "varchar", 32, default="general"),
            C("description", "varchar", 255),
            C("is_sensitive", "bool", default="FALSE"),
            C("updated_by", "fk"),
            C("updated_at", "datetime", default="CURRENT_TIMESTAMP"),
        ],
        foreign_keys=[ForeignKey(["updated_by"], "users", on_delete="SET NULL")],
        indexes=[Index(["setting_key"], unique=True), Index(["category"])],
    ),

    Table(
        "system_status",
        [
            C("id", "bigpk"),
            C("ts", "datetime", null=False, default="CURRENT_TIMESTAMP"),
            C("cpu_percent", "float", default="0"),
            C("memory_percent", "float", default="0"),
            C("disk_percent", "float", default="0"),
            C("db_status", "varchar", 16, default="UNKNOWN"),
            C("capture_status", "varchar", 16, default="STOPPED"),
            C("ids_status", "varchar", 16, default="STOPPED"),
            C("scan_status", "varchar", 16, default="IDLE"),
            C("packets_total", "bigint", default="0"),
            C("packets_per_second", "float", default="0"),
            C("alerts_today", "int", default="0"),
            C("active_hosts", "int", default="0"),
            C("open_threats", "int", default="0"),
            C("threat_level", "varchar", 16, default="GREEN"),
            C("threat_score", "float", default="0"),
        ],
        indexes=[Index(["ts"])],
        comment="Time series of platform health for the dashboard",
    ),

    Table(
        "metrics",
        [
            C("id", "bigpk"),
            C("ts", "datetime", null=False, default="CURRENT_TIMESTAMP"),
            C("metric_key", "varchar", 64, null=False),
            C("metric_value", "float", default="0"),
            C("dimension", "varchar", 64),
            C("window_start", "datetime"),
            C("window_end", "datetime"),
            C("sample_size", "int", default="0"),
        ],
        indexes=[Index(["metric_key", "ts"]), Index(["dimension"])],
        comment="Performance metrics: detection accuracy, latency, throughput",
    ),

    Table(
        "detection_feedback",
        [
            C("id", "pk"),
            C("alert_id", "bigfk"),
            C("threat_id", "fk"),
            C("verdict", "varchar", 20, null=False),
            C("user_id", "fk"),
            C("notes", "varchar", 512),
            C("ts", "datetime", default="CURRENT_TIMESTAMP"),
        ],
        foreign_keys=[
            ForeignKey(["threat_id"], "threats", on_delete="SET NULL"),
            ForeignKey(["user_id"], "users", on_delete="SET NULL"),
        ],
        indexes=[Index(["verdict"]), Index(["alert_id"]), Index(["threat_id"])],
        comment="Analyst verdicts feeding the accuracy / false-positive metrics",
    ),

    Table(
        "notifications",
        [
            C("id", "pk"),
            C("user_id", "fk"),
            C("title", "varchar", 128, null=False),
            C("body", "varchar", 512),
            C("severity", "varchar", 16, default="INFO"),
            C("link_view", "varchar", 32),
            C("link_id", "varchar", 64),
            C("is_read", "bool", default="FALSE"),
            C("created_at", "datetime", default="CURRENT_TIMESTAMP"),
        ],
        foreign_keys=[ForeignKey(["user_id"], "users")],
        indexes=[Index(["user_id", "is_read"]), Index(["created_at"])],
    ),
]

TABLE_INDEX: Dict[str, Table] = {t.name: t for t in TABLES}

#: Order matters -- children are dropped before parents.
DROP_ORDER = [t.name for t in reversed(TABLES)]


# =========================================================================== #
# Rendering
# =========================================================================== #
def render_schema(dialect: str = MYSQL, *, include_header: bool = True) -> str:
    statements: List[str] = []
    if include_header:
        statements.append(
            "-- AETHRA-SEC schema\n"
            f"-- Dialect: {dialect}\n"
            "-- Generated by aethra.database.schema -- do not edit by hand.\n"
        )
    if dialect == SQLITE:
        statements.append("PRAGMA foreign_keys = ON;")
    for table in TABLES:
        statements.append(table.render(dialect))
        statements.extend(table.render_indexes(dialect))
    return "\n\n".join(statements) + "\n"


def statements(dialect: str = MYSQL) -> List[str]:
    """Executable statements, one per element (no comments)."""
    out: List[str] = []
    for table in TABLES:
        out.append(table.render(dialect))
        out.extend(table.render_indexes(dialect))
    return out


def drop_statements(dialect: str = MYSQL) -> List[str]:
    q = "`" if dialect == MYSQL else '"'
    out = []
    if dialect == MYSQL:
        out.append("SET FOREIGN_KEY_CHECKS = 0;")
    for name in DROP_ORDER:
        out.append(f"DROP TABLE IF EXISTS {q}{name}{q};")
    if dialect == MYSQL:
        out.append("SET FOREIGN_KEY_CHECKS = 1;")
    return out


def column_names(table: str) -> List[str]:
    return [c.name for c in TABLE_INDEX[table].columns]


if __name__ == "__main__":  # pragma: no cover
    import argparse

    parser = argparse.ArgumentParser(description="Render the AETHRA-SEC schema")
    parser.add_argument("--dialect", choices=[MYSQL, SQLITE], default=MYSQL)
    parser.add_argument("--out", help="write to a file instead of stdout")
    args = parser.parse_args()
    sql = render_schema(args.dialect)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(sql)
        print(f"Wrote {args.out}")
    else:
        print(sql)
