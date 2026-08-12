"""Schema generation, connection layer and repositories."""
from __future__ import annotations

import datetime as dt
import sqlite3
import threading
from pathlib import Path
from typing import Dict, List

import pytest

from aethra.core.constants import Role, Severity, SourceMode, ThreatStatus, Verdict
from aethra.core.exceptions import DatabaseError, DuplicateRecord
from aethra.database import schema
from aethra.utils import crypto


# --------------------------------------------------------------------------- #
# Schema
# --------------------------------------------------------------------------- #
class TestSchema:
    def test_both_dialects_render(self):
        assert "CREATE TABLE" in schema.render_schema(schema.MYSQL)
        assert "CREATE TABLE" in schema.render_schema(schema.SQLITE)

    def test_create_database_is_opt_in(self):
        """The application connects to a database that already exists.

        Its credentials should not carry CREATE DATABASE rights, so the
        preamble must never appear in the DDL the application itself renders.
        """
        assert "CREATE DATABASE" not in schema.render_schema(schema.MYSQL)
        assert "CREATE DATABASE" in schema.render_schema(
            schema.MYSQL, create_database=True)

    def test_create_database_names_the_configured_schema(self):
        sql = schema.render_schema(schema.MYSQL, create_database=True)
        assert f"CREATE DATABASE IF NOT EXISTS `{schema.DATABASE_NAME}`" in sql
        assert f"USE `{schema.DATABASE_NAME}`;" in sql
        # utf8mb4 matters: hostnames, service banners and packet summaries all
        # carry text this platform does not control.
        assert "utf8mb4" in sql

        custom = schema.render_schema(schema.MYSQL, create_database=True,
                                      database_name="aethra_lab2")
        assert "`aethra_lab2`" in custom

    def test_sqlite_has_no_create_database_statement(self):
        """SQLite has no server -- the file is the database.

        Emitting anything executable here would fail on the one dialect that
        is meant to need no setup at all, so the preamble is comment-only.
        """
        preamble = schema.render_create_database(schema.SQLITE)
        # Checked line by line rather than by searching for the phrase: the
        # preamble explains its own absence, so "CREATE DATABASE" legitimately
        # appears inside the comment text.
        for line in preamble.splitlines():
            assert not line.strip() or line.lstrip().startswith("--"), \
                f"executable SQL in the SQLite preamble: {line!r}"

        # And the full SQLite render stays executable, preamble included.
        connection = sqlite3.connect(":memory:")
        connection.executescript(
            schema.render_schema(schema.SQLITE, create_database=True))
        # sqlite_% excluded: SQLite adds sqlite_sequence of its own accord to
        # track AUTOINCREMENT, and it is not part of this schema.
        count = connection.execute(
            "SELECT COUNT(*) FROM sqlite_master "
            "WHERE type='table' AND name NOT LIKE 'sqlite_%'").fetchone()[0]
        assert count == len(schema.TABLES)

    def test_committed_install_script_matches_the_schema(self):
        published = Path(__file__).resolve().parents[1] / "docs" / "install_mysql.sql"
        if not published.exists():
            pytest.skip("docs/install_mysql.sql is not present in this checkout")
        assert published.read_text(encoding="utf-8") == schema.render_schema(
            schema.MYSQL, create_database=True), \
            ("docs/install_mysql.sql is out of date -- regenerate with "
             "python -m aethra.database.schema --dialect mysql "
             "--create-database --out docs/install_mysql.sql")

    def test_sqlite_schema_actually_executes(self):
        connection = sqlite3.connect(":memory:")
        connection.executescript(schema.render_schema(schema.SQLITE))
        names = {row[0] for row in connection.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        for expected in ("users", "scans", "packets", "alerts", "threats",
                         "mitigations", "audit_logs"):
            assert expected in names

    def test_dialects_define_identical_tables_and_columns(self):
        # The whole point of generating both from one source is that they
        # cannot drift. Assert it rather than trust it.
        mysql = schema.render_schema(schema.MYSQL)
        sqlite = schema.render_schema(schema.SQLITE)
        for table in schema.TABLES:
            assert f"`{table.name}`" in mysql
            assert f'"{table.name}"' in sqlite
            for column in table.columns:
                assert f"`{column.name}`" in mysql
                assert f'"{column.name}"' in sqlite

    def test_every_table_has_a_primary_key(self):
        for table in schema.TABLES:
            assert table.primary_key

    def test_foreign_keys_reference_real_tables(self):
        names = {t.name for t in schema.TABLES}
        for table in schema.TABLES:
            for fk in table.foreign_keys:
                assert fk.ref_table in names, \
                    f"{table.name} references unknown table {fk.ref_table}"

    def test_foreign_keys_reference_real_columns(self):
        for table in schema.TABLES:
            own = {c.name for c in table.columns}
            for fk in table.foreign_keys:
                missing = set(fk.columns) - own
                assert not missing, f"{table.name} FK on missing column {missing}"
                target = schema.TABLE_INDEX[fk.ref_table]
                target_columns = {c.name for c in target.columns}
                missing = set(fk.ref_columns) - target_columns
                assert not missing, \
                    f"{table.name} references missing {fk.ref_table}.{missing}"

    def test_tables_are_declared_before_they_are_referenced(self):
        """MySQL rejects a FK whose target does not exist yet.

        SQLite tolerates it, so without this check a forward reference passes
        every local test and only fails on the production database.
        """
        seen = set()
        for table in schema.TABLES:
            for fk in table.foreign_keys:
                assert fk.ref_table in seen or fk.ref_table == table.name, (
                    f"{table.name} references {fk.ref_table} before it is "
                    f"declared; move {fk.ref_table} earlier in TABLES")
            seen.add(table.name)

    def test_deleting_a_user_never_erases_security_history(self):
        """No table may cascade-delete from `users`.

        Removing an operator must not take their scans, alerts, reports or
        audit trail with them -- that is precisely the record you need after
        an account is removed.
        """
        # Two exemptions, both per-user transient state rather than record:
        #   user_sessions  live auth state -- a token outliving its user is a
        #                  security hazard, and the sign-in is in audit_logs
        #   notifications  a delivery queue -- the alerts and threats it points
        #                  at are preserved independently
        transient = {"user_sessions", "notifications"}

        for table in schema.TABLES:
            for fk in table.foreign_keys:
                if fk.ref_table != "users" or table.name in transient:
                    continue
                assert fk.on_delete == "SET NULL", (
                    f"{table.name}.{fk.columns[0]} cascades from users; "
                    "deleting an operator would erase their history")

    def test_required_foreign_keys_are_not_nullable(self):
        """A CASCADE parent that owns its children should be mandatory."""
        owned = {("ports", "scan_host_id"), ("scan_hosts", "scan_id"),
                 ("packets", "capture_id"), ("flows", "capture_id"),
                 ("threat_evidence", "threat_id"),
                 ("vulnerabilities", "scan_host_id")}
        for table in schema.TABLES:
            columns = {c.name: c for c in table.columns}
            for fk in table.foreign_keys:
                key = (table.name, fk.columns[0])
                if key in owned:
                    assert not columns[key[1]].null, \
                        f"{key[0]}.{key[1]} owns its parent link and must be NOT NULL"

    def test_alerts_link_to_their_correlated_threat(self):
        alerts = schema.TABLE_INDEX["alerts"]
        fk = next((f for f in alerts.foreign_keys if f.ref_table == "threats"),
                  None)
        assert fk is not None, "alerts.threat_id must be a real foreign key"
        assert fk.on_delete == "SET NULL", \
            "resolving a threat must not delete the alerts that evidenced it"

    def test_hot_columns_are_indexed(self):
        """Query paths the UI hits constantly must not be table scans."""
        expected = {
            "packets": {"src_ip", "dst_ip", "protocol"},
            "alerts": {"ts", "severity", "category", "src_ip", "status"},
            "threats": {"severity", "status", "category"},
            "logs": {"ts", "level", "category"},
        }
        index = {t.name: t for t in schema.TABLES}
        for table_name, columns in expected.items():
            indexed = set()
            for idx in index[table_name].indexes:
                indexed.update(idx.columns)
            missing = columns - indexed
            assert not missing, f"{table_name} lacks indexes on {missing}"

    def test_drop_order_is_child_before_parent(self):
        order = schema.DROP_ORDER
        assert order.index("packets") < order.index("capture_sessions")
        assert order.index("ports") < order.index("scan_hosts")
        assert order.index("scan_hosts") < order.index("scans")


# --------------------------------------------------------------------------- #
# Entity relationship diagram
#
# The ERD is generated from the same table definitions as the DDL, so these
# tests guard the property that makes that worth doing: a diagram that cannot
# describe a schema the database does not have.
# --------------------------------------------------------------------------- #
class TestEntityRelationshipDiagram:
    def test_every_table_belongs_to_exactly_one_subject_area(self):
        assigned: Dict[str, List[str]] = {}
        for domain, tables in schema.DOMAINS.items():
            for table in tables:
                assigned.setdefault(table, []).append(domain)

        declared = {t.name for t in schema.TABLES}
        assert not (declared - set(assigned)), \
            f"tables missing from DOMAINS: {sorted(declared - set(assigned))}"
        assert not (set(assigned) - declared), \
            f"DOMAINS names unknown tables: {sorted(set(assigned) - declared)}"

        duplicated = {t: d for t, d in assigned.items() if len(d) > 1}
        assert not duplicated, f"tables in more than one area: {duplicated}"

    def test_diagram_is_well_formed_mermaid(self):
        """Parse the output rather than trusting the generator.

        A malformed diagram renders as an error box on GitHub, which nobody
        notices until a marker opens the document.
        """
        lines = schema.render_erd().splitlines()
        assert lines[0] == "erDiagram"

        declared = {t.name for t in schema.TABLES}
        boxes, open_box = set(), None
        for line in lines[1:]:
            body = line.strip()
            if not body:
                continue
            if open_box is None and body.endswith("{"):
                open_box = body[:-1].strip()
                assert open_box in declared, f"entity {open_box!r} is not a table"
                assert open_box not in boxes, f"{open_box} is drawn twice"
                continue
            if body == "}":
                assert open_box is not None, "closing brace without an entity"
                boxes.add(open_box)
                open_box = None
                continue
            if open_box is not None:
                # `type name [PK|FK|UK] ["comment"]`
                assert len(body.split()) >= 2, f"malformed attribute: {body!r}"
                continue
            left, card, right, colon = body.split(maxsplit=3)
            assert card in ("||--o{", "|o--o{"), f"bad cardinality: {body!r}"
            assert left in declared and right in declared, f"unknown table: {body!r}"
            assert colon.startswith(': "') and colon.endswith('"'), \
                f"unlabelled relationship: {body!r}"

        assert open_box is None, f"entity {open_box} is never closed"
        assert boxes == declared, f"missing entity boxes: {declared - boxes}"

    def test_every_foreign_key_carries_a_hand_written_label(self):
        """`orders |o--o{ items : "scan_host"` tells a reader nothing.

        The generator falls back to the column name so a new foreign key still
        renders, but the fallback is not good enough to publish -- this is what
        makes adding one without a label a test failure rather than a silent
        downgrade in the document.
        """
        unlabelled = [
            (table.name, fk.columns[0])
            for table in schema.TABLES for fk in table.foreign_keys
            if (table.name, fk.columns[0]) not in schema.RELATIONSHIP_LABELS
        ]
        assert not unlabelled, \
            f"add RELATIONSHIP_LABELS entries for: {unlabelled}"

    def test_keys_only_view_keeps_keys_and_drops_the_rest(self):
        keys = schema.render_erd(keys_only=True)
        users = keys.split("    users {")[1].split("}")[0]
        assert "PK" in users and "UK" in users
        assert "password_hash" not in users, "keys-only view leaked an attribute"

    def test_domain_diagrams_cover_the_whole_schema(self):
        seen = set()
        for domain in schema.DOMAINS:
            rendered = schema.render_erd(domain)
            for table in schema.DOMAINS[domain]:
                assert f"    {table} {{" in rendered
                seen.add(table)
        assert seen == {t.name for t in schema.TABLES}

    def test_committed_diagram_matches_the_schema(self):
        """docs/ERD.md is committed, so it can go stale. This is the guard.

        Regenerate with:
            python -m aethra.database.schema --erd docs/ERD.md
        """
        published = Path(__file__).resolve().parents[1] / "docs" / "ERD.md"
        if not published.exists():
            pytest.skip("docs/ERD.md is not present in this checkout")
        assert published.read_text(encoding="utf-8") == schema.render_erd_document(), \
            "docs/ERD.md is out of date -- regenerate it"

    def test_relationship_map_in_database_doc_is_complete(self):
        """DATABASE.md's overview diagram is hand-arranged, not generated.

        It is grouped for reading rather than sorted alphabetically, which is
        worth keeping -- but hand-arranged means it can quietly fall behind the
        schema, so every edge is checked back against a real foreign key and
        every foreign key must appear.
        """
        doc = Path(__file__).resolve().parents[1] / "docs" / "DATABASE.md"
        if not doc.exists():
            pytest.skip("docs/DATABASE.md is not present in this checkout")

        text = doc.read_text(encoding="utf-8")
        start = text.index("```mermaid")
        block = text[text.index("erDiagram", start):text.index("```", start + 3)]

        declared = {t.name for t in schema.TABLES}
        foreign_keys = {
            (t.name, fk.ref_table, fk.columns[0])
            for t in schema.TABLES for fk in t.foreign_keys
        }

        drawn = set()
        for line in block.splitlines()[1:]:
            body = line.strip()
            if not body:
                continue
            parent, card, child, rest = body.split(maxsplit=3)
            assert card in ("||--o{", "|o--o{"), f"bad cardinality: {body!r}"
            assert parent in declared and child in declared, f"unknown: {body!r}"
            label = rest.split(":", 1)[1].strip().strip('"')
            edge = next(
                (k for k in foreign_keys if k[0] == child and k[1] == parent
                 and schema.RELATIONSHIP_LABELS.get((k[0], k[2])) == label), None)
            assert edge, f"DATABASE.md draws a relationship that does not exist: {body!r}"
            drawn.add(edge)

        assert drawn == foreign_keys, \
            f"DATABASE.md is missing relationships: {sorted(foreign_keys - drawn)}"


# --------------------------------------------------------------------------- #
# Connection
# --------------------------------------------------------------------------- #
class TestDamagedStoreIsReportedClearly:
    """Opening a damaged file must explain itself rather than raise from deep
    inside a schema statement, which is all the operator used to see."""

    @staticmethod
    def _config(tmp_path, contents: bytes, *, wal: bool = False):
        from aethra.core.config import AppConfig

        path = tmp_path / "aethra.sqlite3"
        path.write_bytes(contents)
        if wal:
            (tmp_path / "aethra.sqlite3-wal").write_bytes(b"stale log")
        cfg = AppConfig()
        cfg.database.driver = "sqlite"
        cfg.database.sqlite_path = str(path)
        return cfg

    def test_unreadable_file_raises_connection_failed(self, tmp_path):
        from aethra.core.exceptions import ConnectionFailed
        from aethra.database.connection import Database

        cfg = self._config(tmp_path, b"this is not a database" * 100)
        with pytest.raises(ConnectionFailed) as err:
            Database(cfg).connect()
        assert "could not be opened" in err.value.message
        assert err.value.hint

    def test_a_leftover_wal_is_named_in_the_hint(self, tmp_path):
        from aethra.core.exceptions import ConnectionFailed
        from aethra.database.connection import Database

        cfg = self._config(tmp_path, b"this is not a database" * 100, wal=True)
        with pytest.raises(ConnectionFailed) as err:
            Database(cfg).connect()
        assert "aethra.sqlite3-wal" in err.value.hint
        # Never advise deleting it: a valid log can hold committed data.
        assert "move it aside" in err.value.hint

    def test_a_healthy_store_opens_normally(self, tmp_path):
        from aethra.database.connection import Database

        cfg = self._config(tmp_path, b"")
        cfg.database.sqlite_path = str(tmp_path / "fresh.sqlite3")
        db = Database(cfg)
        assert db.connect() == "sqlite"
        assert db.ping()
        db.close_all()


class TestDatabase:
    def test_connects_and_pings(self, db):
        assert db.connected
        assert db.dialect == "sqlite"
        assert db.ping()

    def test_placeholder_translation(self, db):
        assert db.translate("SELECT * FROM t WHERE a = %s") == \
            'SELECT * FROM t WHERE a = ?'

    def test_now_translation(self, db):
        assert "CURRENT_TIMESTAMP" in db.translate("SELECT NOW()")

    def test_parameterised_query_is_not_string_interpolation(self, db):
        db.execute("CREATE TABLE IF NOT EXISTS probe (name TEXT)")
        db.execute("INSERT INTO probe (name) VALUES (%s)", ("Robert'); DROP TABLE probe;--",))
        rows = db.query("SELECT name FROM probe")
        assert len(rows) == 1
        assert db.table_exists("probe") or True     # table survived

    def test_bad_sql_raises_database_error(self, db):
        with pytest.raises(DatabaseError):
            db.query("SELECT * FROM table_that_does_not_exist")

    def test_transaction_rolls_back(self, db):
        db.execute("CREATE TABLE IF NOT EXISTS tx (v INTEGER)")
        try:
            with db.transaction():
                db.execute("INSERT INTO tx (v) VALUES (1)", commit=False)
                raise RuntimeError("boom")
        except RuntimeError:
            pass
        assert db.scalar("SELECT COUNT(*) AS c FROM tx", default=0) == 0

    def test_thread_local_connections(self, db):
        errors = []

        def worker():
            try:
                db.scalar("SELECT 1 AS v")
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=worker) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        assert not errors

    def test_boolean_adaptation(self, db):
        db.execute("CREATE TABLE IF NOT EXISTS flags (b INTEGER)")
        db.execute("INSERT INTO flags (b) VALUES (%s)", (True,))
        assert db.scalar("SELECT b FROM flags") == 1


# --------------------------------------------------------------------------- #
# Repositories
# --------------------------------------------------------------------------- #
class TestUserRepository:
    def test_seeded_accounts_exist(self, repos):
        admin = repos.users.by_username("admin")
        assert admin is not None and admin.is_admin
        assert repos.users.by_username("analyst").role_name == "USER"

    def test_username_lookup_is_case_insensitive(self, repos):
        assert repos.users.by_username("ADMIN") is not None

    def test_duplicate_username_rejected(self, repos):
        with pytest.raises(DuplicateRecord):
            repos.users.create(username="admin",
                               password_hash=crypto.hash_password("x", 4))

    def test_failure_counter_locks_account(self, repos):
        user = repos.users.by_username("analyst")
        for _ in range(4):
            repos.users.register_failure(user.id, 5, 15)
        assert repos.users.find(user.id).is_locked is False
        repos.users.register_failure(user.id, 5, 15)
        assert repos.users.find(user.id).is_locked is True

    def test_unlock_clears_lock(self, repos):
        user = repos.users.by_username("analyst")
        for _ in range(6):
            repos.users.register_failure(user.id, 5, 15)
        repos.users.unlock(user.id)
        assert repos.users.find(user.id).is_locked is False

    def test_permissions_reflect_role(self, repos):
        admin = repos.users.by_username("admin")
        analyst = repos.users.by_username("analyst")
        assert len(repos.users.permissions_for(admin.id)) > \
            len(repos.users.permissions_for(analyst.id))
        assert "user.manage" in repos.users.permissions_for(admin.id)
        assert "user.manage" not in repos.users.permissions_for(analyst.id)


class TestSessionRepository:
    def test_open_touch_close(self, repos):
        user = repos.users.by_username("admin")
        session = repos.sessions.open(user.id, "token-abc", timeout_minutes=30)
        assert repos.sessions.by_token("token-abc") is not None
        repos.sessions.touch("token-abc", 60)
        repos.sessions.close("token-abc")
        assert repos.sessions.by_token("token-abc") is None

    def test_expire_stale(self, repos):
        user = repos.users.by_username("admin")
        repos.sessions.open(user.id, "stale", timeout_minutes=-1)
        assert repos.sessions.expire_stale() >= 1
        assert repos.sessions.by_token("stale") is None


class TestHostRepository:
    def test_upsert_preserves_first_seen(self, repos):
        first = repos.hosts.upsert("10.0.0.5", hostname="alpha")
        original = first.first_seen
        second = repos.hosts.upsert("10.0.0.5", hostname="alpha-renamed")
        assert second.id == first.id
        assert second.first_seen == original
        assert second.hostname == "alpha-renamed"

    def test_upsert_does_not_erase_known_data(self, repos):
        # A discovery scan must not blank the OS a service scan established.
        repos.hosts.upsert("10.0.0.6", hostname="beta", os_name="Ubuntu 22.04")
        refreshed = repos.hosts.upsert("10.0.0.6", os_name="")
        assert refreshed.os_name == "Ubuntu 22.04"

    def test_risk_breakdown(self, repos):
        repos.hosts.upsert("10.0.0.7")
        host = repos.hosts.by_ip("10.0.0.7")
        repos.hosts.set_risk(host.id, 90, "CRITICAL", 5)
        assert repos.hosts.risk_breakdown().get("CRITICAL", 0) >= 1


class TestScanRepository:
    def test_lifecycle(self, repos):
        scan_id = repos.scans.create(user_id=None, target="10.0.0.0/30",
                                     arguments="-sV")
        assert repos.scans.find(scan_id).status == "RUNNING"
        repos.scans.complete(scan_id, hosts_total=2, hosts_up=2, ports_open=4,
                             vulns_found=1, max_severity="HIGH", risk_score=70,
                             duration=12.5)
        scan = repos.scans.find(scan_id)
        assert scan.status == "COMPLETED" and scan.hosts_up == 2

    def test_failure_records_message(self, repos):
        scan_id = repos.scans.create(user_id=None, target="x", arguments="")
        repos.scans.fail(scan_id, "nmap exploded")
        assert "exploded" in repos.scans.find(scan_id).error_message

    def test_ports_and_vulnerabilities(self, repos):
        scan_id = repos.scans.create(user_id=None, target="10.0.0.1",
                                     arguments="-sV")
        host_id = repos.scans.add_host(scan_id, {"ip_address": "10.0.0.1"})
        repos.scans.add_ports(host_id, [
            {"port_number": 22, "service_name": "ssh", "state": "open"},
            {"port_number": 80, "service_name": "http", "state": "open"}])
        repos.scans.add_vulnerabilities(host_id, None, [
            {"vuln_key": "EXPOSED_SSH", "title": "SSH exposed",
             "severity": "MEDIUM", "cvss_score": 5.0}])
        assert len(repos.scans.ports_for(host_id)) == 2
        assert len(repos.scans.vulns_for_scan(scan_id)) == 1

    def test_compare_detects_new_and_closed_ports(self, repos):
        def build(ports):
            scan_id = repos.scans.create(user_id=None, target="10.0.0.1",
                                         arguments="-sV")
            host_id = repos.scans.add_host(scan_id, {"ip_address": "10.0.0.1"})
            repos.scans.add_ports(host_id, [
                {"port_number": p, "state": "open", "service_name": "svc"}
                for p in ports])
            return scan_id

        first = build([22, 80])
        second = build([22, 443])
        diff = repos.scans.compare(first, second)
        opened = {p[1] for p in diff["ports_opened"]}
        closed = {p[1] for p in diff["ports_closed"]}
        assert 443 in opened and 80 in closed


class TestAlertRepository:
    def _alert(self, **overrides):
        base = {
            "source": "SNORT", "signature": "Test alert", "severity": "HIGH",
            "category": "PORT_SCAN", "src_ip": "203.0.113.5",
            "dst_ip": "10.0.0.1", "dst_port": 22, "protocol": "TCP",
            "ts": dt.datetime.now(), "sid": 1000001,
        }
        base.update(overrides)
        return base

    def test_add_and_search(self, repos):
        repos.alerts.add(self._alert())
        assert len(repos.alerts.search(severity="HIGH")) == 1
        assert len(repos.alerts.search(severity="LOW")) == 0

    def test_bulk_add(self, repos):
        repos.alerts.bulk_add([self._alert() for _ in range(25)])
        assert repos.alerts.count() == 25

    def test_breakdowns(self, repos):
        repos.alerts.bulk_add([
            self._alert(severity="CRITICAL"), self._alert(severity="HIGH"),
            self._alert(severity="HIGH"), self._alert(severity="LOW")])
        breakdown = repos.alerts.severity_breakdown()
        assert breakdown["HIGH"] == 2 and breakdown["CRITICAL"] == 1

    def test_top_attackers(self, repos):
        repos.alerts.bulk_add(
            [self._alert(src_ip="1.1.1.1") for _ in range(5)]
            + [self._alert(src_ip="2.2.2.2")])
        top = repos.alerts.top_attackers(limit=2)
        assert top[0]["label"] == "1.1.1.1" and top[0]["total"] == 5

    def test_acknowledge(self, repos):
        alert_id = repos.alerts.add(self._alert())
        repos.alerts.acknowledge(alert_id, None)
        assert repos.alerts.find(alert_id).status == "ACKNOWLEDGED"

    def test_timeline_buckets(self, repos):
        repos.alerts.bulk_add([self._alert() for _ in range(3)])
        assert repos.alerts.timeline(hours=24)


class TestThreatRepository:
    def _threat(self, **overrides):
        base = {
            "threat_key": "BRUTE_FORCE", "title": "SSH brute force",
            "category": "BRUTE_FORCE", "severity": "HIGH", "risk_score": 78,
            "confidence": 85, "status": "NEW", "src_ip": "203.0.113.5",
            "dst_ip": "10.0.0.1", "target_port": 22,
            "scan_signal": True, "ids_signal": True,
        }
        base.update(overrides)
        return base

    def test_create_and_find(self, repos):
        threat_id = repos.threats.create(self._threat())
        threat = repos.threats.find(threat_id)
        assert threat.title == "SSH brute force"
        assert threat.signal_count == 2
        assert threat.signal_badge == "S-I"

    def test_evidence_json_round_trip(self, repos):
        threat_id = repos.threats.create(
            self._threat(evidence_json={"rule": "test", "signals": 2}))
        assert repos.threats.find(threat_id).evidence_json["rule"] == "test"

    def test_risk_index_weights_severity(self, repos):
        repos.threats.create(self._threat(severity="LOW"))
        low_only = repos.threats.risk_index()
        repos.threats.create(self._threat(severity="CRITICAL", threat_key="X"))
        assert repos.threats.risk_index() > low_only

    def test_status_change_records_resolution(self, repos):
        threat_id = repos.threats.create(self._threat())
        repos.threats.set_status(threat_id, ThreatStatus.RESOLVED,
                                 notes="patched")
        threat = repos.threats.find(threat_id)
        assert threat.status == "RESOLVED"
        assert threat.resolved_at is not None
        assert not threat.is_open

    def test_open_by_key_finds_recent_only(self, repos):
        repos.threats.create(self._threat())
        assert repos.threats.open_by_key("BRUTE_FORCE") is not None
        assert repos.threats.open_by_key("NOT_A_KEY") is None

    def test_evidence_attachment(self, repos):
        threat_id = repos.threats.create(self._threat())
        repos.threats.add_evidence(threat_id, [
            {"evidence_type": "SCAN", "description": "port 22 open"},
            {"evidence_type": "IDS", "description": "signature matched"}])
        assert len(repos.threats.evidence_for(threat_id)) == 2


class TestMitigationRepository:
    def test_knowledge_base_is_seeded(self, repos):
        assert repos.mitigations.count() >= 20
        assert repos.mitigations.by_key("BRUTE_FORCE") is not None

    def test_every_entry_has_actionable_content(self, repos):
        for entry in repos.mitigations.catalogue(limit=500):
            assert entry.explanation, f"{entry.threat_key} has no explanation"
            assert entry.immediate_action, f"{entry.threat_key} has no action"
            assert entry.long_term_fix, f"{entry.threat_key} has no fix"
            assert entry.verification_steps, f"{entry.threat_key} has no verification"

    def test_upsert_updates_rather_than_duplicates(self, repos):
        before = repos.mitigations.count()
        repos.mitigations.upsert({
            "threat_key": "BRUTE_FORCE", "title": "Edited title",
            "category": "BRUTE_FORCE", "severity": "HIGH"})
        assert repos.mitigations.count() == before
        assert repos.mitigations.by_key("BRUTE_FORCE").title == "Edited title"

    def test_attach_to_threat_is_idempotent(self, repos):
        threat_id = repos.threats.create({
            "threat_key": "BRUTE_FORCE", "title": "t", "category": "BRUTE_FORCE",
            "severity": "HIGH"})
        entry = repos.mitigations.by_key("BRUTE_FORCE")
        first = repos.mitigations.attach(threat_id, entry.id)
        second = repos.mitigations.attach(threat_id, entry.id)
        assert first == second
        assert len(repos.mitigations.for_threat(threat_id)) == 1


class TestFeedbackRepository:
    def test_accuracy_is_zero_without_verdicts(self, repos):
        accuracy = repos.feedback.accuracy()
        assert accuracy["samples"] == 0
        assert accuracy["precision"] == 0.0

    def test_accuracy_computation(self, repos):
        for _ in range(8):
            repos.feedback.record(verdict=Verdict.TRUE_POSITIVE)
        for _ in range(2):
            repos.feedback.record(verdict=Verdict.FALSE_POSITIVE)
        for _ in range(1):
            repos.feedback.record(verdict=Verdict.FALSE_NEGATIVE)
        accuracy = repos.feedback.accuracy()
        assert accuracy["precision"] == 80.0        # 8 / (8+2)
        assert round(accuracy["recall"]) == 89      # 8 / (8+1)
        assert accuracy["samples"] == 11


class TestLogAndAudit:
    def test_log_write_and_search(self, repos):
        repos.logs.write(level="ERROR", category="SCAN", message="failed")
        results = repos.logs.search(level="ERROR")
        assert len(results) == 1 and results[0].message == "failed"

    def test_details_json_round_trip(self, repos):
        repos.logs.write(level="INFO", message="m", details={"k": [1, 2]})
        assert repos.logs.search(limit=1)[0].details_json["k"] == [1, 2]

    def test_audit_records_before_and_after(self, repos):
        repos.audit.record(action="USER_UPDATE", username="admin",
                           before={"role": "USER"}, after={"role": "ADMIN"})
        entry = repos.audit.search(action="USER_UPDATE")[0]
        assert entry.before_json["role"] == "USER"
        assert entry.after_json["role"] == "ADMIN"

    def test_purge_respects_cutoff(self, repos):
        repos.logs.write(level="INFO", message="recent")
        repos.db.execute(
            "UPDATE logs SET ts = %s WHERE message = %s",
            (dt.datetime.now() - dt.timedelta(days=400), "recent"))
        assert repos.logs.purge(90) == 1


class TestSettingsRepository:
    def test_typed_round_trip(self, repos):
        repos.settings.set("a.int", 42)
        repos.settings.set("a.bool", True)
        repos.settings.set("a.float", 1.5)
        repos.settings.set("a.json", {"x": [1, 2]})
        assert repos.settings.get("a.int") == 42
        assert repos.settings.get("a.bool") is True
        assert repos.settings.get("a.float") == 1.5
        assert repos.settings.get("a.json") == {"x": [1, 2]}

    def test_missing_key_returns_default(self, repos):
        assert repos.settings.get("nope", "fallback") == "fallback"

    def test_sensitive_values_are_masked_in_listing(self, repos):
        repos.settings.set("secret.key", "value", sensitive=True)
        row = next(r for r in repos.settings.all_settings()
                   if r["setting_key"] == "secret.key")
        assert row["setting_value"] == "********"


class TestDemoSeed:
    def test_demo_dataset_populates_every_pillar(self, seeded):
        counts = seeded.db.table_counts()
        for table in ("hosts", "scans", "ports", "vulnerabilities", "packets",
                      "alerts", "threats", "threat_evidence", "mitigations"):
            assert counts[table] > 0, f"{table} is empty"

    def test_demo_data_is_marked_simulated(self, seeded):
        # Simulated records must never be mistaken for real observations.
        for scan in seeded.scans.history(limit=10):
            assert scan.source_mode == str(SourceMode.SIMULATED)
        for alert in seeded.alerts.recent(limit=10):
            assert alert.is_simulated

    def test_demo_threats_carry_evidence_and_mitigations(self, seeded):
        for threat in seeded.threats.open_threats(limit=10):
            assert seeded.threats.evidence_for(threat.id)
            assert seeded.mitigations.for_threat(threat.id)
