"""Authentication, access control, dashboard, reporting and the platform."""
from __future__ import annotations

import datetime as dt
import os
import sqlite3
import threading
import time
from pathlib import Path

import pytest

from aethra.core.constants import Permission, Role, Severity, ThreatStatus, Verdict
from aethra.core.exceptions import (
    AccountDisabled,
    AccountLocked,
    AethraError,
    InvalidCredentials,
    PermissionDenied,
    ValidationError,
    WeakPassword,
)


# =========================================================================== #
# Authentication
# =========================================================================== #
class TestAuthentication:
    def test_successful_login(self, platform):
        context = platform.auth.login("admin", "Admin@123")
        assert context.username == "admin"
        assert context.is_admin
        assert platform.auth.is_authenticated

    def test_wrong_password_rejected(self, platform):
        with pytest.raises(InvalidCredentials):
            platform.auth.login("admin", "wrong-password")

    def test_unknown_user_gives_the_same_message_as_wrong_password(self, platform):
        """The login form must not be an account-enumeration oracle."""
        with pytest.raises(InvalidCredentials) as unknown:
            platform.auth.login("no-such-user", "whatever")
        with pytest.raises(InvalidCredentials) as wrong:
            platform.auth.login("admin", "whatever")
        assert unknown.value.message == wrong.value.message

    def test_lockout_after_repeated_failures(self, platform):
        for _ in range(platform.cfg.security.max_failed_logins):
            with pytest.raises((InvalidCredentials, AccountLocked)):
                platform.auth.login("analyst", "wrong")
        with pytest.raises(AccountLocked):
            platform.auth.login("analyst", "Analyst@123")

    def test_successful_login_resets_the_failure_counter(self, platform):
        for _ in range(2):
            with pytest.raises(InvalidCredentials):
                platform.auth.login("analyst", "wrong")
        platform.auth.login("analyst", "Analyst@123")
        assert platform.repos.users.by_username("analyst").failed_attempts == 0

    def test_disabled_account_refused(self, platform):
        user = platform.repos.users.by_username("analyst")
        platform.repos.users.set_active(user.id, False)
        with pytest.raises(AccountDisabled):
            platform.auth.login("analyst", "Analyst@123")

    def test_login_is_audited(self, platform):
        platform.auth.login("admin", "Admin@123")
        assert platform.repos.audit.search(action="LOGIN")

    def test_failed_login_is_audited(self, platform):
        with pytest.raises(InvalidCredentials):
            platform.auth.login("admin", "wrong")
        entries = platform.repos.audit.search(action="LOGIN_FAILED")
        assert entries and entries[0].result == "FAILURE"

    def test_logout_closes_the_session(self, platform):
        context = platform.auth.login("admin", "Admin@123")
        token = context.session.token
        platform.auth.logout()
        assert not platform.auth.is_authenticated
        assert platform.repos.sessions.by_token(token) is None

    def test_expired_session_is_detected(self, platform):
        context = platform.auth.login("admin", "Admin@123")
        platform.repos.sessions.update_row(
            context.session.id,
            {"expires_at": dt.datetime.now() - dt.timedelta(minutes=1)})
        assert platform.auth.touch() is False
        assert not platform.auth.is_authenticated


class TestPasswordManagement:
    def test_change_password_requires_the_current_one(self, platform, admin):
        with pytest.raises(InvalidCredentials):
            platform.auth.change_password("wrong", "NewStr0ng!Pass", "NewStr0ng!Pass")

    def test_change_password_enforces_the_policy(self, platform, admin):
        with pytest.raises(WeakPassword):
            platform.auth.change_password("Admin@123", "weak", "weak")

    def test_change_password_rejects_reuse(self, platform, admin):
        with pytest.raises(WeakPassword):
            platform.auth.change_password("Admin@123", "Admin@123", "Admin@123")

    def test_change_password_rejects_mismatch(self, platform, admin):
        with pytest.raises(ValidationError):
            platform.auth.change_password("Admin@123", "NewStr0ng!Pass", "Different1!")

    def test_successful_change_allows_the_new_password(self, platform, admin):
        platform.auth.change_password("Admin@123", "Rotat3d!Secret", "Rotat3d!Secret")
        platform.auth.logout()
        assert platform.auth.login("admin", "Rotat3d!Secret") is not None


class TestAccessControl:
    def test_analyst_cannot_manage_users(self, platform):
        platform.auth.login("analyst", "Analyst@123")
        with pytest.raises(PermissionDenied):
            platform.auth.list_users()

    def test_analyst_cannot_change_settings(self, platform):
        platform.auth.login("analyst", "Analyst@123")
        with pytest.raises(PermissionDenied):
            platform.settings.set("x", 1)

    def test_analyst_cannot_purge_logs(self, platform):
        platform.auth.login("analyst", "Analyst@123")
        with pytest.raises(PermissionDenied):
            platform.logs.purge(30)

    def test_analyst_cannot_back_up_the_database(self, platform):
        platform.auth.login("analyst", "Analyst@123")
        with pytest.raises(PermissionDenied):
            platform.backups.backup()

    def test_analyst_can_do_operational_work(self, platform):
        platform.auth.login("analyst", "Analyst@123")
        assert platform.scans.history() is not None
        assert platform.detection.recent() is not None
        assert platform.threats.open_threats() is not None

    def test_unauthenticated_calls_are_refused(self, platform):
        with pytest.raises(PermissionDenied):
            platform.auth.require(Permission.SCAN_RUN)


class TestUserAdministration:
    def test_create_user(self, platform, admin):
        user = platform.auth.create_user(
            username="student1", password="L4bStud3nt!x", role=Role.USER,
            full_name="Student One")
        assert user.username == "student1" and not user.is_admin
        assert user.must_change_password

    def test_create_user_enforces_the_password_policy(self, platform, admin):
        with pytest.raises(WeakPassword):
            platform.auth.create_user(username="weakling", password="abc",
                                      role=Role.USER)

    def test_create_user_validates_the_username(self, platform, admin):
        with pytest.raises(ValidationError):
            platform.auth.create_user(username="!!", password="L4bStud3nt!x",
                                      role=Role.USER)

    def test_cannot_remove_the_last_administrator(self, platform, admin):
        """Locking everyone out of user management is unrecoverable in-app."""
        user = platform.repos.users.by_username("admin")
        with pytest.raises(ValidationError):
            platform.auth.update_user(user.id, role=Role.USER)

    def test_can_demote_an_admin_when_another_exists(self, platform, admin):
        second = platform.auth.create_user(
            username="admin2", password="An0ther!Admin", role=Role.ADMIN)
        updated = platform.auth.update_user(second.id, role=Role.USER)
        assert not updated.is_admin

    def test_cannot_delete_your_own_account(self, platform, admin):
        with pytest.raises(ValidationError):
            platform.auth.delete_user(admin.user_id)

    def test_deactivation_preserves_history(self, platform, admin):
        user = platform.auth.create_user(username="temp1",
                                         password="T3mpUser!x", role=Role.USER)
        platform.auth.delete_user(user.id)
        assert platform.repos.users.find(user.id) is not None
        assert not platform.repos.users.find(user.id).is_active

    def test_user_changes_are_audited(self, platform, admin):
        user = platform.auth.create_user(username="audited",
                                         password="Aud1ted!Pass", role=Role.USER)
        platform.auth.update_user(user.id, full_name="Renamed")
        assert platform.repos.audit.search(action="USER_CREATE")
        assert platform.repos.audit.search(action="USER_UPDATE")


# =========================================================================== #
# Operational services
# =========================================================================== #
class TestScanService:
    def test_scan_requires_permission(self, platform):
        with pytest.raises(PermissionDenied):
            platform.scans.start("10.0.0.0/30")

    def test_scan_start_and_history(self, platform, admin):
        scan_id = platform.scans.start("10.50.0.0/30", profile="quick")
        assert scan_id
        deadline = time.time() + 25
        while platform.scan_engine.is_running and time.time() < deadline:
            time.sleep(0.2)
        scan = platform.scans.details(scan_id)
        assert scan.status in ("COMPLETED", "CANCELLED")
        assert platform.scans.history()

    def test_scan_is_audited(self, platform, admin):
        platform.scans.start("10.50.0.0/30", profile="quick")
        platform.scans.cancel()
        assert platform.repos.audit.search(action="SCAN_START")

    def test_comparing_a_scan_with_itself_is_refused(self, platform, admin):
        with pytest.raises(ValidationError):
            platform.scans.compare(1, 1)


class TestMonitorService:
    def test_capture_requires_permission(self, platform):
        with pytest.raises(PermissionDenied):
            platform.monitor.start()

    def test_capture_lifecycle(self, platform, admin):
        assert platform.monitor.start(persist=False)
        time.sleep(1.2)
        stats = platform.monitor.statistics()
        assert stats["running"] and stats["simulated"]
        assert stats["packets"] > 0
        platform.monitor.stop()
        assert not platform.capture_engine.is_running

    def test_invalid_bpf_is_rejected(self, platform, admin):
        with pytest.raises(ValidationError):
            platform.monitor.start(bpf_filter="(tcp and port 80")

    def test_capture_is_audited(self, platform, admin):
        platform.monitor.start(persist=False)
        platform.monitor.stop()
        assert platform.repos.audit.search(action="CAPTURE_START")


class TestDetectionAndThreats:
    def _alert(self, platform):
        return platform.repos.alerts.add({
            "source": "SNORT", "signature": "Test brute force", "severity": "HIGH",
            "category": "BRUTE_FORCE", "src_ip": "203.0.113.5",
            "dst_ip": "10.0.0.1", "dst_port": 22, "ts": dt.datetime.now()})

    def test_acknowledge_records_the_operator(self, platform, admin):
        alert_id = self._alert(platform)
        platform.detection.acknowledge(alert_id)
        alert = platform.repos.alerts.find(alert_id)
        assert alert.status == "ACKNOWLEDGED"
        assert alert.acknowledged_by == admin.user_id

    def test_verdict_feeds_the_accuracy_metrics(self, platform, admin):
        alert_id = self._alert(platform)
        platform.detection.set_verdict(alert_id, Verdict.FALSE_POSITIVE,
                                       "benign scanner")
        accuracy = platform.repos.feedback.accuracy()
        assert accuracy["false_positive"] == 1
        assert accuracy["samples"] == 1

    def test_threat_status_change_is_audited(self, platform, admin):
        threat_id = platform.repos.threats.create({
            "threat_key": "BRUTE_FORCE", "title": "t", "category": "BRUTE_FORCE",
            "severity": "HIGH"})
        platform.threats.set_status(threat_id, ThreatStatus.RESOLVED, "patched")
        assert platform.repos.audit.search(action="THREAT_STATUS")
        assert platform.repos.threats.find(threat_id).status == "RESOLVED"

    def test_threat_detail_includes_evidence_and_mitigation(self, platform, admin):
        threat = platform.correlation_engine.evaluate_alert({
            "signature": "SSH brute force login attempt",
            "category": "BRUTE_FORCE", "severity": "HIGH",
            "src_ip": "203.0.113.5", "dst_ip": "10.0.0.1", "dst_port": 22,
            "ts": dt.datetime.now()})
        detail = platform.threats.detail(threat.id)
        assert detail["threat"].narrative
        assert detail["evidence"]
        assert detail["mitigations"]


class TestMitigationService:
    def test_catalogue_is_readable_by_any_operator(self, platform):
        platform.auth.login("analyst", "Analyst@123")
        assert platform.mitigations.catalogue()

    def test_editing_requires_admin(self, platform):
        platform.auth.login("analyst", "Analyst@123")
        with pytest.raises(PermissionDenied):
            platform.mitigations.save({"threat_key": "X", "title": "Y"})

    def test_admin_can_add_a_custom_entry(self, platform, admin):
        entry_id = platform.mitigations.save({
            "threat_key": "CUSTOM_MQTT", "title": "MQTT exposed",
            "category": "POLICY_VIOLATION", "severity": "HIGH",
            "explanation": "Broker reachable", "immediate_action": "Firewall it"})
        assert entry_id
        assert platform.repos.mitigations.by_key("CUSTOM_MQTT") is not None

    def test_builtin_entries_cannot_be_deleted(self, platform, admin):
        entry = platform.repos.mitigations.by_key("BRUTE_FORCE")
        with pytest.raises(ValidationError):
            platform.mitigations.delete(entry.id)

    def test_custom_entries_can_be_deleted(self, platform, admin):
        entry_id = platform.mitigations.save({
            "threat_key": "CUSTOM_TEMP", "title": "Temp",
            "category": "UNKNOWN", "severity": "LOW"})
        assert platform.mitigations.delete(entry_id)


# =========================================================================== #
# Dashboard and reporting
# =========================================================================== #
class TestGeneratedDataIsDistinguishable:
    """An operator must be able to tell invented data from their own network.

    The warning banner once said "Simulation mode: Database (SQLite
    fallback), Intrusion Detection ... this data was generated by AETHRA-SEC",
    which reads as "everything here is fake". SQLite is a real database
    holding real observations, and the sentence said nothing about the demo
    dataset -- the one source of generated data most likely to be mistaken for
    the operator's own network.
    """

    def test_sqlite_is_not_reported_as_simulated_data(self, platform, admin):
        snapshot = platform.dashboard.snapshot()
        for name in snapshot.simulated_subsystems:
            assert "sqlite" not in name.lower() and "database" not in name.lower(), (
                f"{name!r} is a storage backend, not a source of invented data; "
                f"listing it here tells operators their real rows are fake")

    def test_sqlite_fallback_is_still_reported_separately(self, platform, admin):
        # Not hidden -- just not called simulated data.
        snapshot = platform.dashboard.snapshot()
        assert hasattr(snapshot, "sqlite_fallback")
        assert snapshot.sqlite_fallback == (platform.db.dialect == "sqlite")

    def test_seeded_demo_records_are_counted(self, platform, admin):
        from aethra.database.bootstrap import seed_demo_data

        assert platform.dashboard.snapshot().demo_rows == 0, \
            "a freshly bootstrapped platform has no generated records"

        seed_demo_data(platform.repos, quiet=True)
        seeded = platform.dashboard.snapshot().demo_rows
        assert seeded > 0, (
            "the demo dataset was not counted, so the banner cannot warn that "
            "the visible numbers describe an invented network")

    def test_demo_count_reads_tables_that_carry_the_marker(self, platform, admin):
        """`packets` has no source_mode; a packet inherits its capture's.

        The first version of this counter queried packets.source_mode, which
        does not exist. The error was swallowed and it reported zero for
        every database -- a silent all-clear, which is worse than no check.
        """
        from aethra.database import schema

        marked = {t.name for t in schema.TABLES
                  if any(c.name == "source_mode" for c in t.columns)}
        assert "capture_sessions" in marked and "scans" in marked
        assert "packets" not in marked


class TestHealthMonitorSurvivesFailure:
    def test_a_failing_probe_does_not_stop_the_monitor(self, platform, admin):
        """The component that reports a broken environment must not die in one.

        With simulated mode disallowed and a tool missing, building the
        adapter raises. That escaped through availability() into the health
        cycle and put the service into ERROR every tick -- so the environment
        that most needed reporting was the one that silenced the reporter.
        """
        health = platform.health
        original = health.sample
        health.sample = lambda: (_ for _ in ()).throw(RuntimeError("probe blew up"))
        try:
            health.run_cycle()          # must not raise
        finally:
            health.sample = original

        assert health.last_sample is not None
        checks = health.last_sample.get("checks", [])
        assert any(not c.get("ok") for c in checks), \
            "the failure should be reported as a failed check, not swallowed"

    def test_availability_reports_a_missing_tool_instead_of_raising(
            self, platform, admin):
        platform.cfg.security.allow_simulated_mode = False
        try:
            for engine in (platform.scan_engine, platform.capture_engine):
                engine._adapter = None
                engine._source = None
                info = engine.availability()      # must not raise
                assert "mode" in info
        finally:
            platform.cfg.security.allow_simulated_mode = True


class TestDashboard:
    def test_snapshot_on_an_empty_platform(self, platform, admin):
        snapshot = platform.dashboard.snapshot()
        assert snapshot.threat_level is not None
        assert snapshot.open_threats == 0
        assert len(snapshot.cards()) == 6

    def test_snapshot_reflects_seeded_data(self, platform, admin):
        from aethra.database.bootstrap import seed_demo_data

        seed_demo_data(platform.repos, quiet=True)
        snapshot = platform.dashboard.snapshot()
        assert snapshot.open_threats > 0
        assert snapshot.total_hosts > 0
        assert snapshot.open_vulnerabilities > 0
        assert snapshot.alert_severity

    def test_snapshot_reports_simulated_subsystems(self, platform, admin):
        snapshot = platform.dashboard.snapshot()
        assert snapshot.simulated_subsystems

    def test_accuracy_is_reported_as_unmeasurable_without_verdicts(self, platform,
                                                                   admin):
        """The platform must not grade its own homework."""
        metrics = platform.dashboard.performance_metrics(hours=24)
        assert metrics["detection"]["has_ground_truth"] is False
        assert "No analyst verdicts" in metrics["detection"]["note"]

    def test_accuracy_appears_once_verdicts_exist(self, platform, admin):
        platform.repos.feedback.record(verdict=Verdict.TRUE_POSITIVE)
        metrics = platform.dashboard.performance_metrics(hours=24)
        assert metrics["detection"]["has_ground_truth"] is True
        assert metrics["detection"]["precision"] == 100.0

    def test_status_sample_is_persisted(self, platform, admin):
        platform.dashboard.record_status()
        assert platform.repos.status.latest() is not None


class TestReporting:
    @pytest.fixture(autouse=True)
    def _seed(self, platform, admin):
        from aethra.database.bootstrap import seed_demo_data

        seed_demo_data(platform.repos, quiet=True)

    @pytest.mark.parametrize("fmt", ["PDF", "XLSX", "CSV"])
    def test_full_report_in_every_format(self, platform, fmt):
        report = platform.reports.generate("FULL", fmt, days=7)
        assert os.path.isfile(report.file_path)
        assert report.size_bytes > 0
        assert report.checksum

    @pytest.mark.parametrize("report_type",
                             ["FULL", "EXECUTIVE", "THREAT", "TRAFFIC"])
    def test_every_report_type(self, platform, report_type):
        report = platform.reports.generate(report_type, "PDF", days=7)
        assert os.path.isfile(report.file_path)

    def test_scan_report_needs_a_scan(self, platform):
        with pytest.raises(ValidationError):
            platform.reports.generate("SCAN", "PDF")

    def test_scan_report_with_a_scan(self, platform):
        scan = platform.repos.scans.latest()
        report = platform.reports.generate("SCAN", "PDF", scan_id=scan.id)
        assert os.path.isfile(report.file_path)

    def test_unknown_type_is_rejected(self, platform):
        with pytest.raises(ValidationError):
            platform.reports.generate("NONSENSE", "PDF")

    def test_report_is_recorded_and_audited(self, platform):
        platform.reports.generate("EXECUTIVE", "PDF", days=1)
        assert platform.reports.history()
        assert platform.repos.audit.search(action="REPORT_GENERATE")

    def test_delete_removes_record_and_file(self, platform):
        report = platform.reports.generate("EXECUTIVE", "CSV", days=1)
        path = report.file_path
        platform.reports.delete(report.id)
        assert not os.path.isfile(path)
        assert platform.repos.reports.find(report.id) is None


# =========================================================================== #
# Maintenance and platform
# =========================================================================== #
class TestBackup:
    def test_backup_creates_a_verifiable_file(self, platform, admin):
        result = platform.backups.backup()
        assert os.path.isfile(result["path"])
        assert result["size"] > 0 and result["checksum"]

    def test_backup_is_listed_and_audited(self, platform, admin):
        platform.backups.backup()
        assert platform.backups.list_backups()
        assert platform.repos.audit.search(action="DATABASE_BACKUP")

    def test_delete_outside_backup_directory_is_refused(self, platform, admin):
        with pytest.raises(ValidationError):
            platform.backups.delete_backup("/etc/passwd")


class TestRestoreDoesNotCorruptTheDatabase:
    """A SQLite store in WAL mode is three files on disk.

    Restoring used to overwrite only the main one while the service threads
    still held connections, which left the previous ``-wal`` and ``-shm`` in
    place. The next connection then either replayed the old log over the
    restored file -- silently undoing the restore -- or failed outright with
    "database disk image is malformed".
    """

    @staticmethod
    def _sidecars(cfg):
        base = cfg.database.sqlite_path
        return [p for p in (base + "-wal", base + "-shm", base + "-journal")
                if os.path.exists(p)]

    def test_the_swap_leaves_no_stale_wal_behind(self, platform, admin, config):
        """The swap itself must clear the sidecars.

        ``restore`` writes a log entry once it is done, which legitimately
        creates a fresh WAL again -- so the invariant is checked against the
        file swap rather than the whole call.
        """
        backup = platform.backups.backup()
        # A live connection on another thread keeps the WAL on disk, which is
        # exactly the state the app is in when an operator clicks Restore.
        holder = sqlite3.connect(config.database.sqlite_path)
        holder.execute("PRAGMA journal_mode = WAL")
        holder.execute("CREATE TABLE scratch (v TEXT)")
        holder.execute("INSERT INTO scratch VALUES ('x')")
        holder.commit()
        try:
            assert self._sidecars(config) != []      # the state that used to corrupt
            platform.backups._restore_sqlite(Path(backup["path"]))
            assert self._sidecars(config) == []
        finally:
            holder.close()

    def test_a_second_backup_never_overwrites_the_first(self, platform, admin):
        """Two backups inside one second used to collide on the timestamp."""
        first = platform.backups.backup()
        second = platform.backups.backup()
        assert first["path"] != second["path"]
        assert os.path.isfile(first["path"]) and os.path.isfile(second["path"])

    def test_restored_database_is_readable_and_intact(self, platform, admin, config):
        backup = platform.backups.backup()
        holder = sqlite3.connect(config.database.sqlite_path)
        holder.execute("PRAGMA journal_mode = WAL")
        holder.execute("CREATE TABLE scratch (v TEXT)")
        holder.commit()
        try:
            platform.backups.restore(backup["path"])
        finally:
            holder.close()
        assert platform.repos.db.integrity_check() == "ok"
        # The point of a restore: the platform keeps working afterwards.
        assert platform.repos.db.ping()
        assert platform.repos.users.by_username("admin") is not None

    def test_restore_actually_replaces_the_data(self, platform, admin, config):
        """The stale WAL used to replay over the restored file, reverting it."""
        backup = platform.backups.backup()
        platform.repos.logs.write(level="INFO", category="SYSTEM",
                                  source="test", message="written after backup")
        holder = sqlite3.connect(config.database.sqlite_path)
        holder.execute("PRAGMA journal_mode = WAL")
        holder.execute("SELECT COUNT(*) FROM logs").fetchone()
        try:
            platform.backups.restore(backup["path"])
        finally:
            holder.close()
        after = platform.repos.logs.search(text="written after backup")
        assert after == [] or all("written after backup" not in e.message for e in after)

    def test_a_corrupt_backup_is_refused_before_live_data_is_touched(
            self, platform, admin, config, tmp_path):
        junk = tmp_path / "backups" / "aethra_backup_junk.sqlite3"
        junk.parent.mkdir(parents=True, exist_ok=True)
        junk.write_bytes(b"this is not a database" * 100)
        with pytest.raises((ValidationError, AethraError)):
            platform.backups.restore(str(junk))
        # The live database must be exactly as it was.
        assert platform.repos.db.integrity_check() == "ok"
        assert platform.repos.db.ping()
        assert platform.repos.users.by_username("admin") is not None

    def test_backup_verifies_what_it_wrote(self, platform, admin):
        result = platform.backups.backup()
        assert platform.repos.db.integrity_check(result["path"]) == "ok"

    def test_close_all_closes_other_threads_connections(self, db):
        opened = []

        def worker():
            db.query("SELECT 1 AS ok")
            opened.append(threading.get_ident())

        threads = [threading.Thread(target=worker) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        # Four worker connections plus whatever this thread opened.
        assert db.close_all() >= 4
        # Everything still works: each thread reconnects on next use.
        assert db.ping()

    def test_maintenance_blocks_other_threads_from_reconnecting(self, db):
        db.query("SELECT 1 AS ok")
        entered = threading.Event()
        got_connection = threading.Event()

        def worker():
            entered.wait(timeout=5)
            db.query("SELECT 1 AS ok")
            got_connection.set()

        thread = threading.Thread(target=worker, daemon=True)
        thread.start()
        with db.maintenance():
            entered.set()
            # The worker must not be able to open the file while it is moving.
            assert not got_connection.wait(timeout=0.75)
        thread.join(timeout=5)
        assert got_connection.is_set()


class TestHealth:
    def test_sample_has_the_expected_shape(self, platform):
        sample = platform.health.sample()
        for key in ("cpu_percent", "memory_percent", "disk_percent", "database"):
            assert key in sample

    def test_diagnostics_cover_every_dependency(self, platform):
        checks = {row["check"] for row in platform.health.diagnostics()}
        assert "Database connection" in checks
        assert any("Nmap" in c for c in checks)
        assert any("Wireshark" in c or "tshark" in c for c in checks)
        assert any("Snort" in c for c in checks)

    def test_retention_removes_expired_rows(self, platform):
        platform.repos.logs.write(level="INFO", message="ancient")
        platform.repos.db.execute(
            "UPDATE logs SET ts = %s WHERE message = %s",
            (dt.datetime.now() - dt.timedelta(days=500), "ancient"))
        removed = platform.health.run_retention()
        assert removed.get("logs", 0) >= 1


class TestPlatform:
    def test_builds_every_subsystem(self, platform):
        for attribute in ("auth", "dashboard", "scans", "monitor", "detection",
                          "threats", "mitigations", "reports", "logs",
                          "settings", "backups", "health"):
            assert getattr(platform, attribute) is not None

    def test_reports_simulated_subsystems(self, platform):
        simulated = platform.simulated_subsystems()
        assert any("Nmap" in s for s in simulated)
        assert any("PyShark" in s for s in simulated)
        assert any("Snort" in s for s in simulated)

    def test_integration_status(self, platform):
        status = platform.integration_status()
        for key in ("nmap", "pyshark", "snort", "database"):
            assert key in status

    def test_background_services_start_and_stop(self, platform, admin):
        results = platform.start_background_services(capture=False,
                                                     user_id=admin.user_id)
        assert results.get("correlation") and results.get("health")
        time.sleep(0.4)
        platform.shutdown()
        assert not platform.started

    def test_capture_feeds_the_detectors(self, platform, admin):
        """The heuristics must see the same packets the monitor does."""
        platform.start_background_services(capture=True, user_id=admin.user_id)
        time.sleep(2.0)
        assert platform.capture_engine.analyzer.total_packets > 0
        platform.stop_monitoring()

    def test_shutdown_is_idempotent(self, platform):
        platform.shutdown()
        platform.shutdown()      # must not raise


class TestConsoleStartsWhenAToolIsMissing:
    """Real-data-only mode must not lock the operator out.

    With simulation switched off and Nmap absent, the console has to start and
    say so. It used to raise ToolUnavailable while the login window was being
    drawn, so the only way to reach Settings or Diagnostics was to edit the
    config file by hand.
    """

    @pytest.fixture
    def strict(self, platform, config, monkeypatch):
        from aethra.engines.scanning import nmap_adapter

        monkeypatch.setattr(nmap_adapter, "find_nmap", lambda path="": "")
        config.integrations.nmap_mode = "auto"
        config.security.allow_simulated_mode = False
        platform.scan_engine._adapter = None       # force a rebuild
        return platform

    def test_simulated_subsystems_does_not_raise(self, strict):
        assert isinstance(strict.simulated_subsystems(), list)

    def test_the_missing_tool_is_not_listed_as_simulated(self, strict):
        assert "Vulnerability Assessment (Nmap)" not in strict.simulated_subsystems()

    def test_the_missing_tool_is_listed_as_unavailable_with_a_reason(self, strict):
        rows = strict.unavailable_subsystems()
        entry = next(r for r in rows if r["subsystem"].startswith("Vulnerability"))
        assert entry["reason"]

    def test_summary_still_renders(self, strict):
        summary = strict.summary()
        assert "simulated" in summary and "unavailable" in summary

    def test_integration_status_still_renders(self, strict):
        assert strict.integration_status()["nmap"]["mode"] == "UNAVAILABLE"

    def test_nothing_is_unavailable_when_the_tools_resolve(self, platform):
        assert platform.unavailable_subsystems() == []


class TestSignOutReturnsToSignIn:
    """Signing out hands control back to the sign-in screen.

    The console used to end the process on sign-out, so switching accounts
    meant relaunching from the file manager. The launcher now loops, which
    puts two new requirements on the platform: it has to survive a session
    ending, and each session has to clean up after itself.
    """

    def test_the_platform_survives_a_sign_out(self, platform, admin):
        platform.stop_monitoring()
        platform.auth.logout(reason="LOGOUT")
        assert not platform.auth.is_authenticated
        # The shared machinery is still up for the next sign-in.
        assert platform.repos.db.ping()
        assert platform.simulated_subsystems() is not None

    def test_a_different_account_can_sign_in_afterwards(self, platform, admin):
        platform.auth.logout(reason="LOGOUT")
        context = platform.auth.login("analyst", "Analyst@123")
        assert context.username == "analyst"
        assert platform.auth.is_authenticated

    def test_repeated_sign_in_and_out_keeps_working(self, platform):
        for username, password in (("admin", "Admin@123"),
                                   ("analyst", "Analyst@123"),
                                   ("admin", "Admin@123")):
            assert platform.auth.login(username, password).username == username
            platform.stop_monitoring()
            platform.auth.logout(reason="LOGOUT")
        assert not platform.auth.is_authenticated

    def test_each_session_releases_its_event_queue(self, platform):
        """A queue left subscribed fills up and starts dropping events."""
        before = platform.bus.stats()["queues"]
        for _ in range(3):
            queue = platform.bus.queue_for("test.topic", name="ui")
            platform.bus.release(queue)
        assert platform.bus.stats()["queues"] == before

    def test_an_unreleased_queue_would_accumulate(self, platform):
        """Guards the assertion above: releasing is what keeps the count flat."""
        before = platform.bus.stats()["queues"]
        for _ in range(3):
            platform.bus.queue_for("test.topic", name="ui")
        assert platform.bus.stats()["queues"] == before + 3

    def test_background_services_restart_cleanly_for_a_second_session(self, platform, admin):
        platform.start_background_services(capture=False, user_id=1)
        platform.stop_monitoring()
        # Second sign-in: already-running services must not refuse or raise.
        platform.start_background_services(capture=False, user_id=1)
        states = {s["name"]: s["state"] for s in platform.service_statuses()}
        assert states.get("correlation") == "RUNNING"
        platform.stop_monitoring()
