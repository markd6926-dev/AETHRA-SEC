"""Core infrastructure: config, event bus, constants, utilities."""
from __future__ import annotations

import threading
import time

import pytest

from aethra.core.config import AppConfig
from aethra.core.constants import (
    AttackCategory,
    Permission,
    ROLE_PERMISSIONS,
    Role,
    Severity,
    ThreatLevel,
)
from aethra.core.event_bus import Event, EventBus
from aethra.core.service import BackgroundService, ServiceRegistry
from aethra.utils import crypto, netutils, validators
from aethra.utils.concurrency import Counter, RateLimiter, SlidingWindow, Throttle
from aethra.utils.formatters import (
    human_bytes,
    human_count,
    human_duration,
    load_json,
    to_datetime,
)


# --------------------------------------------------------------------------- #
# Constants
# --------------------------------------------------------------------------- #
class TestSeverity:
    def test_ordering_by_score(self):
        assert Severity.CRITICAL.score > Severity.HIGH.score
        assert Severity.HIGH.score > Severity.MEDIUM.score
        assert Severity.MEDIUM.score > Severity.LOW.score
        assert Severity.LOW.score > Severity.INFO.score

    @pytest.mark.parametrize("score,expected", [
        (100, Severity.CRITICAL), (85, Severity.CRITICAL),
        (84, Severity.HIGH), (65, Severity.HIGH),
        (64, Severity.MEDIUM), (40, Severity.MEDIUM),
        (39, Severity.LOW), (15, Severity.LOW),
        (14, Severity.INFO), (0, Severity.INFO),
    ])
    def test_from_score(self, score, expected):
        assert Severity.from_score(score) is expected

    @pytest.mark.parametrize("value,expected", [
        ("critical", Severity.CRITICAL), ("HIGH", Severity.HIGH),
        ("warning", Severity.MEDIUM), ("1", Severity.CRITICAL),
        ("3", Severity.MEDIUM), (None, Severity.INFO),
        ("nonsense", Severity.INFO), (Severity.LOW, Severity.LOW),
        (90, Severity.CRITICAL),
    ])
    def test_coerce_never_raises(self, value, expected):
        assert Severity.coerce(value) is expected


class TestThreatLevel:
    def test_from_score(self):
        assert ThreatLevel.from_score(95) is ThreatLevel.RED
        assert ThreatLevel.from_score(70) is ThreatLevel.ORANGE
        assert ThreatLevel.from_score(40) is ThreatLevel.YELLOW
        assert ThreatLevel.from_score(20) is ThreatLevel.BLUE
        assert ThreatLevel.from_score(0) is ThreatLevel.GREEN

    def test_labels_are_distinct(self):
        labels = {level.label for level in ThreatLevel}
        assert len(labels) == len(ThreatLevel)


class TestRoles:
    def test_admin_has_every_permission(self):
        assert set(ROLE_PERMISSIONS[Role.ADMIN]) == set(Permission)

    def test_user_cannot_manage_users_or_settings(self):
        user_permissions = set(ROLE_PERMISSIONS[Role.USER])
        assert Permission.USER_MANAGE not in user_permissions
        assert Permission.SETTINGS_MANAGE not in user_permissions
        assert Permission.SYSTEM_MAINTAIN not in user_permissions
        assert Permission.LOG_DELETE not in user_permissions

    def test_user_can_do_operational_work(self):
        user_permissions = set(ROLE_PERMISSIONS[Role.USER])
        for permission in (Permission.SCAN_RUN, Permission.CAPTURE_START,
                           Permission.ALERT_VIEW, Permission.REPORT_GENERATE):
            assert permission in user_permissions


# --------------------------------------------------------------------------- #
# Configuration
# --------------------------------------------------------------------------- #
class TestConfig:
    def test_defaults_are_sane(self):
        cfg = AppConfig()
        assert cfg.database.driver == "auto"
        assert cfg.security.password_min_length >= 8
        assert cfg.security.max_failed_logins >= 3

    def test_environment_override_with_type_coercion(self, monkeypatch, tmp_path):
        monkeypatch.setenv("AETHRA_DATABASE_PORT", "3307")
        monkeypatch.setenv("AETHRA_DATABASE_DRIVER", "sqlite")
        monkeypatch.setenv("AETHRA_LOGGING_TO_CONSOLE", "false")
        monkeypatch.setenv("AETHRA_MONITORING_TRAFFIC_SPIKE_MULTIPLIER", "6.5")
        cfg = AppConfig.load(tmp_path / "missing.ini")
        assert cfg.database.port == 3307 and isinstance(cfg.database.port, int)
        assert cfg.database.driver == "sqlite"
        assert cfg.logging.to_console is False
        assert cfg.monitoring.traffic_spike_multiplier == 6.5

    def test_malformed_value_falls_back_to_default(self, monkeypatch, tmp_path):
        # A typo in the ini must not prevent the platform from starting.
        monkeypatch.setenv("AETHRA_DATABASE_PORT", "not-a-number")
        cfg = AppConfig.load(tmp_path / "missing.ini")
        assert cfg.database.port == 3306

    def test_round_trip_save_and_load(self, tmp_path):
        cfg = AppConfig()
        cfg.ui.theme = "light"
        cfg.monitoring.syn_flood_pps = 999
        path = cfg.save(tmp_path / "settings.ini")
        reloaded = AppConfig.load(path)
        assert reloaded.ui.theme == "light"
        assert reloaded.monitoring.syn_flood_pps == 999

    def test_password_is_masked_in_dict(self):
        cfg = AppConfig()
        cfg.database.password = "hunter2"
        assert cfg.to_dict()["database"]["password"] == "********"


# --------------------------------------------------------------------------- #
# Event bus
# --------------------------------------------------------------------------- #
class TestEventBus:
    def test_subscriber_receives_published_event(self):
        bus = EventBus()
        received = []
        bus.subscribe("test.topic", received.append)
        bus.publish("test.topic", {"value": 42})
        assert len(received) == 1
        assert received[0].get("value") == 42

    def test_wildcard_subscriber_sees_everything(self):
        bus = EventBus()
        received = []
        bus.subscribe("*", received.append)
        bus.publish("a", 1)
        bus.publish("b", 2)
        assert len(received) == 2

    def test_failing_subscriber_does_not_break_others(self):
        bus = EventBus()
        delivered = []

        def explode(_event):
            raise RuntimeError("subscriber is broken")

        bus.subscribe("topic", explode)
        bus.subscribe("topic", delivered.append)
        bus.publish("topic", "payload")     # must not raise
        assert len(delivered) == 1

    def test_queue_drains_matching_topics_only(self):
        bus = EventBus()
        queue = bus.queue_for("wanted")
        bus.publish("wanted", 1)
        bus.publish("ignored", 2)
        events = queue.drain()
        assert len(events) == 1 and events[0].topic == "wanted"

    def test_full_queue_drops_oldest_not_newest(self):
        # A slow consumer must never stall the publisher, and the freshest
        # data is what a monitoring console needs.
        bus = EventBus()
        queue = bus.queue_for("flood", maxsize=5)
        for index in range(20):
            bus.publish("flood", index)
        events = queue.drain()
        assert len(events) == 5
        assert events[-1].payload == 19
        assert queue.dropped > 0

    def test_publishing_is_thread_safe(self):
        bus = EventBus()
        queue = bus.queue_for("concurrent", maxsize=10_000)

        def publisher(start):
            for index in range(200):
                bus.publish("concurrent", start + index)

        threads = [threading.Thread(target=publisher, args=(i * 1000,))
                   for i in range(6)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        assert len(queue.drain(limit=10_000)) == 1200

    def test_last_returns_most_recent_per_topic(self):
        bus = EventBus()
        bus.publish("t", 1)
        bus.publish("t", 2)
        assert bus.last("t").payload == 2


# --------------------------------------------------------------------------- #
# Background services
# --------------------------------------------------------------------------- #
class _Counter(BackgroundService):
    interval = 0.01

    def __init__(self, bus=None, fail=False):
        super().__init__("counter", bus=bus)
        self.count = 0
        self.fail = fail

    def run_cycle(self):
        if self.fail:
            raise RuntimeError("cycle failure")
        self.count += 1


class TestBackgroundService:
    def test_start_run_stop(self):
        service = _Counter(EventBus())
        assert service.start() is True
        time.sleep(0.15)
        service.stop()
        assert service.count > 0
        assert str(service.state) == "STOPPED"

    def test_double_start_is_rejected(self):
        service = _Counter(EventBus())
        service.start()
        assert service.start() is False
        service.stop()

    def test_pause_suspends_work(self):
        service = _Counter(EventBus())
        service.start()
        time.sleep(0.05)
        service.pause()

        # Wait for the counter to settle rather than assuming a fixed margin is
        # enough for the in-flight cycle. On a loaded machine it sometimes was
        # not, and the sample below caught a cycle that had already been
        # allowed to finish -- a flaky failure that said nothing about pause.
        previous = -1
        for _ in range(100):
            time.sleep(0.01)
            if service.count == previous:
                break
            previous = service.count
        paused_at = service.count

        time.sleep(0.15)
        assert service.count == paused_at, "a paused service kept working"
        service.resume()
        for _ in range(100):
            if service.count > paused_at:
                break
            time.sleep(0.01)
        service.stop()
        assert service.count > paused_at, "a resumed service did not restart"

    def test_cycle_failure_sets_error_state_but_keeps_running(self):
        service = _Counter(EventBus(), fail=True)
        service.start()
        time.sleep(0.1)
        assert str(service.state) == "ERROR"
        assert service.errors > 0
        service.stop()

    def test_is_running_agrees_with_what_start_enforces(self):
        """The invariant behind a console lockout that shipped once.

        `start()` refuses when the thread is alive; `is_running` used to ask
        whether the state was RUNNING or PAUSED. A cycle that raises sets
        ERROR and leaves the loop alive, so the two disagreed precisely when
        something was wrong: the traffic view read `is_running`, drew
        "Stopped" and a Start button, and pressing it raised "Capture is
        already running" -- with no Stop button drawn, and no way out.
        """
        service = _Counter(EventBus(), fail=True)
        service.start()
        time.sleep(0.1)
        assert str(service.state) == "ERROR"
        # If start() would refuse, is_running has to say so.
        assert service.is_running is True
        assert service.is_degraded is True
        assert service.is_healthy is False
        service.stop()

    def test_a_failing_service_can_still_be_stopped(self):
        service = _Counter(EventBus(), fail=True)
        service.start()
        time.sleep(0.1)
        service.stop()
        assert service.is_running is False
        assert not (service._thread and service._thread.is_alive())

    def test_starting_a_failing_service_restarts_it(self):
        """Pressing Start on a broken service is a request to recover it."""
        service = _Counter(EventBus(), fail=True)
        service.start()
        time.sleep(0.1)
        assert service.is_degraded

        service.fail = False              # the underlying fault clears
        assert service.start() is True    # not "already running"
        time.sleep(0.1)
        assert service.is_healthy
        service.stop()

    def test_registry_stops_a_failing_service(self):
        """A skipped shutdown leaves the thread writing into a closing DB."""
        registry = ServiceRegistry()
        bus = EventBus()
        broken = _Counter(bus, fail=True)
        registry.register(broken)
        registry.start()
        time.sleep(0.1)
        assert str(broken.state) == "ERROR"
        registry.stop_all()
        assert not (broken._thread and broken._thread.is_alive())

    def test_registry_stops_in_reverse_order(self):
        registry = ServiceRegistry()
        bus = EventBus()
        first, second = _Counter(bus), _Counter(bus)
        second.name = "second"
        registry.register(first)
        registry.register(second)
        registry.start()
        time.sleep(0.05)
        registry.stop_all()
        assert all(not s.is_running for s in registry)


# --------------------------------------------------------------------------- #
# Utilities
# --------------------------------------------------------------------------- #
class TestCrypto:
    def test_hash_verify_round_trip(self):
        stored = crypto.hash_password("Correct-Horse-9!", rounds=4)
        assert crypto.verify_password("Correct-Horse-9!", stored)
        assert not crypto.verify_password("wrong", stored)

    def test_hash_is_salted(self):
        first = crypto.hash_password("same-password", rounds=4)
        second = crypto.hash_password("same-password", rounds=4)
        assert first != second

    def test_password_never_stored_in_clear(self):
        stored = crypto.hash_password("MySecret123!", rounds=4)
        assert "MySecret123!" not in stored

    def test_verify_rejects_garbage_without_raising(self):
        assert crypto.verify_password("x", "not-a-hash") is False
        assert crypto.verify_password("", "") is False

    def test_scrypt_fallback_round_trip(self):
        stored = crypto._scrypt_hash("fallback-password")
        assert stored.startswith("$scrypt$")
        assert crypto.verify_password("fallback-password", stored)
        assert not crypto.verify_password("other", stored)

    @pytest.mark.parametrize("password,ok", [
        ("Str0ng!Passphrase", True),
        ("short1!", False),               # too short
        ("alllowercase1!", False),        # no upper case
        ("NoDigitsHere!!", False),        # no digit
        ("NoSymbols1234", False),         # no symbol
        ("Password123!", False),          # common password root
        ("Aaaa1234!aaaa", False),         # repeated characters
    ])
    def test_policy(self, password, ok):
        assert crypto.check_password(password).ok is ok

    def test_policy_rejects_username_in_password(self):
        result = crypto.check_password("Alice-Secret1!", username="alice")
        assert not result.ok

    def test_generated_password_satisfies_policy(self):
        # 20 draws missed a roughly 1-in-300 defect (a repeated-character run
        # the generator allowed and the policy rejected) for most of a run.
        # 2000 makes a regression of that size a certainty, not a coin flip.
        for _ in range(2000):
            password = crypto.generate_password()
            result = crypto.check_password(password)
            assert result.ok, f"{password!r} rejected: {result.problems}"

    def test_generated_password_is_long_enough_to_pass(self):
        # A caller asking for 8 would otherwise get an endless redraw: no
        # 8-character password meets the 10-character minimum.
        assert len(crypto.generate_password(8)) >= 10
        assert crypto.check_password(crypto.generate_password(8)).ok


class TestCaptureInterfaceNames:
    """Reported as live traffic showing zero packets while claiming to capture.

    psutil reports the Windows friendly name ("Wi-Fi"); tshark wants the NPF
    device path. Given the friendly name, tshark matches no interface, never
    errors and never exits -- so the console showed a healthy green capture on
    an interface that could not produce a single packet.
    """

    WINDOWS_TSHARK_D = (
        r"1. \Device\NPF_{3F2A9C11-4B77-4E2A-9E31-A1B2C3D4E5F6} (Wi-Fi)"
        "\n"
        r"2. \Device\NPF_{7D8E1A22-9C33-4F55-8B21-0011AABBCCDD} (Ethernet)"
        "\n"
        r"3. \Device\NPF_Loopback (Adapter for loopback traffic capture)"
        "\n"
        r"4. \Device\NPF_{FFEE0011-2233-4455-6677-8899AABBCCDD} (Local Area Connection* 12)"
        "\n"
    )
    LINUX_TSHARK_D = "1. eth0\n2. any\n3. lo (Loopback)\n"

    def _fake_tshark(self, monkeypatch, output):
        import re

        def parsed(tshark_path=""):
            out = []
            for line in output.splitlines():
                match = re.match(r"^\s*\d+\.\s+(\S+)(?:\s+\((.*)\))?\s*$",
                                 line.rstrip())
                if match:
                    out.append({"device": match.group(1),
                                "friendly": (match.group(2) or "").strip()})
            return out

        monkeypatch.setattr(netutils, "_tshark_interfaces", parsed)

    def test_windows_friendly_name_resolves_to_the_device_path(self, monkeypatch):
        self._fake_tshark(monkeypatch, self.WINDOWS_TSHARK_D)
        assert netutils.resolve_capture_interface("Wi-Fi") == \
            r"\Device\NPF_{3F2A9C11-4B77-4E2A-9E31-A1B2C3D4E5F6}"
        assert netutils.resolve_capture_interface("Ethernet") == \
            r"\Device\NPF_{7D8E1A22-9C33-4F55-8B21-0011AABBCCDD}"

    def test_names_with_spaces_and_punctuation_resolve(self, monkeypatch):
        # "Local Area Connection* 12" is a real Windows adapter name.
        self._fake_tshark(monkeypatch, self.WINDOWS_TSHARK_D)
        assert netutils.resolve_capture_interface("Local Area Connection* 12") == \
            r"\Device\NPF_{FFEE0011-2233-4455-6677-8899AABBCCDD}"

    def test_a_device_path_resolves_to_itself(self, monkeypatch):
        self._fake_tshark(monkeypatch, self.WINDOWS_TSHARK_D)
        device = r"\Device\NPF_{3F2A9C11-4B77-4E2A-9E31-A1B2C3D4E5F6}"
        assert netutils.resolve_capture_interface(device) == device

    def test_linux_names_are_unchanged(self, monkeypatch):
        self._fake_tshark(monkeypatch, self.LINUX_TSHARK_D)
        for name in ("eth0", "any", "lo"):
            assert netutils.resolve_capture_interface(name) == name

    def test_unknown_interface_is_passed_through_for_the_caller_to_reject(
            self, monkeypatch):
        self._fake_tshark(monkeypatch, self.WINDOWS_TSHARK_D)
        assert netutils.resolve_capture_interface("Bluetooth") == "Bluetooth"

    def test_listed_interfaces_carry_a_device_to_capture_on(self, monkeypatch):
        self._fake_tshark(monkeypatch, self.WINDOWS_TSHARK_D)
        listed = netutils.list_interfaces()
        assert listed, "no interfaces enumerated"
        for entry in listed:
            assert "device" in entry, f"{entry['name']} has no capture device"
        # Every interface tshark offers must be reachable from the list, or it
        # cannot be selected in the capture view.
        devices = {e["device"] for e in listed if e["device"]}
        assert r"\Device\NPF_{3F2A9C11-4B77-4E2A-9E31-A1B2C3D4E5F6}" in devices

    def test_no_interface_is_dropped_when_tshark_is_absent(self, monkeypatch):
        monkeypatch.setattr(netutils, "_tshark_interfaces", lambda p="": [])
        listed = netutils.list_interfaces()
        assert listed, "simulation mode still needs something to bind to"
        assert all("device" in e for e in listed)


class TestNetUtils:
    @pytest.mark.parametrize("target,ok", [
        ("192.168.1.1", True), ("192.168.1.0/24", True),
        ("192.168.1.1-50", True), ("example.local", True),
        ("192.168.1.1, 10.0.0.1", True),
        ("192.168.1.1; rm -rf /", False),      # shell metacharacters
        ("$(whoami)", False), ("", False),
    ])
    def test_target_validation(self, target, ok):
        assert netutils.parse_target(target)[0] is ok

    def test_internal_excludes_documentation_ranges(self):
        # These are the ranges every lab exercise uses for "the attacker", and
        # Python's own is_private wrongly includes them.
        assert netutils.is_internal("192.168.1.5")
        assert netutils.is_internal("10.1.2.3")
        assert netutils.is_internal("172.16.0.1")
        assert not netutils.is_internal("203.0.113.5")
        assert not netutils.is_internal("198.51.100.5")
        assert not netutils.is_internal("192.0.2.5")
        assert not netutils.is_internal("8.8.8.8")

    def test_count_targets(self):
        assert netutils.count_targets("192.168.1.0/24") == 254
        assert netutils.count_targets("192.168.1.1") == 1
        assert netutils.count_targets("192.168.1.1-10") == 10

    def test_parse_port_spec(self):
        assert netutils.parse_port_spec("22,80,443") == [22, 80, 443]
        assert netutils.parse_port_spec("80-83") == [80, 81, 82, 83]
        assert netutils.parse_port_spec("99999,0,-1") == []

    def test_normalise_mac(self):
        assert netutils.normalise_mac("aa-bb-cc-dd-ee-ff") == "AA:BB:CC:DD:EE:FF"
        assert netutils.normalise_mac("aabbccddeeff") == "AA:BB:CC:DD:EE:FF"

    def test_tcp_flag_names(self):
        assert netutils.tcp_flag_names(0x02) == "SYN"
        assert netutils.tcp_flag_names(0x12) == "SYN,ACK"
        assert netutils.tcp_flag_names("SYN") == "SYN"
        assert netutils.tcp_flag_names(None) == ""


class TestValidators:
    def test_scan_request_rejects_injection(self):
        result = validators.validate_scan_request("10.0.0.1", "-sV; cat /etc/passwd")
        assert not result.ok

    def test_scan_request_blocks_managed_output_flags(self):
        result = validators.validate_scan_request("10.0.0.1", "-sV -oN /tmp/out")
        assert not result.ok

    def test_scan_request_warns_on_large_scope(self):
        result = validators.validate_scan_request("10.0.0.0/16", "-sV")
        assert result.ok and result.warnings

    def test_bpf_rejects_unbalanced_parentheses(self):
        assert not validators.validate_bpf("(tcp and port 80").ok

    def test_clean_text_strips_control_characters(self):
        assert validators.clean_text("hi\x00\x07there") == "hithere"


class TestConcurrency:
    def test_sliding_window_expires_old_items(self):
        window = SlidingWindow(0.1)
        window.add("a")
        assert window.count() == 1
        time.sleep(0.15)
        assert window.count() == 0

    def test_sliding_window_unique(self):
        window = SlidingWindow(10)
        for value in (1, 1, 2, 3, 3):
            window.add(value)
        assert window.unique(lambda v: v) == 3

    def test_throttle_suppresses_repeats(self):
        throttle = Throttle(0.2)
        assert throttle.should_fire("key") is True
        assert throttle.should_fire("key") is False
        assert throttle.should_fire("other") is True
        time.sleep(0.25)
        assert throttle.should_fire("key") is True

    def test_rate_limiter_caps_burst(self):
        limiter = RateLimiter(rate=1000, burst=3)
        allowed = sum(1 for _ in range(10) if limiter.allow())
        assert allowed <= 4

    def test_counter_is_thread_safe(self):
        counter = Counter()

        def bump():
            for _ in range(500):
                counter.incr("k")

        threads = [threading.Thread(target=bump) for _ in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        assert counter.get("k") == 2000


class TestFormatters:
    def test_human_bytes(self):
        assert human_bytes(0) == "0 B"
        assert human_bytes(512) == "512 B"
        assert human_bytes(1536) == "1.5 KB"

    def test_human_count(self):
        assert human_count(999) == "999"
        assert human_count(1500) == "1.5K"

    def test_human_duration(self):
        assert "ms" in human_duration(0.4)
        assert human_duration(90, short=True) == "1m 30s"

    def test_to_datetime_accepts_many_shapes(self):
        assert to_datetime("2026-01-15 10:30:00") is not None
        assert to_datetime(1700000000) is not None
        assert to_datetime("") is None
        assert to_datetime("garbage") is None

    def test_load_json_is_forgiving(self):
        assert load_json('{"a": 1}') == {"a": 1}
        assert load_json("not json", default={}) == {}
        assert load_json(None) == {}
