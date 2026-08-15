"""Scanning, packet, detection, correlation and mitigation engines."""
from __future__ import annotations

import asyncio
import datetime as dt
import threading
import time

import pytest

from aethra.core.constants import AttackCategory, Severity, SourceMode, Topic
from aethra.core.exceptions import CaptureError
from aethra.engines.correlation import CorrelationEngine
from aethra.engines.correlation.rules import (
    BruteForceRule,
    CorrelationContext,
    Signal,
    ThreatCandidate,
)
from aethra.engines.detection import HeuristicEngine, categorise, parse_alert_fast
from aethra.engines.detection.categorizer import escalate, severity_for_priority
from aethra.engines.detection.snort_client import SimulatedSnortClient
from aethra.engines.mitigation import MitigationRecommender, knowledge_base
from aethra.engines.packet import SimulatedSource, TrafficAnalyzer, classify
from aethra.engines.packet.pyshark_adapter import _ensure_event_loop
from aethra.engines.scanning import ScanEngine, ScanRequest, assess_host, assess_port


# =========================================================================== #
# Risk assessment
# =========================================================================== #
class TestPortAssessment:
    def test_telnet_is_critical(self):
        result = assess_port(23, "tcp", "telnet")
        assert result.severity is Severity.CRITICAL
        assert "EXPOSED_TELNET" in result.threat_keys
        assert result.vulnerabilities

    def test_smb_and_rdp_are_critical(self):
        assert assess_port(445, "tcp", "microsoft-ds").severity is Severity.CRITICAL
        assert assess_port(3389, "tcp", "ms-wbt-server").severity is Severity.CRITICAL

    def test_redis_flagged_for_missing_auth(self):
        result = assess_port(6379, "tcp", "redis")
        assert result.severity is Severity.CRITICAL
        assert any("authentication" in r.lower() for r in result.reasons)

    def test_closed_port_scores_nothing(self):
        result = assess_port(23, "tcp", "telnet", state="closed")
        assert result.score == 0
        assert not result.vulnerabilities

    def test_high_port_gets_lower_base_score(self):
        assert assess_port(31337, "tcp", "unknown").score < \
            assess_port(23, "tcp", "telnet").score

    def test_vulnerable_version_detected(self):
        result = assess_port(21, "tcp", "ftp", "vsftpd", "2.3.4")
        assert result.severity is Severity.CRITICAL
        assert any("backdoor" in v["description"].lower()
                   for v in result.vulnerabilities)

    def test_outdated_openssh_detected(self):
        result = assess_port(22, "tcp", "ssh", "OpenSSH", "5.3")
        assert any(v["vuln_key"] == "WEAK_SERVICE_VERSION"
                   for v in result.vulnerabilities)

    def test_current_openssh_not_flagged_as_outdated(self):
        result = assess_port(22, "tcp", "ssh", "OpenSSH", "9.6p1")
        assert not any(v["vuln_key"] == "WEAK_SERVICE_VERSION"
                       for v in result.vulnerabilities)

    def test_every_open_port_gets_an_action(self):
        for port in (21, 22, 23, 80, 443, 445, 3306, 3389, 5900, 8080, 12345):
            assert assess_port(port, "tcp", "svc").action

    def test_cleartext_protocol_flagged(self):
        result = assess_port(80, "tcp", "http")
        assert "CLEARTEXT_PROTOCOL" in result.threat_keys


class TestHostAssessment:
    def test_worst_port_dominates_not_the_sum(self):
        """Twenty benign ports must not outrank one Telnet."""
        many_benign = assess_host([
            {"port_number": 8000 + i, "state": "open", "service_name": "http"}
            for i in range(20)])
        one_telnet = assess_host([
            {"port_number": 23, "state": "open", "service_name": "telnet"}])
        assert one_telnet.score > many_benign.score

    def test_breadth_adds_a_modest_surcharge(self):
        one = assess_host([{"port_number": 80, "state": "open",
                            "service_name": "http"}])
        several = assess_host([
            {"port_number": p, "state": "open", "service_name": "http"}
            for p in (80, 8080, 8000, 8888, 9000)])
        assert several.score > one.score
        assert several.score - one.score <= 16

    def test_end_of_life_os_is_a_finding(self):
        result = assess_host([], os_name="Windows Server 2008 R2 SP1")
        assert result.severity.score >= Severity.HIGH.score
        assert any(v["vuln_key"] == "WEAK_SERVICE_VERSION"
                   for v in result.vulnerabilities)

    def test_supported_os_is_not_flagged(self):
        result = assess_host([], os_name="Ubuntu 24.04 LTS")
        assert not result.vulnerabilities

    def test_silent_host_scores_nothing(self):
        result = assess_host([])
        assert result.score == 0
        assert "no open ports" in result.action.lower()

    def test_score_is_bounded(self):
        result = assess_host(
            [{"port_number": p, "state": "open", "service_name": "x"}
             for p in range(1, 200)],
            os_name="Windows XP")
        assert 0 <= result.score <= 100


# =========================================================================== #
# Scanning engine
# =========================================================================== #
class TestScanEngine:
    def test_simulated_scan_completes_and_persists(self, repos, config, bus):
        engine = ScanEngine(repos, cfg=config, bus=bus)
        assert engine.is_simulated

        scan = engine.run_sync(ScanRequest(target="10.20.30.0/29",
                                           profile="standard"))
        assert scan.status == "COMPLETED"
        assert scan.source_mode == str(SourceMode.SIMULATED)
        assert scan.hosts_up >= 1
        assert scan.hosts

    def test_scan_publishes_lifecycle_events(self, repos, config, bus):
        queue = bus.queue_for(str(Topic.SCAN_STARTED), str(Topic.SCAN_COMPLETED))
        ScanEngine(repos, cfg=config, bus=bus).run_sync(
            ScanRequest(target="10.20.30.0/30", profile="quick"))
        topics = {e.topic for e in queue.drain()}
        assert str(Topic.SCAN_STARTED) in topics
        assert str(Topic.SCAN_COMPLETED) in topics

    def test_scan_updates_host_inventory(self, repos, config, bus):
        ScanEngine(repos, cfg=config, bus=bus).run_sync(
            ScanRequest(target="10.20.30.0/29", profile="standard"))
        assert repos.hosts.count() >= 1

    def test_simulation_is_deterministic_for_a_target(self, repos, config, bus):
        """The same target must produce the same network, so scan comparison
        can be demonstrated without real hardware."""
        first = ScanEngine(repos, cfg=config, bus=bus).run_sync(
            ScanRequest(target="10.99.0.0/29", profile="standard"))
        second = ScanEngine(repos, cfg=config, bus=bus).run_sync(
            ScanRequest(target="10.99.0.0/29", profile="standard"))
        assert ([h.ip_address for h in first.hosts]
                == [h.ip_address for h in second.hosts])

    def test_invalid_target_is_rejected_before_running(self, repos, config, bus):
        from aethra.core.exceptions import ValidationError

        engine = ScanEngine(repos, cfg=config, bus=bus)
        with pytest.raises(ValidationError):
            engine.start(ScanRequest(target="10.0.0.1; rm -rf /"))

    def test_concurrent_scan_is_refused(self, repos, config, bus):
        from aethra.core.exceptions import ScanError

        engine = ScanEngine(repos, cfg=config, bus=bus)
        engine.start(ScanRequest(target="10.20.30.0/28", profile="standard"))
        try:
            with pytest.raises(ScanError):
                engine.start(ScanRequest(target="10.0.0.1", profile="quick"))
        finally:
            engine.cancel()
            if engine._thread:
                engine._thread.join(timeout=10)


# =========================================================================== #
# Packet engine
# =========================================================================== #
class TestCaptureSourceFallback:
    """Reported as "live traffic is not working" -- a dead Live Traffic view.

    PyShark calls ``asyncio.get_event_loop()`` while building a capture, which
    raises from Python 3.14 onward. The exception escaped ``on_start``, the
    capture service never started, and the whole pillar was dead.
    """

    def _broken_live_source(self, cfg):
        class BrokenLive(SimulatedSource):
            source_mode = SourceMode.REAL

            def open(self, interface="", bpf_filter=""):
                raise CaptureError(
                    "Failed to open the capture interface",
                    detail="There is no current event loop in thread 'MainThread'.")
        return BrokenLive(cfg)

    def test_event_loop_helper_satisfies_the_call_pyshark_makes(self):
        results = {}

        def worker():
            try:
                asyncio.get_event_loop_policy().get_event_loop()
                results["before"] = "loop already present"
            except RuntimeError as exc:
                results["before"] = str(exc)
            _ensure_event_loop()
            # Must not raise now -- this is the exact call that failed.
            results["after"] = asyncio.get_event_loop_policy().get_event_loop()

        thread = threading.Thread(target=worker)
        thread.start()
        thread.join()

        assert "no current event loop" in results["before"]
        assert results["after"] is not None

    def test_event_loop_helper_is_idempotent(self):
        loops = []

        def worker():
            _ensure_event_loop()
            loops.append(asyncio.get_event_loop_policy().get_event_loop())
            _ensure_event_loop()
            loops.append(asyncio.get_event_loop_policy().get_event_loop())

        thread = threading.Thread(target=worker)
        thread.start()
        thread.join()
        assert loops[0] is loops[1], "a working loop was replaced"

    def test_capture_falls_back_to_simulation_when_the_interface_will_not_open(
            self, platform, admin):
        engine = platform.capture_engine
        engine._source = self._broken_live_source(engine.cfg)

        assert platform.monitor.start("Ethernet", "") is True
        time.sleep(0.4)
        assert engine.is_running
        assert engine.is_simulated
        assert "Failed to open the capture interface" in engine.last_source_error
        platform.monitor.stop()

    def test_fallback_is_refused_when_real_capture_was_demanded(self, platform):
        """A lab exercise that needs real packets must not get invented ones."""
        engine = platform.capture_engine
        engine._source = self._broken_live_source(engine.cfg)
        engine.cfg.integrations.capture_mode = "real"
        try:
            with pytest.raises(CaptureError):
                engine.on_start()
        finally:
            engine.cfg.integrations.capture_mode = "auto"

    def test_fallback_is_refused_when_simulation_is_disabled(self, platform):
        engine = platform.capture_engine
        engine._source = self._broken_live_source(engine.cfg)
        engine.cfg.security.allow_simulated_mode = False
        try:
            with pytest.raises(CaptureError):
                engine.on_start()
        finally:
            engine.cfg.security.allow_simulated_mode = True

    def test_capture_is_built_on_the_thread_that_reads_it(self, monkeypatch, config):
        """PyShark binds to the event loop of whichever thread builds it.

        On Windows that loop is a ProactorEventLoop whose IOCP belongs to that
        thread. Building the capture in open() -- which runs on the caller's
        thread -- and iterating it on the capture reader thread does not raise;
        it simply never yields a packet. Zero packets, no error, indefinitely,
        which the console can only show as a healthy capture on a silent
        network. The two must happen on one thread.
        """
        from aethra.engines.packet import pyshark_adapter as adapter

        built_on, read_on = [], []

        class FakeCapture:
            def sniff_continuously(self):
                read_on.append(threading.current_thread().name)
                return iter(())

            def close(self):
                pass

        monkeypatch.setattr(adapter, "PYSHARK_AVAILABLE", True)
        monkeypatch.setattr(adapter, "find_tshark", lambda p="": "/usr/bin/tshark")
        monkeypatch.setattr(adapter, "can_capture", lambda: True)
        monkeypatch.setattr(adapter, "_tshark_interfaces", lambda p="": [])
        monkeypatch.setattr(adapter, "resolve_capture_interface",
                            lambda name, path="": name)

        source = adapter.PySharkSource(config)
        monkeypatch.setattr(source, "_build_capture", lambda: (
            built_on.append(threading.current_thread().name) or FakeCapture()))

        source.open("eth0", "")
        assert not built_on, "the capture was built during open(), on the wrong thread"

        def reader():
            list(source.packets())

        thread = threading.Thread(target=reader, name="aethra-capture-reader")
        thread.start()
        thread.join(timeout=5)

        assert built_on and read_on, "the capture was never built or read"
        assert built_on[0] == read_on[0] == "aethra-capture-reader", (
            f"built on {built_on[0]!r} but read on {read_on[0]!r} -- PyShark's "
            f"event loop would belong to the wrong thread")

    def test_unknown_interface_fails_loudly_instead_of_capturing_silence(
            self, monkeypatch, config):
        """tshark accepts a name it does not have, then captures nothing.

        It does not error and does not exit, so the only visible result is a
        healthy-looking capture stuck at zero packets. Rejecting the name up
        front turns that into something the operator can act on -- and lets
        the engine fall back to simulation rather than sitting mute.
        """
        from aethra.engines.packet import pyshark_adapter as adapter

        monkeypatch.setattr(adapter, "PYSHARK_AVAILABLE", True)
        monkeypatch.setattr(adapter, "find_tshark", lambda p="": "/usr/bin/tshark")
        monkeypatch.setattr(adapter, "can_capture", lambda: True)
        monkeypatch.setattr(
            adapter, "_tshark_interfaces",
            lambda p="": [{"device": r"\Device\NPF_{AAAA}", "friendly": "Wi-Fi"}])
        monkeypatch.setattr(adapter, "resolve_capture_interface",
                            lambda name, path="": name)

        source = adapter.PySharkSource(config)
        with pytest.raises(CaptureError) as excinfo:
            source.open("Bluetooth", "")

        message = excinfo.value.user_message()
        assert "Bluetooth" in message
        assert "Wi-Fi" in message, "the operator is not told what is available"

    def test_start_failure_is_not_reported_as_already_running(self, platform, admin):
        """The message that sent operators chasing a capture that was not there.

        `start()` returns False both when a capture is genuinely live and when
        `on_start()` raised; reporting them identically meant a failed start
        said "Capture is already running" while the view read "Stopped".
        """
        engine = platform.capture_engine
        engine._source = self._broken_live_source(engine.cfg)
        engine.cfg.security.allow_simulated_mode = False
        try:
            with pytest.raises(CaptureError) as excinfo:
                platform.monitor.start("Ethernet", "")
        finally:
            engine.cfg.security.allow_simulated_mode = True

        assert not engine.is_running
        assert "already running" not in str(excinfo.value).lower()


class TestPacketClassification:
    @pytest.mark.parametrize("highest,transport,sport,dport,expected", [
        ("HTTP", "TCP", 51234, 80, "HTTP"),
        ("DNS", "UDP", 51234, 53, "DNS"),
        ("TLS", "TCP", 51234, 443, "HTTPS"),
        ("TCP", "TCP", 51234, 22, "SSH"),
        ("TCP", "TCP", 51234, 445, "SMB"),
        ("TCP", "TCP", 40000, 40001, "TCP"),
    ])
    def test_classify(self, highest, transport, sport, dport, expected):
        assert classify(highest, transport, sport, dport) == expected

    def test_arp_and_icmp(self):
        assert classify("ARP", "", None, None, is_arp=True) == "ARP"
        assert classify("ICMP", "", None, None, is_icmp=True) == "ICMP"


class TestTrafficAnalyzer:
    def _packet(self, **overrides):
        base = {"ts": dt.datetime.now(), "src_ip": "10.0.0.1",
                "dst_ip": "10.0.0.2", "src_port": 4444, "dst_port": 80,
                "protocol": "HTTP", "length": 500, "tcp_flags": "PSH,ACK"}
        base.update(overrides)
        return base

    def test_counts_and_totals(self):
        analyzer = TrafficAnalyzer()
        for _ in range(50):
            analyzer.observe(self._packet())
        assert analyzer.total_packets == 50
        assert analyzer.total_bytes == 25_000

    def test_flow_aggregation(self):
        analyzer = TrafficAnalyzer()
        for _ in range(10):
            analyzer.observe(self._packet())
        flows = analyzer.flows()
        assert len(flows) == 1
        assert flows[0].packet_count == 10

    def test_half_open_flow_is_flagged_suspicious(self):
        analyzer = TrafficAnalyzer()
        for _ in range(8):
            analyzer.observe(self._packet(tcp_flags="SYN"))
        flow = analyzer.flows()[0]
        assert flow.is_suspicious
        assert flow.state == "SYN_SENT"

    def test_established_flow_is_not_suspicious(self):
        analyzer = TrafficAnalyzer()
        analyzer.observe(self._packet(tcp_flags="SYN"))
        for _ in range(8):
            analyzer.observe(self._packet(tcp_flags="ACK"))
        assert not analyzer.flows()[0].is_suspicious

    def test_top_talkers(self):
        analyzer = TrafficAnalyzer()
        for _ in range(10):
            analyzer.observe(self._packet(src_ip="10.0.0.9"))
        analyzer.observe(self._packet(src_ip="10.0.0.8"))
        assert analyzer.top_talkers(1)[0] == ("10.0.0.9", 10)

    def test_protocol_distribution(self):
        analyzer = TrafficAnalyzer()
        for protocol in ("HTTP", "HTTP", "DNS"):
            analyzer.observe(self._packet(protocol=protocol))
        distribution = dict(analyzer.protocol_distribution())
        assert distribution["HTTP"] == 2 and distribution["DNS"] == 1

    def test_reset_clears_state(self):
        analyzer = TrafficAnalyzer()
        analyzer.observe(self._packet())
        analyzer.reset()
        assert analyzer.total_packets == 0
        assert not analyzer.flows()

    def test_flow_table_is_bounded(self):
        analyzer = TrafficAnalyzer(max_flows=50)
        for index in range(200):
            analyzer.observe(self._packet(src_port=1000 + index))
        assert len(analyzer.flows(limit=1000)) <= 50


class TestSimulatedSource:
    def test_produces_well_formed_packets(self, config):
        source = SimulatedSource(config, rate=2000, seed=7)
        source.open("sim0")
        packets = []
        for packet in source.packets():
            packets.append(packet)
            if len(packets) >= 200:
                source.close()
                break
        assert len(packets) >= 200
        for packet in packets:
            assert packet["protocol"]
            assert packet["length"] > 0
            assert isinstance(packet["ts"], dt.datetime)

    def test_generates_attack_traffic(self, config):
        """The simulator must actually exercise the detectors."""
        source = SimulatedSource(config, rate=4000, seed=11)
        source.open("sim0")
        source._started = time.time() - 9        # jump into the port-scan window
        ports = set()
        collected = 0
        for packet in source.packets():
            collected += 1
            if packet.get("tcp_flags") == "SYN" and packet.get("dst_port"):
                ports.add(packet["dst_port"])
            if collected >= 400:
                source.close()
                break
        assert len(ports) > 15


# =========================================================================== #
# Detection
# =========================================================================== #
class TestCategoriser:
    @pytest.mark.parametrize("signature,expected", [
        ("SCAN nmap TCP SYN scan detected", AttackCategory.PORT_SCAN),
        ("SSH brute force login attempt", AttackCategory.BRUTE_FORCE),
        ("DOS TCP SYN flood detected", AttackCategory.SYN_FLOOD),
        ("DOS ICMP echo request flood", AttackCategory.ICMP_FLOOD),
        ("SQL injection attempt in query string", AttackCategory.WEB_ATTACK),
        ("SHELLCODE x86 NOOP sled", AttackCategory.SUSPICIOUS_PAYLOAD),
        ("MALWARE-CNC known command and control", AttackCategory.MALWARE),
        ("ARP cache poisoning attempt", AttackCategory.ARP_SPOOFING),
        ("PROTOCOL-DNS excessive TXT record queries", AttackCategory.DNS_TUNNELING),
        ("CVE-2019-0708 exploit attempt", AttackCategory.EXPLOITATION),
    ])
    def test_signature_classification(self, signature, expected):
        assert categorise(signature) is expected

    def test_falls_back_to_snort_classification(self):
        assert categorise("Something unusual",
                          "Detection of a Network Scan") is AttackCategory.PORT_SCAN

    def test_unknown_stays_unknown(self):
        assert categorise("qwertyuiop") is AttackCategory.UNKNOWN

    def test_priority_maps_to_severity(self):
        assert severity_for_priority(1) is Severity.CRITICAL
        assert severity_for_priority(3) is Severity.MEDIUM

    def test_escalation_uses_context(self):
        base = Severity.MEDIUM
        assert escalate(AttackCategory.PORT_SCAN, base, repeat_count=1) is base
        raised = escalate(AttackCategory.PORT_SCAN, base, repeat_count=120,
                          corroborated=True, internal_source=True)
        assert raised.score > base.score

    def test_malware_never_downgrades_below_high(self):
        result = escalate(AttackCategory.MALWARE, Severity.LOW)
        assert result.score >= Severity.HIGH.score


class TestAlertFastParsing:
    def test_parses_a_full_record(self):
        line = ("01/15-14:23:07.123456  [**] [1:2001219:19] ET SCAN Potential "
                "SSH Scan [**] [Classification: Attempted Information Leak] "
                "[Priority: 2] {TCP} 203.0.113.5:41234 -> 10.0.0.9:22")
        alert = parse_alert_fast(line)
        assert alert is not None
        assert alert["sid"] == 2001219 and alert["rev"] == 19
        assert alert["src_ip"] == "203.0.113.5" and alert["src_port"] == 41234
        assert alert["dst_ip"] == "10.0.0.9" and alert["dst_port"] == 22
        assert alert["priority"] == 2
        assert alert["protocol"] == "TCP"

    def test_returns_none_for_junk(self):
        assert parse_alert_fast("this is not a snort alert") is None


class TestHeuristics:
    def _packet(self, **overrides):
        base = {"ts": dt.datetime.now(), "src_ip": "203.0.113.9",
                "dst_ip": "10.0.0.5", "src_port": 40000, "dst_port": 80,
                "protocol": "TCP", "length": 60, "tcp_flags": "SYN"}
        base.update(overrides)
        return base

    def test_port_scan_detected(self, config):
        engine = HeuristicEngine(config)
        detections = []
        for port in range(1, 40):
            detections += engine.inspect(self._packet(dst_port=port))
        scans = [d for d in detections
                 if d.category is AttackCategory.PORT_SCAN]
        assert scans
        assert scans[0].evidence["unique_ports"] >= 15

    def test_normal_traffic_does_not_trip_the_scan_detector(self, config):
        engine = HeuristicEngine(config)
        detections = []
        for _ in range(60):
            detections += engine.inspect(
                self._packet(dst_port=443, tcp_flags="PSH,ACK"))
        assert not [d for d in detections
                    if d.category is AttackCategory.PORT_SCAN]

    def test_brute_force_detected(self, config):
        engine = HeuristicEngine(config)
        detections = []
        for _ in range(30):
            detections += engine.inspect(self._packet(dst_port=22))
        assert any(d.category is AttackCategory.BRUTE_FORCE for d in detections)

    def test_arp_spoof_detected_on_binding_change(self, config):
        engine = HeuristicEngine(config)
        engine.inspect({"protocol": "ARP", "src_ip": "10.0.0.1",
                        "src_mac": "AA:AA:AA:AA:AA:AA", "length": 42})
        detections = engine.inspect({"protocol": "ARP", "src_ip": "10.0.0.1",
                                     "src_mac": "BB:BB:BB:BB:BB:BB",
                                     "length": 42})
        assert any(d.category is AttackCategory.ARP_SPOOFING
                   for d in detections)

    def test_stable_arp_binding_is_silent(self, config):
        engine = HeuristicEngine(config)
        detections = []
        for _ in range(10):
            detections += engine.inspect({"protocol": "ARP",
                                          "src_ip": "10.0.0.1",
                                          "src_mac": "AA:AA:AA:AA:AA:AA",
                                          "length": 42})
        assert not detections

    def test_null_scan_flagged_as_protocol_anomaly(self, config):
        engine = HeuristicEngine(config)
        detections = engine.inspect(self._packet(tcp_flags=""))
        # empty flags are ignored; explicit invalid combination is not
        detections = engine.inspect(self._packet(tcp_flags="SYN,FIN"))
        assert any(d.category is AttackCategory.PROTOCOL_ANOMALY
                   for d in detections)

    def test_cooldown_prevents_alert_storms(self, config):
        engine = HeuristicEngine(config)
        detections = []
        for round_ in range(4):
            for port in range(1, 40):
                detections += engine.inspect(self._packet(dst_port=port))
        scans = [d for d in detections if d.category is AttackCategory.PORT_SCAN]
        assert len(scans) == 1        # 156 packets, one alert

    def test_detector_can_be_disabled(self, config):
        engine = HeuristicEngine(config)
        engine.set_enabled("port_scan", False)
        detections = []
        for port in range(1, 40):
            detections += engine.inspect(self._packet(dst_port=port))
        assert not [d for d in detections
                    if d.category is AttackCategory.PORT_SCAN]

    def test_detection_converts_to_alert_shape(self, config):
        engine = HeuristicEngine(config)
        detections = []
        for port in range(1, 40):
            detections += engine.inspect(self._packet(dst_port=port))
        alert = detections[0].to_alert()
        for key in ("source", "signature", "severity", "category", "ts"):
            assert key in alert
        assert alert["source"] == "HEURISTIC"

    def test_inspect_never_raises_on_malformed_input(self, config):
        engine = HeuristicEngine(config)
        for junk in ({}, {"src_ip": None}, {"protocol": None, "tcp_flags": 12},
                     {"dst_port": "not-a-port"}):
            engine.inspect(junk)      # must not raise


class TestSimulatedSnort:
    def test_emits_valid_alerts(self, config):
        client = SimulatedSnortClient(config, rate_per_minute=6000, seed=3)
        client.connect()
        alerts = []
        for alert in client.alerts():
            alerts.append(alert)
            if len(alerts) >= 20:
                client.close()
                break
        assert len(alerts) >= 20
        for alert in alerts:
            assert alert["signature"] and alert["severity"]
            assert alert["source_mode"] == str(SourceMode.SIMULATED)


# =========================================================================== #
# Correlation
# =========================================================================== #
class TestThreatCandidate:
    def _candidate(self, signals):
        return ThreatCandidate(
            threat_key="BRUTE_FORCE", title="t",
            category=AttackCategory.BRUTE_FORCE, severity=Severity.HIGH,
            rule="test", src_ip="203.0.113.5", dst_ip="10.0.0.1",
            signals=signals)

    def test_confidence_rises_with_corroboration(self):
        one = self._candidate([Signal("IDS", "d")])
        two = self._candidate([Signal("IDS", "d"), Signal("SCAN", "d")])
        three = self._candidate([Signal("IDS", "d"), Signal("SCAN", "d"),
                                 Signal("TRAFFIC", "d")])
        assert one.confidence < two.confidence < three.confidence
        assert one.signal_count == 1 and three.signal_count == 3

    def test_single_signal_confidence_is_modest(self):
        assert self._candidate([Signal("IDS", "d")]).confidence < 60

    def test_three_signals_is_high_confidence(self):
        candidate = self._candidate([Signal("IDS", "d"), Signal("SCAN", "d"),
                                     Signal("TRAFFIC", "d")])
        assert candidate.confidence >= 90

    def test_internal_source_raises_risk(self):
        external = self._candidate([Signal("IDS", "d")])
        internal = self._candidate([Signal("IDS", "d")])
        internal.src_ip = "192.168.1.50"
        assert internal.risk_score > external.risk_score

    def test_documentation_range_counts_as_external(self):
        candidate = self._candidate([Signal("IDS", "d")])
        candidate.src_ip = "203.0.113.5"
        internal = self._candidate([Signal("IDS", "d")])
        internal.src_ip = "10.0.0.5"
        assert internal.risk_score > candidate.risk_score

    def test_risk_is_bounded(self):
        candidate = self._candidate([Signal("IDS", "d"), Signal("SCAN", "d"),
                                     Signal("TRAFFIC", "d")])
        candidate.severity = Severity.CRITICAL
        candidate.src_ip = "10.0.0.1"
        candidate.alert_ids = list(range(500))
        assert 0 <= candidate.risk_score <= 100

    def test_identity_distinguishes_different_attacks(self):
        first = self._candidate([Signal("IDS", "d")])
        second = self._candidate([Signal("IDS", "d")])
        second.dst_ip = "10.0.0.99"
        assert first.identity() != second.identity()


class TestCorrelationEngine:
    def _alert(self, **overrides):
        base = {"signature": "SSH brute force login attempt",
                "category": str(AttackCategory.BRUTE_FORCE), "severity": "HIGH",
                "src_ip": "203.0.113.5", "dst_ip": "10.0.0.1", "dst_port": 22,
                "protocol": "TCP", "source": "SNORT", "ts": dt.datetime.now()}
        base.update(overrides)
        return base

    def test_alert_produces_a_threat(self, repos, config, bus):
        engine = CorrelationEngine(repos, cfg=config, bus=bus)
        threat = engine.evaluate_alert(self._alert())
        assert threat is not None
        assert threat.threat_key == "BRUTE_FORCE"
        assert threat.narrative

    def test_threat_gets_mitigations_attached(self, repos, config, bus):
        engine = CorrelationEngine(repos, cfg=config, bus=bus)
        threat = engine.evaluate_alert(self._alert())
        assert repos.mitigations.for_threat(threat.id)

    def test_repeated_alerts_update_not_duplicate(self, repos, config, bus):
        """A ten-minute attack must be one row, not five hundred."""
        engine = CorrelationEngine(repos, cfg=config, bus=bus)
        for _ in range(12):
            engine.evaluate_alert(self._alert())
        threats = repos.threats.search(open_only=True, limit=100)
        matching = [t for t in threats if t.threat_key == "BRUTE_FORCE"]
        assert len(matching) == 1
        assert engine.threats_updated > 0

    def test_scan_evidence_raises_confidence(self, repos, config, bus):
        engine = CorrelationEngine(repos, cfg=config, bus=bus)
        without = engine.evaluate_alert(self._alert(dst_ip="10.0.0.77"))

        # Now record that the targeted port is genuinely open.
        scan_id = repos.scans.create(user_id=None, target="10.0.0.88",
                                     arguments="-sV")
        host_id = repos.scans.add_host(scan_id, {"ip_address": "10.0.0.88"})
        repos.scans.add_ports(host_id, [{"port_number": 22, "state": "open",
                                         "service_name": "ssh"}])
        with_scan = engine.evaluate_alert(self._alert(dst_ip="10.0.0.88"))

        assert with_scan.confidence > without.confidence
        assert with_scan.scan_signal and not without.scan_signal

    def test_publishes_threat_raised(self, repos, config, bus):
        queue = bus.queue_for(str(Topic.THREAT_RAISED))
        CorrelationEngine(repos, cfg=config, bus=bus).evaluate_alert(self._alert())
        assert queue.drain()

    def test_scan_completion_raises_exposure_threats(self, repos, config, bus):
        scan_id = repos.scans.create(user_id=None, target="10.0.0.1",
                                     arguments="-sV")
        host_id = repos.scans.add_host(scan_id, {
            "ip_address": "10.0.0.1", "risk_level": "CRITICAL"})
        repos.scans.add_ports(host_id, [
            {"port_number": 23, "state": "open", "service_name": "telnet",
             "risk_level": "CRITICAL"}])
        threats = CorrelationEngine(repos, cfg=config, bus=bus).evaluate_scan(scan_id)
        assert any(t.threat_key == "EXPOSED_TELNET" for t in threats)

    def test_low_confidence_findings_are_suppressed(self, repos, config, bus):
        engine = CorrelationEngine(repos, cfg=config, bus=bus)
        engine.min_confidence = 99
        assert engine.evaluate_alert(self._alert()) is None

    def test_benign_low_severity_alert_raises_nothing(self, repos, config, bus):
        engine = CorrelationEngine(repos, cfg=config, bus=bus)
        result = engine.evaluate_alert(self._alert(
            signature="Misc informational notice",
            category=str(AttackCategory.UNKNOWN), severity="INFO"))
        assert result is None


# =========================================================================== #
# Mitigation
# =========================================================================== #
class TestKnowledgeBase:
    def test_every_entry_is_complete(self):
        required = ("threat_key", "title", "explanation", "why_dangerous",
                    "immediate_action", "long_term_fix",
                    "firewall_recommendation", "monitoring_recommendation",
                    "verification_steps", "reference_commands")
        for entry in knowledge_base.entries():
            for field in required:
                assert entry.get(field), f"{entry['threat_key']} missing {field}"

    def test_keys_are_unique(self):
        keys = knowledge_base.keys()
        assert len(keys) == len(set(keys))

    def test_every_attack_category_maps_to_an_entry(self):
        available = set(knowledge_base.keys())
        for category in AttackCategory:
            key = knowledge_base.CATEGORY_TO_KEY.get(category)
            assert key in available, f"{category} maps to missing key {key}"

    def test_port_map_points_at_real_entries(self):
        available = set(knowledge_base.keys())
        for port, key in knowledge_base.PORT_TO_KEY.items():
            assert key in available, f"port {port} maps to missing key {key}"


class TestRecommender:
    def test_exact_key_wins(self, repos):
        recommender = MitigationRecommender(repos)
        threat_id = repos.threats.create({
            "threat_key": "EXPOSED_TELNET", "title": "t",
            "category": "POLICY_VIOLATION", "severity": "CRITICAL",
            "target_port": 23})
        threat = repos.threats.find(threat_id)
        results = recommender.detailed_for_threat(threat)
        assert results[0].threat_key == "EXPOSED_TELNET"

    def test_placeholders_are_filled_with_real_values(self, repos):
        recommender = MitigationRecommender(repos)
        threat_id = repos.threats.create({
            "threat_key": "BRUTE_FORCE", "title": "t", "category": "BRUTE_FORCE",
            "severity": "HIGH", "src_ip": "203.0.113.77", "dst_ip": "10.0.0.5",
            "target_port": 22})
        threat = repos.threats.find(threat_id)
        recommendation = recommender.detailed_for_threat(threat)[0]
        firewall = recommendation.section("firewall_recommendation")
        assert "203.0.113.77" in firewall or "22" in firewall
        assert "<IP>" not in firewall

    def test_every_threat_gets_something(self, repos):
        recommender = MitigationRecommender(repos)
        for key in ("BRUTE_FORCE", "PORT_SCAN", "MALWARE", "NOT_A_REAL_KEY"):
            threat_id = repos.threats.create({
                "threat_key": key, "title": "t", "category": "UNKNOWN",
                "severity": "MEDIUM"})
            threat = repos.threats.find(threat_id)
            assert recommender.recommend_for_threat(threat), \
                f"{key} received no recommendation"

    def test_coverage_reporting(self, repos):
        recommender = MitigationRecommender(repos)
        threat_id = repos.threats.create({
            "threat_key": "BRUTE_FORCE", "title": "t", "category": "BRUTE_FORCE",
            "severity": "HIGH"})
        recommender.recommend_for_threat(repos.threats.find(threat_id))
        coverage = recommender.coverage()
        assert coverage["open_threats"] == 1
        assert coverage["coverage_percent"] == 100.0


class TestMissingToolsDoNotBreakStatusReporting:
    """Real-data-only mode with a tool missing must still start.

    ``build_adapter`` correctly refuses to substitute generated findings when
    ``allow_simulated_mode`` is off. That refusal used to escape through
    ``is_simulated`` -- a status property -- and killed the app while the login
    window was drawing, locking the operator out of the settings and
    diagnostics screens that would have explained it.
    """

    @staticmethod
    def _engine(repos, config, monkeypatch):
        from aethra.engines.scanning import nmap_adapter
        from aethra.engines.scanning.scan_engine import ScanEngine

        monkeypatch.setattr(nmap_adapter, "find_nmap", lambda path="": "")
        config.integrations.nmap_mode = "auto"
        config.security.allow_simulated_mode = False
        return ScanEngine(repos, cfg=config)

    def test_is_simulated_answers_instead_of_raising(self, repos, config, monkeypatch):
        engine = self._engine(repos, config, monkeypatch)
        assert engine.is_simulated is False

    def test_a_missing_tool_is_reported_as_unavailable_not_simulated(
            self, repos, config, monkeypatch):
        """An absent scanner produces no data; badging it "generated" is a lie."""
        engine = self._engine(repos, config, monkeypatch)
        assert engine.is_simulated is False
        assert "nmap" in engine.unavailable_reason.lower()

    def test_availability_still_describes_the_failure(self, repos, config, monkeypatch):
        engine = self._engine(repos, config, monkeypatch)
        info = engine.availability()
        assert info["mode"] == "UNAVAILABLE"
        assert info.get("error")

    def test_a_working_engine_reports_no_reason(self, repos, config):
        from aethra.engines.scanning.scan_engine import ScanEngine

        config.integrations.nmap_mode = "simulated"
        engine = ScanEngine(repos, cfg=config)
        assert engine.unavailable_reason == ""
        assert engine.is_simulated is True


class TestPausingOnlyPausesTheDisplay:
    """Pause freezes the live view, not the monitoring behind it.

    Capture deliberately keeps running while the operator pauses -- a security
    console that stops watching the wire because somebody wanted to read a
    packet would miss whatever happened next, and would leave a hole in the
    traffic baseline. But the paused branch skipped the whole of _handle apart
    from the analyser, so paused packets were counted and then thrown away:
    never written to the database, and never shown to the detectors.
    """

    @staticmethod
    def _engine(repos, config):
        from aethra.engines.packet.capture_engine import CaptureEngine

        config.integrations.capture_mode = "simulated"
        engine = CaptureEngine(repos, cfg=config)
        engine.capture_id = repos.captures.open(
            user_id=None, interface="test", source_mode=SourceMode.SIMULATED)
        return engine

    @staticmethod
    def _packet(number):
        return {"frame_number": number, "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2",
                "protocol": "TCP", "length": 100, "src_port": 1000,
                "dst_port": 80, "info": f"packet {number}"}

    def test_paused_packets_are_still_persisted(self, repos, config):
        engine = self._engine(repos, config)
        engine._handle(self._packet(1))
        engine._handle(self._packet(2), display=False)   # paused
        engine._flush(force=True)

        stored = repos.db.query(
            "SELECT frame_number FROM packets WHERE capture_id = %s",
            (engine.capture_id,))
        assert len(stored) == 2, "a packet seen while paused was never written"

    def test_the_counter_matches_what_was_written(self, repos, config):
        """The session row records the analyser's total, so they must agree."""
        engine = self._engine(repos, config)
        for number in range(1, 6):
            engine._handle(self._packet(number), display=number > 3)
        engine._flush(force=True)

        stored = repos.db.query(
            "SELECT id FROM packets WHERE capture_id = %s", (engine.capture_id,))
        assert engine.analyzer.total_packets == len(stored)

    def test_detectors_still_see_paused_packets(self, repos, config):
        """Pausing the view must not switch intrusion detection off."""
        engine = self._engine(repos, config)
        seen = []
        engine.add_hook(seen.append)

        engine._handle(self._packet(1), display=False)
        engine._handle(self._packet(2), display=False)
        assert len(seen) == 2

    def test_the_live_view_does_stop(self, repos, config):
        """The half that pause is actually for."""
        engine = self._engine(repos, config)
        engine._handle(self._packet(1))
        before = len(engine.recent_packets())

        for number in range(2, 8):
            engine._handle(self._packet(number), display=False)
        assert len(engine.recent_packets()) == before

    def test_published_events_stop_while_paused(self, repos, config, bus):
        engine = self._engine(repos, config)
        queue = bus.queue_for(str(Topic.CAPTURE_PACKET), name="test")
        try:
            engine._handle(self._packet(1), display=False)
            engine._handle(self._packet(2), display=False)
            assert queue.drain(limit=10) == []
        finally:
            bus.release(queue)

    def test_counting_continues_while_paused(self, repos, config):
        """The existing intent: rates and the baseline stay accurate."""
        engine = self._engine(repos, config)
        engine._handle(self._packet(1), display=False)
        engine._handle(self._packet(2), display=False)
        assert engine.analyzer.total_packets == 2
