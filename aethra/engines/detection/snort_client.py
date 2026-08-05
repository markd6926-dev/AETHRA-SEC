"""Snort integration over alert-socket IPC.

Snort's ``alert_unixsock`` output plugin writes a fixed-size binary record to a
Unix domain socket for every alert. That is the lowest-latency way to consume
alerts -- no log parsing, no polling a file. Windows builds do not offer the
Unix socket, so this module supports three transports and picks whichever is
available:

===================  ==============================================
Transport            When it is used
===================  ==============================================
Unix domain socket   Snort on Linux with ``output alert_unixsock``
TCP socket           Snort piped through a relay, or a remote sensor
Log tailing          ``alert_fast`` / ``alert_csv`` files (any OS)
===================  ==============================================

A fourth mode, :class:`SimulatedSnortClient`, replays a realistic alert corpus
so intrusion detection can be taught without deploying Snort.
"""
from __future__ import annotations

import logging
import os
import random
import re
import socket
import struct
import sys
import threading
import time
from abc import ABC, abstractmethod
from datetime import datetime
from typing import Any, Dict, Iterator, List, Optional

from ...core.config import AppConfig, get_config
from ...core.constants import AttackCategory, Severity, SourceMode
from ...core.exceptions import DetectionError, ToolUnavailable
from .categorizer import categorise, severity_for_priority

log = logging.getLogger(__name__)

# Snort's Alertpkt structure begins with a 256-byte alert message followed by
# the pcap header and the packet itself. We only need the message and the
# event header, so the record is parsed defensively rather than exhaustively --
# the struct layout differs between Snort builds and a mismatch must not crash
# the SOC console.
ALERT_MSG_LEN = 256
EVENT_STRUCT = "<IIIIIIII"       # sig_generator, sig_id, sig_rev, classification,
                                 # priority, event_id, event_reference, ref_time
EVENT_SIZE = struct.calcsize(EVENT_STRUCT)

# alert_fast: 01/15-14:23:07.123456  [**] [1:2001219:19] SCAN nmap ... [**]
#             [Classification: ...] [Priority: 2] {TCP} 10.0.0.5:4523 -> 10.0.0.9:22
ALERT_FAST_RE = re.compile(
    r"(?P<ts>\d{2}/\d{2}(?:/\d{2,4})?-\d{2}:\d{2}:\d{2}\.\d+)\s+"
    r"\[\*\*\]\s+\[(?P<gid>\d+):(?P<sid>\d+):(?P<rev>\d+)\]\s+"
    r"(?P<msg>.*?)\s+\[\*\*\]"
    r"(?:\s+\[Classification:\s*(?P<cls>[^\]]+)\])?"
    r"(?:\s+\[Priority:\s*(?P<pri>\d+)\])?"
    r"\s*(?:\{(?P<proto>\w+)\}\s+"
    r"(?P<src>[\d\.:a-fA-F]+?)(?::(?P<sport>\d+))?\s*->\s*"
    r"(?P<dst>[\d\.:a-fA-F]+?)(?::(?P<dport>\d+))?)?\s*$"
)


class BaseSnortClient(ABC):
    source_mode: SourceMode = SourceMode.REAL
    transport: str = "unknown"

    def __init__(self, cfg: Optional[AppConfig] = None):
        self.cfg = cfg or get_config()
        self._stop = threading.Event()
        self.connected = False
        self.alerts_received = 0
        self.last_error = ""
        self.last_alert_at: Optional[float] = None

    @abstractmethod
    def connect(self) -> None:
        """Attach to the alert source. Raise on unrecoverable failure."""

    @abstractmethod
    def alerts(self) -> Iterator[Dict[str, Any]]:
        """Yield normalised alert dictionaries until :meth:`close`."""

    def close(self) -> None:
        self._stop.set()
        self.connected = False

    @property
    def stopped(self) -> bool:
        return self._stop.is_set()

    def status(self) -> Dict[str, Any]:
        return {
            "transport": self.transport,
            "connected": self.connected,
            "mode": str(self.source_mode),
            "alerts": self.alerts_received,
            "last_alert_at": self.last_alert_at,
            "last_error": self.last_error,
        }


# =========================================================================== #
# Real transports
# =========================================================================== #
class SnortSocketClient(BaseSnortClient):
    """Reads Snort's binary alert records from a Unix or TCP socket."""

    source_mode = SourceMode.REAL

    def __init__(self, cfg: Optional[AppConfig] = None):
        super().__init__(cfg)
        self._socket: Optional[socket.socket] = None
        self.path = ""

    def connect(self) -> None:
        integrations = self.cfg.integrations
        self._stop.clear()

        # Unix domain socket -- the canonical Snort transport.
        unix_path = integrations.snort_unix_socket
        if hasattr(socket, "AF_UNIX") and unix_path and os.path.exists(unix_path):
            try:
                sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
                sock.settimeout(2.0)
                sock.connect(unix_path)
                self._socket = sock
                self.transport = "unix-socket"
                self.path = unix_path
                self.connected = True
                log.info("Connected to Snort alert socket at %s", unix_path)
                return
            except OSError as exc:
                self.last_error = str(exc)

        # TCP relay -- how a Windows host or a remote sensor is consumed.
        target = integrations.snort_socket or ""
        if ":" in target and not target.startswith("\\\\"):
            host, _, port = target.rpartition(":")
            try:
                sock = socket.create_connection((host or "127.0.0.1", int(port)),
                                                timeout=5.0)
                sock.settimeout(2.0)
                self._socket = sock
                self.transport = "tcp-socket"
                self.path = target
                self.connected = True
                log.info("Connected to Snort alert relay at %s", target)
                return
            except (OSError, ValueError) as exc:
                self.last_error = str(exc)

        raise ToolUnavailable(
            "Could not reach the Snort alert socket",
            detail=self.last_error,
            hint="Configure Snort with 'output alert_unixsock' and point "
                 "[integrations] snort_unix_socket at the socket, or run a TCP "
                 "relay and set snort_socket = host:port.")

    def alerts(self) -> Iterator[Dict[str, Any]]:
        if self._socket is None:
            raise DetectionError("Snort client is not connected")
        while not self._stop.is_set():
            try:
                data = self._socket.recv(65535)
            except socket.timeout:
                continue
            except OSError as exc:
                if self._stop.is_set():
                    break
                self.last_error = str(exc)
                self.connected = False
                raise DetectionError("Snort alert socket closed",
                                     detail=str(exc)) from exc
            if not data:
                continue
            alert = self._parse(data)
            if alert:
                self.alerts_received += 1
                self.last_alert_at = time.time()
                yield alert

    def close(self) -> None:
        super().close()
        if self._socket is not None:
            try:
                self._socket.close()
            except OSError:
                pass
            self._socket = None

    @staticmethod
    def _parse(data: bytes) -> Optional[Dict[str, Any]]:
        """Decode a Snort Alertpkt record.

        Layout varies between builds, so anything past the alert message and
        event header is treated as best-effort. A record we cannot read is
        dropped with a debug log rather than raising.
        """
        if len(data) < ALERT_MSG_LEN:
            return None
        try:
            message = data[:ALERT_MSG_LEN].split(b"\x00", 1)[0].decode(
                "utf-8", errors="replace").strip()
            gid = sid = rev = classification = priority = 0
            if len(data) >= ALERT_MSG_LEN + EVENT_SIZE:
                fields = struct.unpack_from(EVENT_STRUCT, data, ALERT_MSG_LEN)
                gid, sid, rev, classification, priority = fields[:5]

            severity = severity_for_priority(priority or 3)
            category = categorise(message, "", sid)
            return {
                "source": "SNORT",
                "source_mode": str(SourceMode.REAL),
                "gid": int(gid) or 1,
                "sid": int(sid) or None,
                "rev": int(rev) or 1,
                "signature": message[:255] or "Snort alert",
                "classification": _classification_name(classification),
                "priority": int(priority) or 3,
                "severity": str(severity),
                "category": str(category),
                "protocol": "",
                "src_ip": "", "src_port": None,
                "dst_ip": "", "dst_port": None,
                "ts": datetime.now(),
                "raw": message[:1000],
            }
        except (struct.error, UnicodeDecodeError, IndexError) as exc:
            log.debug("Unparsable Snort record (%d bytes): %s", len(data), exc)
            return None


SNORT_CLASSIFICATIONS = {
    1: "Not Suspicious Traffic",
    2: "Unknown Traffic",
    3: "Potentially Bad Traffic",
    4: "Attempted Information Leak",
    5: "Information Leak",
    6: "Large Scale Information Leak",
    7: "Attempted Denial of Service",
    8: "Denial of Service",
    9: "Attempted User Privilege Gain",
    10: "Unsuccessful User Privilege Gain",
    11: "Successful User Privilege Gain",
    12: "Attempted Administrator Privilege Gain",
    13: "Successful Administrator Privilege Gain",
    14: "Decode of an RPC Query",
    15: "Executable Code was Detected",
    16: "A Suspicious String was Detected",
    17: "A Suspicious Filename was Detected",
    18: "An Attempted Login Using a Suspicious Username was Detected",
    19: "A System Call was Detected",
    20: "A TCP Connection was Detected",
    21: "A Network Trojan was Detected",
    22: "A Client was Using an Unusual Port",
    23: "Detection of a Network Scan",
    24: "Detection of a Denial of Service Attack",
    25: "Detection of a Non-Standard Protocol or Event",
    26: "Generic Protocol Command Decode",
    27: "Access to a Potentially Vulnerable Web Application",
    28: "Web Application Attack",
    29: "Misc Activity",
    30: "Misc Attack",
}


def _classification_name(code: int) -> str:
    return SNORT_CLASSIFICATIONS.get(int(code or 0), "Unknown Traffic")


class SnortLogTailClient(BaseSnortClient):
    """Tails an ``alert_fast`` log file.

    Works on every platform including Windows, where the Unix socket does not
    exist. Handles log rotation by detecting inode/size changes.
    """

    source_mode = SourceMode.REAL
    transport = "log-tail"

    def __init__(self, cfg: Optional[AppConfig] = None, path: str = ""):
        super().__init__(cfg)
        self.path = path or self.cfg.integrations.snort_alert_file
        self._handle = None
        self._position = 0

    def connect(self) -> None:
        if not self.path or not os.path.isfile(self.path):
            raise ToolUnavailable(
                "Snort alert log not found",
                detail=f"Path: {self.path or '(not configured)'}",
                hint="Set [integrations] snort_alert_file to the alert_fast "
                     "output file Snort writes.")
        self._stop.clear()
        self._handle = open(self.path, "r", encoding="utf-8", errors="replace")
        self._handle.seek(0, os.SEEK_END)     # only new alerts, not history
        self._position = self._handle.tell()
        self.connected = True
        log.info("Tailing Snort alert log at %s", self.path)

    def alerts(self) -> Iterator[Dict[str, Any]]:
        if self._handle is None:
            raise DetectionError("Snort log tail is not open")
        buffer: List[str] = []
        while not self._stop.is_set():
            line = self._handle.readline()
            if not line:
                self._check_rotation()
                self._stop.wait(0.4)
                continue
            line = line.strip()
            if not line:
                if buffer:
                    alert = parse_alert_fast(" ".join(buffer))
                    buffer = []
                    if alert:
                        self.alerts_received += 1
                        self.last_alert_at = time.time()
                        yield alert
                continue
            buffer.append(line)
            if "->" in line or line.endswith("]"):
                alert = parse_alert_fast(" ".join(buffer))
                if alert:
                    buffer = []
                    self.alerts_received += 1
                    self.last_alert_at = time.time()
                    yield alert

    def _check_rotation(self) -> None:
        try:
            if os.path.getsize(self.path) < self._position:
                log.info("Snort alert log rotated -- reopening")
                self._handle.close()
                self._handle = open(self.path, "r", encoding="utf-8",
                                    errors="replace")
                self._position = 0
            else:
                self._position = self._handle.tell()
        except OSError as exc:
            self.last_error = str(exc)

    def close(self) -> None:
        super().close()
        if self._handle is not None:
            try:
                self._handle.close()
            except OSError:
                pass
            self._handle = None


def parse_alert_fast(text: str) -> Optional[Dict[str, Any]]:
    """Parse one ``alert_fast`` record into the normalised alert dictionary."""
    match = ALERT_FAST_RE.search(text)
    if not match:
        return None
    groups = match.groupdict()

    ts = datetime.now()
    raw_ts = groups.get("ts") or ""
    for fmt in ("%m/%d-%H:%M:%S.%f", "%m/%d/%y-%H:%M:%S.%f", "%m/%d/%Y-%H:%M:%S.%f"):
        try:
            parsed = datetime.strptime(raw_ts, fmt)
            ts = parsed.replace(year=datetime.now().year) if fmt.startswith("%m/%d-") \
                else parsed
            break
        except ValueError:
            continue

    priority = int(groups.get("pri") or 3)
    signature = (groups.get("msg") or "").strip()
    classification = (groups.get("cls") or "").strip()
    sid = int(groups["sid"]) if groups.get("sid") else None

    return {
        "source": "SNORT",
        "source_mode": str(SourceMode.REAL),
        "gid": int(groups.get("gid") or 1),
        "sid": sid,
        "rev": int(groups.get("rev") or 1),
        "signature": signature[:255],
        "classification": classification[:128],
        "priority": priority,
        "severity": str(severity_for_priority(priority)),
        "category": str(categorise(signature, classification, sid)),
        "protocol": (groups.get("proto") or "").upper(),
        "src_ip": groups.get("src") or "",
        "src_port": int(groups["sport"]) if groups.get("sport") else None,
        "dst_ip": groups.get("dst") or "",
        "dst_port": int(groups["dport"]) if groups.get("dport") else None,
        "ts": ts,
        "raw": text[:1000],
    }


# =========================================================================== #
# Simulation
# =========================================================================== #
SIM_RULES = [
    # (sid, signature, classification, priority)
    (2001219, "ET SCAN Potential SSH Scan", "Attempted Information Leak", 2),
    (2002910, "ET SCAN Potential VNC Scan 5900-5920", "Attempted Information Leak", 2),
    (1000001, "SCAN nmap TCP SYN scan detected", "Detection of a Network Scan", 2),
    (1000002, "INDICATOR-SCAN SSH brute force login attempt",
     "Attempted Administrator Privilege Gain", 1),
    (1000003, "PROTOCOL-RDP repeated logon failure detected",
     "Attempted Administrator Privilege Gain", 1),
    (1000004, "DOS TCP SYN flood detected", "Attempted Denial of Service", 1),
    (1000005, "DOS ICMP echo request flood", "Attempted Denial of Service", 2),
    (1000006, "SQL injection attempt detected in HTTP query string",
     "Web Application Attack", 1),
    (1000007, "SHELLCODE x86 NOOP sled detected", "Executable Code was Detected", 1),
    (1000008, "SCAN ICMP ping sweep detected", "Attempted Information Leak", 3),
    (1000009, "MALWARE-CNC known command and control checkin",
     "A Network Trojan was Detected", 1),
    (1000010, "SPOOF ARP cache poisoning attempt", "Attempted Denial of Service", 1),
    (1000011, "POLICY-OTHER cleartext telnet login observed", "Misc Activity", 3),
    (1000012, "PROTOCOL-DNS excessive TXT record queries", "Misc Attack", 2),
    (1000013, "FILE-IDENTIFY suspicious executable download", "Misc Attack", 2),
    (1000014, "PROTOCOL-FTP anonymous login accepted", "Misc Activity", 3),
    (1000015, "WEB-ATTACK directory traversal attempt", "Web Application Attack", 1),
    (1000016, "EXPLOIT-KIT landing page detected", "Misc Attack", 1),
]


class SimulatedSnortClient(BaseSnortClient):
    """Emits a realistic alert stream so IDS workflows can be taught offline."""

    source_mode = SourceMode.SIMULATED
    transport = "simulated"

    def __init__(self, cfg: Optional[AppConfig] = None, *,
                 rate_per_minute: float = 8.0, seed: Optional[int] = None,
                 subnet: str = "192.168.10"):
        super().__init__(cfg)
        self.rate = max(0.5, rate_per_minute)
        self.rng = random.Random(seed)
        self.subnet = subnet
        self.attackers = ["203.0.113.66", "198.51.100.24", f"{subnet}.21",
                          "45.83.64.19", "185.220.101.34"]
        self.targets = [f"{subnet}.{o}" for o in (1, 10, 11, 12, 20)]

    def connect(self) -> None:
        self._stop.clear()
        self.connected = True
        log.info("Simulated Snort client active (~%.0f alerts/minute)", self.rate)

    def alerts(self) -> Iterator[Dict[str, Any]]:
        interval = 60.0 / self.rate
        while not self._stop.is_set():
            # Jitter, and occasional bursts -- real attacks are not periodic.
            wait = self.rng.expovariate(1.0 / interval)
            if self._stop.wait(min(wait, 30.0)):
                break
            burst = self.rng.choices([1, 1, 1, 2, 5], weights=[60, 15, 10, 10, 5])[0]
            for _ in range(burst):
                if self._stop.is_set():
                    break
                self.alerts_received += 1
                self.last_alert_at = time.time()
                yield self._make_alert()

    def _make_alert(self) -> Dict[str, Any]:
        sid, signature, classification, priority = self.rng.choice(SIM_RULES)
        src = self.rng.choice(self.attackers)
        dst = self.rng.choice(self.targets)
        protocol = self.rng.choice(["TCP", "TCP", "TCP", "UDP", "ICMP"])
        dst_port = None if protocol == "ICMP" else self.rng.choice(
            [21, 22, 23, 80, 443, 445, 1433, 3306, 3389, 5900])
        return {
            "source": "SNORT",
            "source_mode": str(SourceMode.SIMULATED),
            "gid": 1, "sid": sid, "rev": 1,
            "signature": signature,
            "classification": classification,
            "priority": priority,
            "severity": str(severity_for_priority(priority)),
            "category": str(categorise(signature, classification, sid)),
            "protocol": protocol,
            "src_ip": src,
            "src_port": None if protocol == "ICMP" else self.rng.randint(1024, 65535),
            "dst_ip": dst,
            "dst_port": dst_port,
            "ts": datetime.now(),
            "raw": f"[**] [1:{sid}:1] {signature} [**] "
                   f"[Classification: {classification}] [Priority: {priority}] "
                   f"{{{protocol}}} {src} -> {dst}",
        }


# =========================================================================== #
# Factory
# =========================================================================== #
def snort_availability(cfg: Optional[AppConfig] = None) -> Dict[str, Any]:
    cfg = cfg or get_config()
    unix_path = cfg.integrations.snort_unix_socket
    alert_file = cfg.integrations.snort_alert_file
    return {
        "unix_socket": bool(hasattr(socket, "AF_UNIX") and unix_path
                            and os.path.exists(unix_path)),
        "unix_path": unix_path,
        "alert_file": bool(alert_file and os.path.isfile(alert_file)),
        "alert_file_path": alert_file,
        "tcp_target": cfg.integrations.snort_socket,
        "platform": sys.platform,
    }


def build_client(cfg: Optional[AppConfig] = None) -> BaseSnortClient:
    cfg = cfg or get_config()
    mode = (cfg.integrations.snort_mode or "auto").lower()

    if mode == "simulated":
        log.info("Snort client: simulation mode (configured)")
        return SimulatedSnortClient(cfg)

    errors: List[str] = []
    for factory in (SnortSocketClient, SnortLogTailClient):
        try:
            client = factory(cfg)
            client.connect()
            client.close()          # re-opened by the IDS engine on start
            client._stop.clear()
            log.info("Snort client: %s", client.transport)
            return factory(cfg)
        except (ToolUnavailable, DetectionError, OSError) as exc:
            errors.append(getattr(exc, "message", str(exc)))

    if mode == "real":
        raise ToolUnavailable(
            "No Snort alert source is reachable",
            detail="; ".join(errors),
            hint="Start Snort with an alert_unixsock or alert_fast output and "
                 "point AETHRA-SEC at it in config/settings.ini.")

    if not cfg.security.allow_simulated_mode:
        raise ToolUnavailable("No Snort alert source is reachable",
                              detail="; ".join(errors))

    log.warning("Snort unavailable (%s) -- using simulation mode", "; ".join(errors))
    return SimulatedSnortClient(cfg)
