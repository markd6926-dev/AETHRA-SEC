"""Packet capture sources.

:class:`PySharkSource` drives a live capture through PyShark (which drives
tshark). :class:`SimulatedSource` synthesises a plausible LAN conversation --
including deliberate attack patterns -- so the monitoring and detection pipeline
can be demonstrated and tested on a machine with no capture privileges.

Both yield the same normalised dictionary, so the capture engine, the detectors
and the UI never branch on which one is running.

Normalised packet::

    {ts, frame_number, src_ip, dst_ip, src_port, dst_port, protocol,
     highest_layer, length, ttl, tcp_flags, src_mac, dst_mac, info}
"""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import os
import re
import random
import shutil
import subprocess
import sys
import threading
import time
from abc import ABC, abstractmethod
from datetime import datetime, timedelta
from typing import Any, Dict, Iterator, List, Optional

from ...core.config import AppConfig, get_config
from ...core.constants import SourceMode
from ...core.exceptions import CaptureError, PrivilegeError, ToolUnavailable
from ...utils.netutils import (
    _tshark_interfaces,
    default_interface,
    local_ip,
    normalise_mac,
    resolve_capture_interface,
)

log = logging.getLogger(__name__)

try:  # pragma: no cover - environment dependent
    import pyshark as _pyshark

    PYSHARK_AVAILABLE = True
except Exception:  # pragma: no cover
    _pyshark = None
    PYSHARK_AVAILABLE = False


def find_tshark(explicit_path: str = "") -> str:
    if explicit_path and os.path.isfile(explicit_path):
        return explicit_path
    found = shutil.which("tshark")
    if found:
        return found
    for candidate in (
        r"C:\Program Files\Wireshark\tshark.exe",
        r"C:\Program Files (x86)\Wireshark\tshark.exe",
        "/usr/bin/tshark", "/usr/local/bin/tshark", "/opt/homebrew/bin/tshark",
    ):
        if os.path.isfile(candidate):
            return candidate
    return ""


def tshark_version(path: str = "") -> str:
    binary = path or find_tshark()
    if not binary:
        return ""
    try:
        proc = subprocess.run([binary, "-v"], capture_output=True, text=True,
                              timeout=10,
                              creationflags=(0x08000000 if sys.platform.startswith("win") else 0))
        first = (proc.stdout or proc.stderr).splitlines()
        return first[0][:64] if first else ""
    except Exception:
        return ""


def can_capture() -> bool:
    """Whether this process is likely permitted to capture packets."""
    if sys.platform.startswith("win"):
        return bool(find_tshark())      # Npcap handles privileges on Windows
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        return True
    # On Linux, dumpcap is usually setuid or has CAP_NET_RAW.
    dumpcap = shutil.which("dumpcap")
    if dumpcap:
        try:
            mode = os.stat(dumpcap).st_mode
            if mode & 0o4000:
                return True
        except OSError:
            pass
    return False


# =========================================================================== #
# Base
# =========================================================================== #
class BasePacketSource(ABC):
    source_mode: SourceMode = SourceMode.REAL

    def __init__(self, cfg: Optional[AppConfig] = None):
        self.cfg = cfg or get_config()
        self.interface = ""
        #: What the capture backend is given for :attr:`interface`. Equal to it
        #: everywhere except Windows, where tshark needs the NPF device path.
        self.capture_device = ""
        self.bpf_filter = ""
        self._stop = threading.Event()
        self.packets_seen = 0
        self.bytes_seen = 0
        self.last_error = ""

    @abstractmethod
    def open(self, interface: str = "", bpf_filter: str = "") -> None:
        """Prepare the source. Raise on unrecoverable failure."""

    @abstractmethod
    def packets(self) -> Iterator[Dict[str, Any]]:
        """Yield normalised packets until :meth:`close` is called."""

    def close(self) -> None:
        self._stop.set()

    @property
    def stopped(self) -> bool:
        return self._stop.is_set()

    @staticmethod
    def availability() -> Dict[str, Any]:
        binary = find_tshark()
        return {
            "library": PYSHARK_AVAILABLE,
            "binary": bool(binary),
            "path": binary,
            "version": tshark_version(binary) if binary else "",
            "privileged": can_capture(),
        }


# =========================================================================== #
# Real capture
# =========================================================================== #
def _ensure_event_loop() -> None:
    """Give the calling thread a current asyncio event loop.

    PySShark calls ``asyncio.get_event_loop_policy().get_event_loop()`` while
    building a capture. That used to create a loop on demand; Python 3.10
    deprecated it outside the main thread, 3.12 deprecated it everywhere, and
    from 3.14 it raises::

        RuntimeError: There is no current event loop in thread 'MainThread'.

    PyShark has not caught up, so the loop has to exist before it looks. Every
    thread needs its own -- a loop belongs to the thread that created it -- so
    this is called both where the capture is built and where it is read.
    """
    try:
        asyncio.get_event_loop_policy().get_event_loop()
    except RuntimeError:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        log.debug("Created an asyncio event loop for thread %r",
                  threading.current_thread().name)


def capture_selftest(interface: str = "", tshark_path: str = "",
                     seconds: int = 8) -> Dict[str, Any]:
    """Run tshark directly and report exactly what it does.

    When a capture yields nothing, the question is whether tshark can capture
    at all on this machine or whether the platform is driving it wrongly. This
    removes AETHRA-SEC, PyShark and asyncio from the picture and asks tshark
    on its own -- so the answer names the real culprit instead of implicating
    whichever layer is easiest to blame.
    """
    result: Dict[str, Any] = {
        "tshark": "", "version": "", "interfaces": [], "interface": interface,
        "device": "", "packets": 0, "returncode": None, "stderr": "",
        "verdict": "", "hint": "",
    }

    binary = find_tshark(tshark_path)
    result["tshark"] = binary
    if not binary:
        result["verdict"] = "tshark not found"
        result["hint"] = ("Install Wireshark and make sure tshark is on PATH, "
                          "or set [integrations] tshark_path in settings.ini.")
        return result
    result["version"] = tshark_version(binary)

    known = _tshark_interfaces(tshark_path)
    result["interfaces"] = [e["friendly"] or e["device"] for e in known]
    if not known:
        result["verdict"] = "tshark lists no capture interfaces"
        result["hint"] = ("On Windows this means Npcap is not installed or the "
                          "service is not running. Reinstall Wireshark and tick "
                          "Npcap. On Linux, grant dumpcap CAP_NET_RAW.")
        return result

    chosen = interface or default_interface()
    result["interface"] = chosen
    device = resolve_capture_interface(chosen, tshark_path)
    result["device"] = device

    if not any(device in (e["device"], e["friendly"]) for e in known):
        result["verdict"] = f"tshark has no interface called {chosen!r}"
        result["hint"] = "Choose one of the interfaces listed above."
        return result

    try:
        proc = subprocess.run(
            [binary, "-i", device, "-a", f"duration:{seconds}", "-c", "20",
             "-q", "-z", "io,stat,0"],
            capture_output=True, text=True, timeout=seconds + 20,
            creationflags=(0x08000000 if sys.platform.startswith("win") else 0))
    except subprocess.TimeoutExpired:
        result["verdict"] = "tshark did not exit"
        result["hint"] = "The adapter may be wedged; try another interface."
        return result

    result["returncode"] = proc.returncode
    result["stderr"] = (proc.stderr or "").strip()[:600]

    # tshark's own "N packets captured" is authoritative; the io,stat total
    # counts only what fell inside the stat interval and reads low.
    counted = re.search(r"(\d+)\s+packets? captured", proc.stderr or "")
    if counted:
        result["packets"] = int(counted.group(1))
    else:
        match = re.search(r"\|\s*<>\s*\|\s*(\d+)\s*\|", proc.stdout or "")
        result["packets"] = int(match.group(1)) if match else 0

    if proc.returncode != 0:
        result["verdict"] = "tshark failed to capture"
        low = result["stderr"].lower()
        if "permission" in low or "not allowed" in low or "access" in low:
            result["hint"] = ("Run as Administrator (Windows) or as root / with "
                              "CAP_NET_RAW on dumpcap (Linux).")
        elif "npf" in low or "npcap" in low or "no such" in low:
            result["hint"] = ("Npcap is not installed or not running. Reinstall "
                              "Wireshark with the Npcap option enabled.")
        else:
            result["hint"] = "See the tshark error above."
    elif result["packets"] == 0:
        result["verdict"] = "tshark ran cleanly but captured nothing"
        result["hint"] = (
            "The interface is real and permitted but produced no traffic. On "
            "Wi-Fi this is common: Npcap must be installed with WinPcap "
            "compatibility, and some wireless drivers will not capture in "
            "managed mode at all. Try a wired adapter, or generate traffic "
            "while the test runs.")
    else:
        result["verdict"] = "capture works"
        result["hint"] = ("tshark captured traffic on this interface, so live "
                          "monitoring should populate.")
    return result


class PySharkSource(BasePacketSource):
    source_mode = SourceMode.REAL

    def __init__(self, cfg: Optional[AppConfig] = None):
        super().__init__(cfg)
        if not PYSHARK_AVAILABLE:
            raise ToolUnavailable("pyshark is not installed",
                                  hint="pip install pyshark")
        self.binary = find_tshark(self.cfg.integrations.tshark_path)
        if not self.binary:
            raise ToolUnavailable(
                "tshark could not be found",
                hint="Install Wireshark (https://www.wireshark.org/download.html). "
                     "On Windows also install Npcap. Then restart AETHRA-SEC.")
        self._capture = None
        self._opened = False

    def open(self, interface: str = "", bpf_filter: str = "") -> None:
        self.interface = interface or self.cfg.integrations.capture_interface \
            or default_interface()
        # Kept apart deliberately: `interface` is what the operator chose and
        # what every label, log line and database row shows; `capture_device`
        # is what tshark is given. They differ on Windows.
        self.capture_device = resolve_capture_interface(
            self.interface, self.cfg.integrations.tshark_path)
        if self.capture_device != self.interface:
            log.debug("Capturing on %s (%s)", self.capture_device, self.interface)

        # Fail loudly on an interface tshark does not have. Left alone, tshark
        # accepts the name, captures nothing and never exits -- which the
        # console can only render as a working capture on a silent network.
        known = _tshark_interfaces(self.cfg.integrations.tshark_path)
        if known and not any(self.capture_device in (e["device"], e["friendly"])
                             for e in known):
            offered = ", ".join(sorted(
                {e["friendly"] or e["device"] for e in known})[:8])
            raise CaptureError(
                f"tshark cannot capture on '{self.interface}'",
                detail=f"Interfaces tshark offers: {offered}",
                hint="On Windows this usually means Npcap is not installed, "
                     "or the adapter is disconnected. Pick another interface "
                     "or reinstall Wireshark with Npcap.")

        self.bpf_filter = bpf_filter or self.cfg.integrations.capture_bpf
        self._stop.clear()

        if not can_capture():
            raise PrivilegeError(
                "Insufficient privileges to capture packets",
                detail=f"Cannot open interface '{self.interface}' for capture.",
                hint="On Windows, run AETHRA-SEC as Administrator with Npcap "
                     "installed. On Linux, run as root or grant CAP_NET_RAW to "
                     "dumpcap.")

        # The capture object is NOT built here. PyShark binds itself to the
        # asyncio event loop of whichever thread constructs it, and on Windows
        # that is a ProactorEventLoop whose IOCP belongs to that thread.
        # Building it here (on_start runs on the caller's thread) and reading
        # it from the capture reader thread does not raise -- it simply never
        # yields a packet, which is indistinguishable from a silent network.
        # It is built in packets(), on the thread that consumes it.
        self._capture = None
        self._opened = True

    def _build_capture(self):
        """Construct the PyShark capture. Call only from the reader thread."""
        _ensure_event_loop()
        try:
            return _pyshark.LiveCapture(
                interface=self.capture_device,
                bpf_filter=self.bpf_filter or None,
                tshark_path=self.binary,
                use_json=False,
                include_raw=False,
            )
        except Exception as exc:
            raise CaptureError("Failed to open the capture interface",
                               detail=str(exc)) from exc

    def packets(self) -> Iterator[Dict[str, Any]]:
        if not self._opened:
            raise CaptureError("Capture source is not open")
        # Built here, on the reader thread, so PyShark's event loop and the
        # thread that drives it are the same one.
        self._capture = self._build_capture()
        try:
            for raw in self._capture.sniff_continuously():
                if self._stop.is_set():
                    break
                parsed = self._normalise(raw)
                if parsed:
                    self.packets_seen += 1
                    self.bytes_seen += parsed.get("length", 0)
                    yield parsed
        except Exception as exc:
            if not self._stop.is_set():
                self.last_error = str(exc)
                log.error("Live capture ended unexpectedly: %s", exc)
                raise CaptureError("Live capture stopped", detail=str(exc)) from exc

    def close(self) -> None:
        super().close()
        self._opened = False
        if self._capture is not None:
            try:
                self._capture.close()
            except Exception:
                pass
            self._capture = None

    # ------------------------------------------------------- normalising --
    @staticmethod
    def _normalise(raw) -> Optional[Dict[str, Any]]:
        """Convert a PyShark packet into our flat dictionary.

        PyShark attribute access raises on any missing layer, so every read is
        guarded. A malformed packet is skipped rather than allowed to kill the
        capture loop.
        """
        try:
            highest = getattr(raw, "highest_layer", "") or ""
            transport = getattr(raw, "transport_layer", "") or ""
            length = int(getattr(raw, "length", 0) or 0)
            try:
                ts = raw.sniff_time
            except Exception:
                ts = datetime.now()

            src_ip = dst_ip = ""
            ttl = None
            if hasattr(raw, "ip"):
                src_ip = getattr(raw.ip, "src", "") or ""
                dst_ip = getattr(raw.ip, "dst", "") or ""
                try:
                    ttl = int(getattr(raw.ip, "ttl", 0) or 0) or None
                except (TypeError, ValueError):
                    ttl = None
            elif hasattr(raw, "ipv6"):
                src_ip = getattr(raw.ipv6, "src", "") or ""
                dst_ip = getattr(raw.ipv6, "dst", "") or ""
            elif hasattr(raw, "arp"):
                src_ip = getattr(raw.arp, "src_proto_ipv4", "") or ""
                dst_ip = getattr(raw.arp, "dst_proto_ipv4", "") or ""

            src_port = dst_port = None
            tcp_flags = ""
            if transport == "TCP" and hasattr(raw, "tcp"):
                src_port = _as_int(getattr(raw.tcp, "srcport", None))
                dst_port = _as_int(getattr(raw.tcp, "dstport", None))
                tcp_flags = _tcp_flags(raw.tcp)
            elif transport == "UDP" and hasattr(raw, "udp"):
                src_port = _as_int(getattr(raw.udp, "srcport", None))
                dst_port = _as_int(getattr(raw.udp, "dstport", None))

            src_mac = dst_mac = ""
            if hasattr(raw, "eth"):
                src_mac = normalise_mac(getattr(raw.eth, "src", "") or "")
                dst_mac = normalise_mac(getattr(raw.eth, "dst", "") or "")

            protocol = classify(highest, transport, src_port, dst_port,
                                hasattr(raw, "arp"), hasattr(raw, "icmp"))

            return {
                "ts": ts,
                "frame_number": _as_int(getattr(raw, "number", None)),
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_port": src_port,
                "dst_port": dst_port,
                "protocol": protocol,
                "highest_layer": highest,
                "length": length,
                "ttl": ttl,
                "tcp_flags": tcp_flags,
                "src_mac": src_mac,
                "dst_mac": dst_mac,
                "info": _summary(raw, protocol, src_port, dst_port),
            }
        except Exception:
            return None


def _as_int(value) -> Optional[int]:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _tcp_flags(tcp_layer) -> str:
    names = []
    for attribute, label in (
        ("flags_fin", "FIN"), ("flags_syn", "SYN"), ("flags_reset", "RST"),
        ("flags_push", "PSH"), ("flags_ack", "ACK"), ("flags_urg", "URG"),
    ):
        try:
            if str(getattr(tcp_layer, attribute, "0")) in ("1", "True", "true"):
                names.append(label)
        except Exception:
            continue
    if names:
        return ",".join(names)
    try:
        return str(getattr(tcp_layer, "flags", "") or "")
    except Exception:
        return ""


def classify(highest_layer: str, transport: str, src_port: Optional[int],
             dst_port: Optional[int], is_arp: bool = False,
             is_icmp: bool = False) -> str:
    """Map a packet to one of the protocol labels the UI groups by."""
    highest = (highest_layer or "").upper()
    if is_arp or highest == "ARP":
        return "ARP"
    if is_icmp or highest in ("ICMP", "ICMPV6"):
        return "ICMP"

    for label in ("HTTP", "DNS", "TLS", "SSL", "FTP", "SSH", "SMTP", "DHCP",
                  "NTP", "SMB", "SMB2", "RDP", "MQTT", "SNMP", "LDAP", "TELNET"):
        if label in highest:
            if label in ("TLS", "SSL"):
                return "HTTPS" if dst_port in (443, 8443) or src_port in (443, 8443) \
                    else "TLS"
            return "SMB" if label == "SMB2" else label

    ports = {p for p in (src_port, dst_port) if p}
    port_map = {
        80: "HTTP", 8080: "HTTP", 443: "HTTPS", 8443: "HTTPS",
        53: "DNS", 22: "SSH", 21: "FTP", 23: "TELNET", 25: "SMTP",
        587: "SMTP", 465: "SMTP", 67: "DHCP", 68: "DHCP", 123: "NTP",
        445: "SMB", 139: "SMB", 3389: "RDP", 161: "SNMP", 389: "LDAP",
    }
    for port in sorted(ports):
        if port in port_map:
            return port_map[port]

    return (transport or highest or "OTHER").upper()


def _summary(raw, protocol: str, src_port: Optional[int],
             dst_port: Optional[int]) -> str:
    try:
        if protocol == "DNS" and hasattr(raw, "dns"):
            name = getattr(raw.dns, "qry_name", "")
            return f"DNS query {name}"[:255] if name else "DNS"
        if protocol == "HTTP" and hasattr(raw, "http"):
            method = getattr(raw.http, "request_method", "")
            uri = getattr(raw.http, "request_uri", "")
            if method:
                return f"{method} {uri}"[:255]
            code = getattr(raw.http, "response_code", "")
            if code:
                return f"HTTP {code}"
        if protocol == "ARP" and hasattr(raw, "arp"):
            opcode = getattr(raw.arp, "opcode", "")
            return "ARP request" if str(opcode) == "1" else "ARP reply"
    except Exception:
        pass
    if src_port and dst_port:
        return f"{protocol} {src_port} -> {dst_port}"
    return protocol


# =========================================================================== #
# Simulation
# =========================================================================== #
class SimulatedSource(BasePacketSource):
    """Synthesises realistic LAN traffic, including scripted attacks.

    The generator produces a background of ordinary conversations and then, on
    a schedule, injects attack traffic that the heuristic detectors are meant to
    catch -- a port scan, a SYN flood, an SSH brute force, an ICMP flood and an
    ARP spoof. That makes the whole detection pipeline demonstrable in a lab
    without anyone having to attack anything.
    """

    source_mode = SourceMode.SIMULATED

    #: (start_second, duration_seconds, scenario)
    SCENARIOS = [
        (8, 12, "port_scan"),
        (30, 15, "ssh_brute_force"),
        (60, 14, "syn_flood"),
        (90, 10, "icmp_flood"),
        (115, 8, "arp_spoof"),
        (135, 12, "dns_tunnel"),
        (160, 14, "http_flood"),
        (190, 10, "exfiltration"),
    ]
    CYCLE_SECONDS = 220

    def __init__(self, cfg: Optional[AppConfig] = None, *,
                 rate: float = 45.0, seed: Optional[int] = None,
                 subnet: str = ""):
        super().__init__(cfg)
        self.rate = max(1.0, rate)
        self.rng = random.Random(seed)
        self._frame = 0
        self._started = 0.0
        base = subnet or _guess_subnet()
        self.hosts = [f"{base}.{octet}" for octet in
                      (1, 10, 11, 12, 20, 21, 22, 30, 40, 50)]
        self.gateway = self.hosts[0]
        self.servers = self.hosts[1:4]
        self.clients = self.hosts[4:]
        self.attacker_internal = self.hosts[5]
        self.attacker_external = "203.0.113.66"
        self.c2 = "45.83.64.19"
        self.external = ["8.8.8.8", "1.1.1.1", "142.250.185.78", "13.107.42.14",
                         "151.101.65.140", self.attacker_external]
        self._macs = {ip: self._random_mac() for ip in self.hosts}
        self._spoof_mac = self._random_mac()

    def open(self, interface: str = "", bpf_filter: str = "") -> None:
        self.interface = interface or "sim0"
        self.bpf_filter = bpf_filter
        self._stop.clear()
        self._started = time.time()
        log.info("Simulated packet source open on %s at ~%.0f pps",
                 self.interface, self.rate)

    def packets(self) -> Iterator[Dict[str, Any]]:
        interval = 1.0 / self.rate
        while not self._stop.is_set():
            cycle_position = (time.time() - self._started) % self.CYCLE_SECONDS
            scenario = self._active_scenario(cycle_position)

            batch = self._attack_batch(scenario) if scenario else [self._normal()]
            for packet in batch:
                if self._stop.is_set():
                    break
                self.packets_seen += 1
                self.bytes_seen += packet["length"]
                yield packet

            # Attacks are bursty; ordinary traffic is not.
            self._stop.wait(interval / (8.0 if scenario else 1.0))

    def _active_scenario(self, position: float) -> Optional[str]:
        for start, duration, name in self.SCENARIOS:
            if start <= position < start + duration:
                return name
        return None

    # --------------------------------------------------------- generators --
    def _packet(self, **kwargs) -> Dict[str, Any]:
        self._frame += 1
        packet = {
            "ts": datetime.now(),
            "frame_number": self._frame,
            "src_ip": "", "dst_ip": "", "src_port": None, "dst_port": None,
            "protocol": "TCP", "highest_layer": "TCP", "length": 64,
            "ttl": 64, "tcp_flags": "", "src_mac": "", "dst_mac": "",
            "info": "",
        }
        packet.update(kwargs)
        if not packet["src_mac"]:
            packet["src_mac"] = self._macs.get(packet["src_ip"], "")
        if not packet["dst_mac"]:
            packet["dst_mac"] = self._macs.get(packet["dst_ip"], "")
        if not packet["info"]:
            packet["info"] = _summary_text(packet)
        return packet

    def _normal(self) -> Dict[str, Any]:
        roll = self.rng.random()
        if roll < 0.30:                     # web browsing
            client = self.rng.choice(self.clients)
            return self._packet(
                src_ip=client, dst_ip=self.rng.choice(self.external),
                src_port=self.rng.randint(32768, 60999), dst_port=443,
                protocol="HTTPS", highest_layer="TLS",
                length=self.rng.choice([128, 517, 1420, 1514]),
                tcp_flags=self.rng.choice(["PSH,ACK", "ACK", "ACK"]), ttl=64)
        if roll < 0.45:                     # DNS
            return self._packet(
                src_ip=self.rng.choice(self.clients), dst_ip=self.gateway,
                src_port=self.rng.randint(32768, 60999), dst_port=53,
                protocol="DNS", highest_layer="DNS",
                length=self.rng.randint(70, 180), tcp_flags="", ttl=64,
                info=f"DNS query {self.rng.choice(['update.microsoft.com', 'github.com', 'pool.ntp.org', 'wpad.local', 'srv-web.lab'])}")
        if roll < 0.58:                     # SMB file access
            return self._packet(
                src_ip=self.rng.choice(self.clients), dst_ip=self.servers[0],
                src_port=self.rng.randint(32768, 60999), dst_port=445,
                protocol="SMB", highest_layer="SMB2",
                length=self.rng.choice([128, 256, 1024, 1514]),
                tcp_flags="PSH,ACK", ttl=128)
        if roll < 0.68:                     # internal HTTP
            return self._packet(
                src_ip=self.rng.choice(self.clients), dst_ip=self.servers[1],
                src_port=self.rng.randint(32768, 60999), dst_port=80,
                protocol="HTTP", highest_layer="HTTP",
                length=self.rng.choice([256, 512, 1420]),
                tcp_flags="PSH,ACK", ttl=64,
                info=f"GET /{self.rng.choice(['', 'index.html', 'api/status', 'assets/app.js'])}")
        if roll < 0.76:                     # SSH admin session
            return self._packet(
                src_ip=self.clients[0], dst_ip=self.servers[1],
                src_port=self.rng.randint(32768, 60999), dst_port=22,
                protocol="SSH", highest_layer="SSH",
                length=self.rng.choice([98, 148, 292]),
                tcp_flags="PSH,ACK", ttl=64)
        if roll < 0.83:                     # database
            return self._packet(
                src_ip=self.servers[1], dst_ip=self.servers[1],
                src_port=self.rng.randint(32768, 60999), dst_port=3306,
                protocol="TCP", highest_layer="MYSQL",
                length=self.rng.randint(80, 900), tcp_flags="PSH,ACK", ttl=64)
        if roll < 0.89:                     # ARP housekeeping
            src = self.rng.choice(self.hosts)
            return self._packet(
                src_ip=src, dst_ip=self.rng.choice(self.hosts),
                protocol="ARP", highest_layer="ARP", length=42,
                ttl=None, info="ARP request")
        if roll < 0.94:                     # ICMP
            return self._packet(
                src_ip=self.rng.choice(self.hosts), dst_ip=self.gateway,
                protocol="ICMP", highest_layer="ICMP", length=98, ttl=64,
                info="Echo (ping) request")
        if roll < 0.97:                     # NTP / DHCP background
            return self._packet(
                src_ip=self.rng.choice(self.clients), dst_ip=self.gateway,
                src_port=self.rng.randint(32768, 60999), dst_port=123,
                protocol="NTP", highest_layer="NTP", length=90, ttl=64)
        return self._packet(                # mail
            src_ip=self.servers[0], dst_ip=self.rng.choice(self.external),
            src_port=self.rng.randint(32768, 60999), dst_port=25,
            protocol="SMTP", highest_layer="SMTP",
            length=self.rng.randint(200, 1400), tcp_flags="PSH,ACK", ttl=64)

    def _attack_batch(self, scenario: str) -> List[Dict[str, Any]]:
        if scenario == "port_scan":
            target = self.servers[0]
            return [self._packet(
                src_ip=self.attacker_internal, dst_ip=target,
                src_port=self.rng.randint(40000, 60000),
                dst_port=self.rng.randint(1, 10000),
                protocol="TCP", highest_layer="TCP", length=58,
                tcp_flags="SYN", ttl=64, info="TCP SYN probe")
                for _ in range(6)]

        if scenario == "ssh_brute_force":
            return [self._packet(
                src_ip=self.attacker_external, dst_ip=self.servers[1],
                src_port=self.rng.randint(40000, 60000), dst_port=22,
                protocol="SSH", highest_layer="SSH", length=self.rng.choice([98, 130]),
                tcp_flags=self.rng.choice(["SYN", "PSH,ACK", "RST"]), ttl=52,
                info="SSH authentication attempt")
                for _ in range(5)]

        if scenario == "syn_flood":
            return [self._packet(
                src_ip=_random_public(self.rng), dst_ip=self.servers[1],
                src_port=self.rng.randint(1024, 65535), dst_port=443,
                protocol="TCP", highest_layer="TCP", length=54,
                tcp_flags="SYN", ttl=self.rng.choice([48, 52, 58, 121]),
                info="TCP SYN (no handshake completion)")
                for _ in range(14)]

        if scenario == "icmp_flood":
            return [self._packet(
                src_ip=self.attacker_external, dst_ip=self.gateway,
                protocol="ICMP", highest_layer="ICMP",
                length=self.rng.choice([1074, 1500]), ttl=51,
                info="Echo (ping) request")
                for _ in range(10)]

        if scenario == "arp_spoof":
            return [self._packet(
                src_ip=self.gateway, dst_ip=self.rng.choice(self.clients),
                src_mac=self._spoof_mac,
                protocol="ARP", highest_layer="ARP", length=42, ttl=None,
                info=f"ARP reply {self.gateway} is-at {self._spoof_mac} (gratuitous)")
                for _ in range(3)]

        if scenario == "dns_tunnel":
            return [self._packet(
                src_ip=self.clients[1], dst_ip=self.rng.choice(self.external[:2]),
                src_port=self.rng.randint(32768, 60999), dst_port=53,
                protocol="DNS", highest_layer="DNS",
                length=self.rng.randint(220, 380), ttl=64,
                info=f"DNS query {_random_label(self.rng, 52)}.tunnel.example.net TXT")
                for _ in range(4)]

        if scenario == "http_flood":
            return [self._packet(
                src_ip=self.attacker_external, dst_ip=self.servers[1],
                src_port=self.rng.randint(1024, 65535), dst_port=80,
                protocol="HTTP", highest_layer="HTTP", length=self.rng.randint(180, 420),
                tcp_flags="PSH,ACK", ttl=49,
                info="GET /search?q=" + _random_label(self.rng, 8))
                for _ in range(12)]

        if scenario == "exfiltration":
            return [self._packet(
                src_ip=self.clients[0], dst_ip=self.c2,
                src_port=self.rng.randint(32768, 60999), dst_port=443,
                protocol="HTTPS", highest_layer="TLS", length=1514,
                tcp_flags="PSH,ACK", ttl=64,
                info="TLS application data (large outbound transfer)")
                for _ in range(9)]

        return [self._normal()]

    def _random_mac(self) -> str:
        return normalise_mac(":".join(
            f"{self.rng.randint(0, 255):02X}" for _ in range(6)))


def _random_public(rng: random.Random) -> str:
    return f"{rng.randint(1, 223)}.{rng.randint(0, 255)}." \
           f"{rng.randint(0, 255)}.{rng.randint(1, 254)}"


def _random_label(rng: random.Random, length: int) -> str:
    alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
    return "".join(rng.choice(alphabet) for _ in range(length))


def _summary_text(packet: Dict[str, Any]) -> str:
    if packet["src_port"] and packet["dst_port"]:
        return f"{packet['protocol']} {packet['src_port']} -> {packet['dst_port']}"
    return packet["protocol"]


def _guess_subnet() -> str:
    try:
        ip = ipaddress.ip_address(local_ip())
        return ".".join(str(ip).split(".")[:3])
    except ValueError:
        return "192.168.10"


# =========================================================================== #
# Factory
# =========================================================================== #
def build_source(cfg: Optional[AppConfig] = None) -> BasePacketSource:
    cfg = cfg or get_config()
    mode = (cfg.integrations.capture_mode or "auto").lower()

    if mode == "simulated":
        log.info("Packet source: simulation mode (configured)")
        return SimulatedSource(cfg)

    try:
        source = PySharkSource(cfg)
        if not can_capture():
            raise PrivilegeError("Capture privileges unavailable")
        log.info("Packet source: live capture via %s", source.binary)
        return source
    except (ToolUnavailable, PrivilegeError, CaptureError) as exc:
        if mode == "real":
            raise
        if not cfg.security.allow_simulated_mode:
            raise
        log.warning("Live capture unavailable (%s) -- using simulation mode",
                    getattr(exc, "message", exc))
        return SimulatedSource(cfg)
