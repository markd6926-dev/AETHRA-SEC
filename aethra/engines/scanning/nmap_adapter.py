"""Nmap integration.

Three layers, so that a missing binary degrades instead of failing:

1. :class:`NmapAdapter` -- wraps ``python-nmap`` when the library and the
   ``nmap`` binary are both present.
2. :class:`SimulatedNmapAdapter` -- produces structurally identical results from
   a deterministic model of a lab network, so the workflow can be taught and
   the UI exercised on a machine with nothing installed.
3. :func:`build_adapter` -- picks between them according to configuration and
   what is actually available.

Both adapters return the same dictionary shape, so nothing downstream needs to
know which one ran. What did run is recorded on every scan as ``source_mode``,
and the UI badges it, because a student must never mistake simulated output for
a real observation.
"""
from __future__ import annotations

import logging
import os
import random
import re
import shutil
import subprocess
import sys
import time
from abc import ABC, abstractmethod
from typing import Any, Callable, Dict, List, Optional

from ...core.config import AppConfig, get_config
from ...core.constants import SourceMode, WELL_KNOWN_PORTS
from ...core.exceptions import ScanError, ToolUnavailable
from ...utils.netutils import expand_cidr, normalise_mac, vendor_for_mac
from . import risk

log = logging.getLogger(__name__)

try:  # pragma: no cover - environment dependent
    import nmap as _nmap

    PYTHON_NMAP_AVAILABLE = True
except Exception:  # pragma: no cover
    _nmap = None
    PYTHON_NMAP_AVAILABLE = False


ProgressCallback = Callable[[str, float], None]


def find_nmap(explicit_path: str = "") -> str:
    """Locate the nmap binary, checking the usual Windows install locations."""
    if explicit_path and os.path.isfile(explicit_path):
        return explicit_path
    found = shutil.which("nmap")
    if found:
        return found
    for candidate in (
        r"C:\Program Files (x86)\Nmap\nmap.exe",
        r"C:\Program Files\Nmap\nmap.exe",
        "/usr/bin/nmap", "/usr/local/bin/nmap", "/opt/homebrew/bin/nmap",
    ):
        if os.path.isfile(candidate):
            return candidate
    return ""


def nmap_version(path: str = "") -> str:
    binary = path or find_nmap()
    if not binary:
        return ""
    try:
        proc = subprocess.run([binary, "--version"], capture_output=True,
                              text=True, timeout=10,
                              creationflags=(0x08000000 if sys.platform.startswith("win") else 0))
        match = re.search(r"Nmap version ([\d.]+)", proc.stdout)
        return match.group(1) if match else proc.stdout.splitlines()[0][:32]
    except Exception:
        return ""


def has_privileges() -> bool:
    """True when the process can run SYN scans / OS detection."""
    if sys.platform.startswith("win"):
        try:
            import ctypes

            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return hasattr(os, "geteuid") and os.geteuid() == 0


# =========================================================================== #
# Base
# =========================================================================== #
class BaseNmapAdapter(ABC):
    source_mode: SourceMode = SourceMode.REAL

    def __init__(self, cfg: Optional[AppConfig] = None):
        self.cfg = cfg or get_config()
        self._cancelled = False

    @abstractmethod
    def scan(self, target: str, arguments: str,
             progress: Optional[ProgressCallback] = None) -> Dict[str, Any]:
        """Run a scan and return a normalised result dictionary.

        Shape::

            {
              "command_line": str,
              "nmap_version": str,
              "source_mode": "REAL" | "SIMULATED",
              "duration": float,
              "hosts": [ {ip_address, hostname, mac_address, vendor, state,
                          latency_ms, os_name, os_accuracy,
                          ports: [ {port_number, protocol, state, service_name,
                                    product, version, extra_info, cpe, reason} ],
                          closed_ports, filtered_ports} ]
            }
        """

    def cancel(self) -> None:
        self._cancelled = True

    @property
    def cancelled(self) -> bool:
        return self._cancelled

    @staticmethod
    def availability() -> Dict[str, Any]:
        binary = find_nmap()
        return {
            "library": PYTHON_NMAP_AVAILABLE,
            "binary": bool(binary),
            "path": binary,
            "version": nmap_version(binary) if binary else "",
            "privileged": has_privileges(),
        }


# =========================================================================== #
# Real
# =========================================================================== #
class NmapAdapter(BaseNmapAdapter):
    source_mode = SourceMode.REAL

    def __init__(self, cfg: Optional[AppConfig] = None):
        super().__init__(cfg)
        if not PYTHON_NMAP_AVAILABLE:
            raise ToolUnavailable(
                "python-nmap is not installed",
                hint="pip install python-nmap")
        self.binary = find_nmap(self.cfg.integrations.nmap_path)
        if not self.binary:
            raise ToolUnavailable(
                "The nmap binary could not be found",
                hint="Install Nmap from https://nmap.org/download.html and ensure "
                     "it is on PATH, or set [integrations] nmap_path.")
        self.version = nmap_version(self.binary)
        self._scanner = _nmap.PortScanner(nmap_search_path=(self.binary,))

    def scan(self, target: str, arguments: str,
             progress: Optional[ProgressCallback] = None) -> Dict[str, Any]:
        started = time.time()
        if progress:
            progress("Starting Nmap", 2.0)

        # OS detection and SYN scanning need raw sockets. Rather than fail at
        # the end, drop the privileged flags and tell the operator why.
        effective_args = arguments
        downgraded = ""
        if not has_privileges():
            for flag in ("-O", "-sS", "-sU", "--osscan-guess", "-A"):
                if flag in effective_args:
                    effective_args = effective_args.replace(flag, "").strip()
                    downgraded = flag if not downgraded else downgraded + " " + flag
            if downgraded:
                effective_args = ("-sT " + effective_args).strip()
                log.warning("Not running with privileges -- removed %s and using "
                            "TCP connect scan instead", downgraded)

        try:
            if progress:
                progress("Scanning (this may take a while)", 10.0)
            self._scanner.scan(hosts=target, arguments=effective_args,
                               timeout=self.cfg.integrations.scan_timeout)
        except Exception as exc:  # python-nmap raises several distinct types
            raise ScanError(
                "Nmap execution failed",
                detail=str(exc),
                hint="Verify the target expression and that Nmap can run from a "
                     "terminal with the same arguments.") from exc

        if progress:
            progress("Parsing results", 70.0)

        hosts: List[Dict[str, Any]] = []
        for ip in self._scanner.all_hosts():
            if self._cancelled:
                break
            hosts.append(self._parse_host(ip))

        duration = time.time() - started
        if progress:
            progress("Complete", 100.0)

        result = {
            "command_line": self._safe_command(),
            "nmap_version": self.version,
            "source_mode": str(self.source_mode),
            "duration": duration,
            "hosts": hosts,
        }
        if downgraded:
            result["warning"] = (
                f"Ran without Administrator privileges: {downgraded} was removed "
                "and a TCP connect scan used instead. OS detection is unavailable.")
        return result

    def _safe_command(self) -> str:
        try:
            return str(self._scanner.command_line())[:500]
        except Exception:
            return ""

    def _parse_host(self, ip: str) -> Dict[str, Any]:
        entry = self._scanner[ip]
        hostname = ""
        try:
            hostname = entry.hostname() or ""
        except Exception:
            pass

        mac, vendor = "", ""
        addresses = entry.get("addresses", {}) or {}
        if "mac" in addresses:
            mac = normalise_mac(addresses["mac"])
            vendors = entry.get("vendor", {}) or {}
            vendor = vendors.get(addresses["mac"], "") or vendor_for_mac(mac)

        os_name, os_accuracy = "", None
        osmatch = entry.get("osmatch") or []
        if osmatch:
            os_name = osmatch[0].get("name", "")
            try:
                os_accuracy = int(osmatch[0].get("accuracy", 0))
            except (TypeError, ValueError):
                os_accuracy = None

        latency = None
        try:
            latency = float(entry.get("status", {}).get("reason_ttl") or 0) or None
        except (TypeError, ValueError):
            latency = None

        ports: List[Dict[str, Any]] = []
        closed = filtered = 0
        for protocol in entry.all_protocols():
            for port_number in sorted(entry[protocol].keys()):
                info = entry[protocol][port_number]
                state = info.get("state", "")
                if state == "closed":
                    closed += 1
                    continue
                if state in ("filtered", "closed|filtered"):
                    filtered += 1
                    continue
                ports.append({
                    "port_number": int(port_number),
                    "protocol": protocol,
                    "state": state or "open",
                    "reason": info.get("reason", ""),
                    "service_name": info.get("name", ""),
                    "product": info.get("product", ""),
                    "version": info.get("version", ""),
                    "extra_info": info.get("extrainfo", ""),
                    "cpe": info.get("cpe", ""),
                    "tunnel": info.get("tunnel", ""),
                    "script_output": _script_text(info),
                })

        return {
            "ip_address": ip,
            "hostname": hostname,
            "mac_address": mac,
            "vendor": vendor,
            "state": entry.state(),
            "latency_ms": latency,
            "os_name": os_name,
            "os_accuracy": os_accuracy,
            "ports": ports,
            "closed_ports": closed,
            "filtered_ports": filtered,
            "scripts": entry.get("hostscript", []),
        }


def _script_text(info: Dict[str, Any]) -> str:
    """Flatten NSE script output attached to a port."""
    scripts = info.get("script") or {}
    if not isinstance(scripts, dict):
        return ""
    return "\n".join(f"[{name}] {output}" for name, output in scripts.items())[:4000]


# =========================================================================== #
# Simulated
# =========================================================================== #
SIM_PROFILES = [
    # (hostname pattern, os, device type, ports)
    ("gw-{n}", "Ubiquiti EdgeOS 2.0.9", "router",
     [(22, "ssh", "OpenSSH", "8.2p1"), (53, "domain", "dnsmasq", "2.80"),
      (80, "http", "lighttpd", "1.4.55"), (443, "https", "lighttpd", "1.4.55")]),
    ("srv-web-{n}", "Ubuntu 22.04.3 LTS", "server",
     [(22, "ssh", "OpenSSH", "8.9p1"), (80, "http", "Apache httpd", "2.4.52"),
      (443, "https", "Apache httpd", "2.4.52"), (3306, "mysql", "MySQL", "8.0.32")]),
    ("srv-file-{n}", "Windows Server 2019 Standard", "server",
     [(135, "msrpc", "Microsoft Windows RPC", ""),
      (139, "netbios-ssn", "Microsoft Windows netbios-ssn", ""),
      (445, "microsoft-ds", "Windows Server 2019 microsoft-ds", ""),
      (3389, "ms-wbt-server", "Microsoft Terminal Services", "")]),
    ("srv-legacy-{n}", "Windows Server 2008 R2 SP1", "server",
     [(21, "ftp", "Microsoft ftpd", ""), (23, "telnet", "Microsoft Telnet service", ""),
      (135, "msrpc", "Microsoft Windows RPC", ""),
      (445, "microsoft-ds", "Windows Server 2008 R2 microsoft-ds", ""),
      (1433, "ms-sql-s", "Microsoft SQL Server", "2008 R2")]),
    ("ws-{n}", "Windows 11 Pro 22H2", "workstation",
     [(135, "msrpc", "Microsoft Windows RPC", ""),
      (445, "microsoft-ds", "Windows 11 microsoft-ds", "")]),
    ("ws-{n}", "Windows 10 Pro 21H2", "workstation",
     [(135, "msrpc", "Microsoft Windows RPC", ""),
      (445, "microsoft-ds", "Windows 10 microsoft-ds", ""),
      (5900, "vnc", "RealVNC Enterprise", "5.3.2")]),
    ("iot-{n}", "Raspbian GNU/Linux 11", "iot",
     [(22, "ssh", "OpenSSH", "8.4p1"), (1883, "mqtt", "Mosquitto", "2.0.11")]),
    ("prn-{n}", "HP LaserJet Pro firmware", "printer",
     [(80, "http", "HP Embedded Web Server", ""), (161, "snmp", "SNMPv1 agent", ""),
      (631, "ipp", "HP IPP", ""), (9100, "jetdirect", "HP JetDirect", "")]),
    ("nas-{n}", "Synology DSM 7.1", "storage",
     [(22, "ssh", "OpenSSH", "8.2p1"), (139, "netbios-ssn", "Samba smbd", "4.15.13"),
      (445, "microsoft-ds", "Samba smbd", "4.15.13"),
      (5000, "http", "Synology DSM", "7.1"), (5001, "https", "Synology DSM", "7.1")]),
    ("dev-{n}", "Debian GNU/Linux 12", "server",
     [(22, "ssh", "OpenSSH", "9.2p1"), (5432, "postgresql", "PostgreSQL", "15.4"),
      (6379, "redis", "Redis key-value store", "7.0.11"),
      (8080, "http-proxy", "nginx", "1.22.1")]),
]

SIM_MAC_PREFIXES = ["00:0C:29", "08:00:27", "00:15:5D", "B8:27:EB", "F0:9F:C2",
                    "00:50:56", "B4:B6:86", "00:14:22", "D8:5D:E2", "3C:97:0E"]


class SimulatedNmapAdapter(BaseNmapAdapter):
    """Deterministic scan simulator for labs without Nmap or without a network.

    Output is seeded from the target string, so scanning ``192.168.1.0/24``
    twice returns the same network -- which is what makes the scan-comparison
    feature demonstrable without real hardware.
    """

    source_mode = SourceMode.SIMULATED

    def __init__(self, cfg: Optional[AppConfig] = None, seed: Optional[int] = None):
        super().__init__(cfg)
        self.seed = seed
        self.version = "7.94 (simulated)"

    def scan(self, target: str, arguments: str,
             progress: Optional[ProgressCallback] = None) -> Dict[str, Any]:
        started = time.time()
        rng = random.Random(self.seed if self.seed is not None
                            else hash(target.strip()) & 0xFFFFFFFF)

        addresses = self._resolve_targets(target, rng)
        discovery_only = "-sn" in arguments
        with_version = "-sV" in arguments or "-A" in arguments
        with_os = "-O" in arguments or "-A" in arguments

        hosts: List[Dict[str, Any]] = []
        total = max(1, len(addresses))
        for index, ip in enumerate(addresses):
            if self._cancelled:
                break
            if progress:
                progress(f"Scanning {ip}", 5 + (index / total) * 90)
            # Simulate per-host scan latency so the progress bar behaves like
            # the real thing rather than completing instantly.
            time.sleep(min(0.06, 2.0 / total))

            if rng.random() > 0.72:          # not every address answers
                continue

            pattern, os_name, device_type, port_spec = rng.choice(SIM_PROFILES)
            host_number = ip.rsplit(".", 1)[-1]
            mac = self._mac(rng)
            ports: List[Dict[str, Any]] = []
            if not discovery_only:
                for number, service, product, version in port_spec:
                    if rng.random() < 0.12:   # some services are down
                        continue
                    ports.append({
                        "port_number": number,
                        "protocol": "tcp",
                        "state": "open",
                        "reason": "syn-ack",
                        "service_name": service,
                        "product": product if with_version else "",
                        "version": version if with_version else "",
                        "extra_info": "",
                        "cpe": "",
                        "tunnel": "ssl" if number in (443, 5001, 8443) else "",
                        "script_output": "",
                    })

            hosts.append({
                "ip_address": ip,
                "hostname": pattern.format(n=host_number),
                "mac_address": mac,
                "vendor": vendor_for_mac(mac),
                "state": "up",
                "latency_ms": round(rng.uniform(0.2, 12.0), 2),
                "os_name": os_name if (with_os or not discovery_only) else "",
                "os_accuracy": rng.randint(85, 99) if with_os else None,
                "ports": ports,
                "closed_ports": rng.randint(80, 190) if not discovery_only else 0,
                "filtered_ports": rng.randint(0, 15) if not discovery_only else 0,
                "device_type": device_type,
                "scripts": [],
            })

        if progress:
            progress("Complete", 100.0)

        return {
            "command_line": f"nmap {arguments} {target}  [SIMULATED]",
            "nmap_version": self.version,
            "source_mode": str(self.source_mode),
            "duration": time.time() - started,
            "hosts": hosts,
            "warning": (
                "Simulation mode: these results were generated by AETHRA-SEC, not "
                "observed on the network. Install Nmap for real assessments."),
        }

    def _resolve_targets(self, target: str, rng: random.Random) -> List[str]:
        addresses: List[str] = []
        for token in re.split(r"[,\s]+", target.strip()):
            if not token:
                continue
            if "/" in token:
                addresses.extend(expand_cidr(token, limit=64))
            elif re.match(r"^\d{1,3}(\.\d{1,3}){3}-\d{1,3}$", token):
                base, end = token.rsplit("-", 1)
                prefix, start = base.rsplit(".", 1)
                for octet in range(int(start), min(int(end), 254) + 1):
                    addresses.append(f"{prefix}.{octet}")
            else:
                addresses.append(token)
        if not addresses:
            addresses = [f"192.168.1.{i}" for i in range(1, 25)]
        return addresses[:64]

    @staticmethod
    def _mac(rng: random.Random) -> str:
        prefix = rng.choice(SIM_MAC_PREFIXES)
        suffix = ":".join(f"{rng.randint(0, 255):02X}" for _ in range(3))
        return f"{prefix}:{suffix}"


# =========================================================================== #
# Factory
# =========================================================================== #
def build_adapter(cfg: Optional[AppConfig] = None) -> BaseNmapAdapter:
    """Return the best available adapter for the configured mode."""
    cfg = cfg or get_config()
    mode = (cfg.integrations.nmap_mode or "auto").lower()

    if mode == "simulated":
        log.info("Nmap adapter: simulation mode (configured)")
        return SimulatedNmapAdapter(cfg)

    try:
        adapter = NmapAdapter(cfg)
        log.info("Nmap adapter: real (nmap %s at %s)", adapter.version, adapter.binary)
        return adapter
    except ToolUnavailable as exc:
        if mode == "real":
            raise
        if not cfg.security.allow_simulated_mode:
            raise
        log.warning("Nmap unavailable (%s) -- using simulation mode", exc.message)
        return SimulatedNmapAdapter(cfg)
