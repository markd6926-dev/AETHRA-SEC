"""Networking helpers: address maths, target parsing, interface discovery."""
from __future__ import annotations

import ipaddress
import os
import re
import shutil
import socket
import subprocess
import sys
from typing import Dict, Iterable, List, Optional, Tuple

from ..core.constants import WELL_KNOWN_PORTS

MAC_RE = re.compile(r"^([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$")

# Trimmed OUI table -- enough to make the host inventory readable in a lab.
OUI_VENDORS = {
    "00:0C:29": "VMware", "00:50:56": "VMware", "00:05:69": "VMware",
    "08:00:27": "Oracle VirtualBox", "0A:00:27": "Oracle VirtualBox",
    "52:54:00": "QEMU/KVM", "00:16:3E": "Xen",
    "00:15:5D": "Microsoft Hyper-V", "00:03:FF": "Microsoft",
    "B8:27:EB": "Raspberry Pi", "DC:A6:32": "Raspberry Pi", "E4:5F:01": "Raspberry Pi",
    "00:1A:11": "Google", "3C:5A:B4": "Google",
    "F0:9F:C2": "Ubiquiti", "24:A4:3C": "Ubiquiti",
    "00:1B:63": "Apple", "AC:BC:32": "Apple", "F0:18:98": "Apple",
    "00:26:BB": "Apple", "8C:85:90": "Apple",
    "00:1D:7E": "Cisco-Linksys", "00:23:04": "Cisco", "00:0A:F7": "Broadcom",
    "D8:5D:E2": "TP-Link", "50:C7:BF": "TP-Link", "A4:2B:B0": "TP-Link",
    "00:E0:4C": "Realtek", "00:1E:58": "D-Link", "00:24:01": "D-Link",
    "00:1F:3B": "Intel", "3C:97:0E": "Intel", "94:C6:91": "Intel",
    "00:21:6A": "Intel", "B4:B6:86": "HP", "00:1B:78": "HP",
    "00:14:22": "Dell", "18:03:73": "Dell", "F8:BC:12": "Dell",
    "00:09:0F": "Fortinet", "00:1C:23": "Dell", "5C:F9:DD": "Dell",
}


# --------------------------------------------------------------------------- #
# Validation
# --------------------------------------------------------------------------- #
def is_valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip())
        return True
    except ValueError:
        return False


def is_valid_cidr(value: str) -> bool:
    try:
        ipaddress.ip_network(value.strip(), strict=False)
        return True
    except ValueError:
        return False


def is_valid_mac(value: str) -> bool:
    return bool(value and MAC_RE.match(value.strip()))


def is_private(ip: str) -> bool:
    """Python's own notion of "private", which includes special-purpose blocks."""
    try:
        return ipaddress.ip_address(ip.strip()).is_private
    except ValueError:
        return False


#: Blocks that genuinely represent "inside the monitored network".
#: Deliberately narrower than :func:`is_private`: Python's ``is_private`` also
#: covers the documentation/test ranges (192.0.2.0/24, 198.51.100.0/24,
#: 203.0.113.0/24), which every textbook and lab exercise uses to represent an
#: *external* attacker. Treating those as internal would flip the risk
#: calculation on exactly the addresses a student is most likely to use.
_INTERNAL_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("::1/128"),
]


def is_internal(ip: str) -> bool:
    """True when the address belongs to the monitored (RFC 1918-style) network."""
    try:
        address = ipaddress.ip_address(str(ip).strip())
    except (ValueError, AttributeError):
        return False
    return any(address in network for network in _INTERNAL_NETWORKS
               if network.version == address.version)


def is_external(ip: str) -> bool:
    return bool(ip) and not is_internal(ip)


def is_multicast(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip.strip()).is_multicast
    except ValueError:
        return False


def normalise_mac(value: str) -> str:
    if not value:
        return ""
    cleaned = re.sub(r"[^0-9A-Fa-f]", "", value)
    if len(cleaned) != 12:
        return value.strip().upper()
    return ":".join(cleaned[i:i + 2] for i in range(0, 12, 2)).upper()


def vendor_for_mac(mac: str) -> str:
    mac = normalise_mac(mac)
    if len(mac) < 8:
        return ""
    return OUI_VENDORS.get(mac[:8], "")


# --------------------------------------------------------------------------- #
# Target parsing
# --------------------------------------------------------------------------- #
def parse_target(target: str) -> Tuple[bool, str]:
    """Validate an Nmap target expression.

    Accepts a single IP, hostname, CIDR block, dashed range
    (``192.168.1.1-50``) or a comma/space separated list of those.
    Returns ``(ok, message)``.
    """
    target = (target or "").strip()
    if not target:
        return False, "Target must not be empty"
    if len(target) > 512:
        return False, "Target expression is too long"
    if re.search(r"[;&|`$<>\n\r\\\"']", target):
        return False, "Target contains shell metacharacters"

    tokens = [t for t in re.split(r"[,\s]+", target) if t]
    for token in tokens:
        if is_valid_ip(token) or is_valid_cidr(token):
            continue
        if re.match(r"^\d{1,3}(\.\d{1,3}){3}-\d{1,3}$", token):
            continue
        if re.match(r"^\d{1,3}(\.\d{1,3}){0,2}(\.\d{1,3}(-\d{1,3})?)?$", token):
            continue  # partial octet ranges such as 192.168.1-3.1-20
        if re.match(r"^[A-Za-z0-9]([A-Za-z0-9\-\.]{0,251}[A-Za-z0-9])?$", token):
            continue  # hostname
        return False, f"'{token}' is not a valid IP, range, CIDR or hostname"
    return True, "OK"


def expand_cidr(cidr: str, limit: int = 1024) -> List[str]:
    try:
        network = ipaddress.ip_network(cidr.strip(), strict=False)
    except ValueError:
        return []
    hosts = network.hosts() if network.num_addresses > 2 else network
    return [str(h) for _, h in zip(range(limit), hosts)]


def count_targets(target: str) -> int:
    total = 0
    for token in re.split(r"[,\s]+", (target or "").strip()):
        if not token:
            continue
        if is_valid_cidr(token) and "/" in token:
            try:
                net = ipaddress.ip_network(token, strict=False)
                total += max(1, net.num_addresses - 2)
            except ValueError:
                total += 1
        elif re.match(r"^\d{1,3}(\.\d{1,3}){3}-\d{1,3}$", token):
            base, end = token.rsplit("-", 1)
            start = int(base.rsplit(".", 1)[1])
            total += max(1, int(end) - start + 1)
        else:
            total += 1
    return total


def parse_port_spec(spec: str) -> List[int]:
    """Turn ``"22,80,443,8000-8010"`` into a sorted list of port numbers."""
    ports: set[int] = set()
    for token in re.split(r"[,\s]+", (spec or "").strip()):
        if not token:
            continue
        if "-" in token:
            try:
                lo, hi = token.split("-", 1)
                lo_i, hi_i = int(lo), int(hi)
                if lo_i > hi_i:
                    lo_i, hi_i = hi_i, lo_i
                ports.update(p for p in range(lo_i, hi_i + 1) if 0 < p < 65536)
            except ValueError:
                continue
        else:
            try:
                port = int(token)
                if 0 < port < 65536:
                    ports.add(port)
            except ValueError:
                continue
    return sorted(ports)


def service_for_port(port: int, protocol: str = "tcp") -> str:
    if port in WELL_KNOWN_PORTS:
        return WELL_KNOWN_PORTS[port]
    try:
        return socket.getservbyport(int(port), protocol)
    except (OSError, ValueError, TypeError):
        return "unknown"


# --------------------------------------------------------------------------- #
# Local host information
# --------------------------------------------------------------------------- #
def local_ip() -> str:
    """Best-effort primary IPv4 address, without sending any traffic."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("10.255.255.255", 1))  # UDP connect: no packets on the wire
        return sock.getsockname()[0]
    except Exception:
        try:
            return socket.gethostbyname(socket.gethostname())
        except Exception:
            return "127.0.0.1"
    finally:
        sock.close()


def local_subnet(prefix: int = 24) -> str:
    ip = local_ip()
    try:
        return str(ipaddress.ip_network(f"{ip}/{prefix}", strict=False))
    except ValueError:
        return "192.168.1.0/24"


def hostname_for(ip: str, timeout: float = 0.5) -> str:
    original = socket.getdefaulttimeout()
    try:
        socket.setdefaulttimeout(timeout)
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return ""
    finally:
        socket.setdefaulttimeout(original)


def list_interfaces(tshark_path: str = "") -> List[Dict[str, str]]:
    """Enumerate capture interfaces.

    psutil supplies the addresses and link state; ``tshark -D`` supplies the
    identifier a capture actually needs. Each entry therefore carries both a
    ``name`` to show and a ``device`` to capture on, and on Windows those are
    not the same string. Always returns at least one entry so the capture view
    has something to bind to in simulation mode.
    """
    interfaces: List[Dict[str, str]] = []
    from_tshark = _tshark_interfaces(tshark_path)
    # Friendly name -> device, for the psutil entries below.
    by_friendly = {e["friendly"]: e["device"] for e in from_tshark if e["friendly"]}
    by_device = {e["device"]: e["device"] for e in from_tshark}
    try:
        import psutil  # type: ignore

        stats = psutil.net_if_stats()
        for name, addrs in psutil.net_if_addrs().items():
            ipv4 = next(
                (a.address for a in addrs if getattr(a, "family", None) == socket.AF_INET),
                "",
            )
            mac = next(
                (a.address for a in addrs
                 if str(getattr(a, "family", "")).endswith("AF_LINK")
                 or str(getattr(a, "family", "")).endswith("AF_PACKET")),
                "",
            )
            st = stats.get(name)
            interfaces.append({
                "name": name,
                # Empty when tshark does not know this interface -- a virtual
                # or disconnected adapter it cannot capture on.
                "device": by_friendly.get(name) or by_device.get(name, ""),
                "ip": ipv4,
                "mac": normalise_mac(mac),
                "up": "yes" if (st and st.isup) else "no",
                "speed": f"{st.speed} Mb/s" if st and st.speed else "",
            })
    except Exception:
        pass

    # Anything tshark can capture on that psutil did not report.
    known = {i["name"] for i in interfaces} | {i["device"] for i in interfaces if i["device"]}
    for entry in from_tshark:
        if entry["device"] in known or (entry["friendly"] and entry["friendly"] in known):
            continue
        interfaces.append({
            "name": entry["friendly"] or entry["device"],
            "device": entry["device"], "ip": "", "mac": "",
            "up": "yes", "speed": "",
        })

    if not interfaces:
        interfaces.append({
            "name": "sim0", "device": "", "ip": local_ip(), "mac": "",
            "up": "yes", "speed": "simulated",
        })
    return interfaces


def _resolve_tshark(explicit_path: str = "") -> str:
    """Locate tshark without importing the packet engine (which imports us)."""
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


def _tshark_interfaces(tshark_path: str = "") -> List[Dict[str, str]]:
    """Interfaces exactly as tshark names them.

    ``tshark -D`` prints one per line::

        1. \\Device\\NPF_{A1B2-...} (Wi-Fi)      Windows
        1. eth0                                  Linux

    The leading token is the identifier ``-i`` accepts; the parenthesised part
    is the friendly name Windows shows everywhere else. Both are needed --
    psutil reports only the friendly name, and passing that to tshark on
    Windows matches no interface, so the capture runs and returns nothing.
    """
    binary = _resolve_tshark(tshark_path)
    if not binary:
        return []
    try:
        proc = subprocess.run(
            [binary, "-D"], capture_output=True, text=True, timeout=8,
            creationflags=_no_window_flag(),
        )
        found: List[Dict[str, str]] = []
        for line in proc.stdout.splitlines():
            match = re.match(r"^\s*\d+\.\s+(\S+)(?:\s+\((.*)\))?\s*$", line.rstrip())
            if match:
                found.append({"device": match.group(1),
                              "friendly": (match.group(2) or "").strip()})
        return found
    except Exception:
        return []


def resolve_capture_interface(name: str, tshark_path: str = "") -> str:
    """Map a display name to the identifier tshark expects.

    On Linux the two are the same and this is a no-op. On Windows, "Wi-Fi"
    has to become ``\\Device\\NPF_{...}`` or the capture silently yields no
    packets -- tshark neither errors nor exits, it just never matches an
    interface.
    """
    if not name:
        return name
    for entry in _tshark_interfaces(tshark_path):
        if name in (entry["device"], entry["friendly"]) and entry["device"]:
            return entry["device"]
    return name


def _no_window_flag() -> int:
    """CREATE_NO_WINDOW on Windows so helper processes do not flash a console."""
    if sys.platform.startswith("win"):
        return 0x08000000
    return 0


def default_interface() -> str:
    for iface in list_interfaces():
        if iface.get("up") == "yes" and iface.get("ip") and not iface["ip"].startswith("127."):
            return iface["name"]
    ifaces = list_interfaces()
    return ifaces[0]["name"] if ifaces else "sim0"


def ip_sort_key(ip: str) -> Tuple:
    """Sort key that orders IPs numerically rather than lexically."""
    try:
        return (0, int(ipaddress.ip_address(ip)))
    except ValueError:
        return (1, ip)


def in_same_subnet(a: str, b: str, prefix: int = 24) -> bool:
    try:
        net = ipaddress.ip_network(f"{a}/{prefix}", strict=False)
        return ipaddress.ip_address(b) in net
    except ValueError:
        return False


def summarise_targets(ips: Iterable[str]) -> str:
    ips = list(ips)
    if not ips:
        return "none"
    if len(ips) == 1:
        return ips[0]
    return f"{ips[0]} and {len(ips) - 1} more"


def tcp_flag_names(flags: Optional[int | str]) -> str:
    """Render a TCP flag byte (or hex string) as ``SYN,ACK``."""
    if flags in (None, ""):
        return ""
    if isinstance(flags, str):
        text = flags.strip()
        if text.isalpha():
            return text.upper()
        try:
            flags = int(text, 16) if text.lower().startswith("0x") else int(text)
        except ValueError:
            return text
    names = []
    for bit, name in (
        (0x01, "FIN"), (0x02, "SYN"), (0x04, "RST"), (0x08, "PSH"),
        (0x10, "ACK"), (0x20, "URG"), (0x40, "ECE"), (0x80, "CWR"),
    ):
        if int(flags) & bit:
            names.append(name)
    return ",".join(names)
