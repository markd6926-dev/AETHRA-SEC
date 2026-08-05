"""Input validation used by forms, services and the settings page."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from ..core.exceptions import ValidationError
from . import netutils

USERNAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9._-]{2,31}$")
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
# Nmap arguments are passed to python-nmap, which builds an argv list rather
# than a shell string -- but we still refuse metacharacters so a copy/pasted
# argument can never become a command injection if the call path changes.
UNSAFE_ARG_RE = re.compile(r"[;&|`$<>\n\r\\\"']")

DANGEROUS_NMAP_FLAGS = {
    "--script-args-file", "--datadir", "--servicedb", "--versiondb",
    "-oA", "-oN", "-oX", "-oG", "-oS", "--stylesheet", "--iflist",
}


@dataclass
class Result:
    ok: bool = True
    errors: Dict[str, str] = field(default_factory=dict)
    warnings: List[str] = field(default_factory=list)

    def fail(self, field_name: str, message: str) -> "Result":
        self.ok = False
        self.errors[field_name] = message
        return self

    def warn(self, message: str) -> "Result":
        self.warnings.append(message)
        return self

    def raise_if_invalid(self) -> None:
        if not self.ok:
            first = next(iter(self.errors.items()))
            raise ValidationError(f"{first[0]}: {first[1]}",
                                  detail="; ".join(f"{k}: {v}" for k, v in self.errors.items()))

    @property
    def message(self) -> str:
        return "; ".join(f"{k}: {v}" for k, v in self.errors.items())


def validate_username(username: str) -> Result:
    result = Result()
    username = (username or "").strip()
    if not username:
        return result.fail("username", "Username is required")
    if not USERNAME_RE.match(username):
        result.fail(
            "username",
            "3-32 characters, must start with a letter, may contain letters, "
            "digits, dot, underscore and hyphen",
        )
    return result


def validate_email(email: str, required: bool = False) -> Result:
    result = Result()
    email = (email or "").strip()
    if not email:
        if required:
            result.fail("email", "Email is required")
        return result
    if not EMAIL_RE.match(email) or len(email) > 254:
        result.fail("email", "Enter a valid email address")
    return result


def validate_scan_request(target: str, arguments: str) -> Result:
    result = Result()
    ok, message = netutils.parse_target(target)
    if not ok:
        result.fail("target", message)

    arguments = (arguments or "").strip()
    if UNSAFE_ARG_RE.search(arguments):
        result.fail("arguments", "Arguments contain unsupported characters")
    for flag in DANGEROUS_NMAP_FLAGS:
        if flag in arguments:
            result.fail("arguments", f"Flag {flag} is managed by AETHRA-SEC and cannot be set here")
            break
    if len(arguments) > 400:
        result.fail("arguments", "Argument string is too long")

    count = netutils.count_targets(target)
    if count > 1024:
        result.warn(f"{count} addresses in scope -- this scan will take a long time")
    if "-p-" in arguments and count > 32:
        result.warn("Full port scan across many hosts may run for hours")
    if "-T5" in arguments:
        result.warn("Timing template T5 can overwhelm fragile lab equipment")
    return result


def validate_bpf(expression: str) -> Result:
    """Sanity-check a BPF capture filter before handing it to tshark."""
    result = Result()
    expression = (expression or "").strip()
    if not expression:
        return result
    if len(expression) > 512:
        return result.fail("filter", "Filter expression is too long")
    if UNSAFE_ARG_RE.search(expression):
        return result.fail("filter", "Filter contains unsupported characters")
    if expression.count("(") != expression.count(")"):
        return result.fail("filter", "Unbalanced parentheses")
    tokens = re.findall(r"[A-Za-z][A-Za-z0-9_]*", expression)
    known = {
        "host", "net", "port", "portrange", "src", "dst", "tcp", "udp", "icmp",
        "arp", "ip", "ip6", "ether", "gateway", "broadcast", "multicast",
        "less", "greater", "and", "or", "not", "vlan", "proto", "len",
        "mask", "rarp", "sctp", "icmp6",
    }
    unknown = [t for t in tokens if t.lower() not in known]
    if unknown:
        result.warn(f"Unrecognised token(s): {', '.join(sorted(set(unknown))[:4])}")
    return result


def validate_port(value: Any, field_name: str = "port") -> Result:
    result = Result()
    try:
        port = int(value)
    except (TypeError, ValueError):
        return result.fail(field_name, "Port must be a number")
    if not 0 < port < 65536:
        result.fail(field_name, "Port must be between 1 and 65535")
    return result


def validate_interface(name: str, available: Optional[List[str]] = None) -> Result:
    result = Result()
    name = (name or "").strip()
    if not name:
        return result.fail("interface", "Select a capture interface")
    if available and name not in available:
        result.warn(f"Interface '{name}' is not currently reported by the system")
    return result


def validate_retention(days: Any, minimum: int = 1, maximum: int = 3650) -> Result:
    result = Result()
    try:
        value = int(days)
    except (TypeError, ValueError):
        return result.fail("retention", "Retention must be a whole number of days")
    if not minimum <= value <= maximum:
        result.fail("retention", f"Retention must be between {minimum} and {maximum} days")
    return result


def clean_text(value: Any, max_length: int = 255) -> str:
    """Strip control characters and clamp length before storing free text."""
    text = "" if value is None else str(value)
    text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", text)
    return text.strip()[:max_length]
