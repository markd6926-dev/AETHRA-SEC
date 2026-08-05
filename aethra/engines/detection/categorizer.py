"""Attack categorisation.

Snort tells you a rule fired and gives you its message. It does not tell you
what kind of attack that is in terms your dashboard can group by. This module
maps a signature, its classification and its SID onto the platform's attack
taxonomy, so alerts from Snort, from the built-in heuristics and from the
correlation engine all sort into the same buckets.

Matching is ordered: SID ranges first (most specific), then classification,
then keyword patterns against the signature text.
"""
from __future__ import annotations

import re
from typing import Dict, List, Optional, Tuple

from ...core.constants import AttackCategory, Severity

# Snort priority 1 is the most urgent.
PRIORITY_SEVERITY = {
    1: Severity.CRITICAL,
    2: Severity.HIGH,
    3: Severity.MEDIUM,
    4: Severity.LOW,
}


def severity_for_priority(priority: int) -> Severity:
    try:
        return PRIORITY_SEVERITY.get(int(priority), Severity.LOW)
    except (TypeError, ValueError):
        return Severity.MEDIUM


# Classification string -> category. Keys are lowercased substrings.
CLASSIFICATION_MAP: List[Tuple[str, AttackCategory]] = [
    ("network scan", AttackCategory.PORT_SCAN),
    ("attempted information leak", AttackCategory.RECONNAISSANCE),
    ("information leak", AttackCategory.RECONNAISSANCE),
    ("denial of service", AttackCategory.DOS),
    ("web application attack", AttackCategory.WEB_ATTACK),
    ("potentially vulnerable web", AttackCategory.WEB_ATTACK),
    ("network trojan", AttackCategory.MALWARE),
    ("executable code was detected", AttackCategory.SUSPICIOUS_PAYLOAD),
    ("suspicious string", AttackCategory.SUSPICIOUS_PAYLOAD),
    ("suspicious filename", AttackCategory.SUSPICIOUS_PAYLOAD),
    ("administrator privilege gain", AttackCategory.EXPLOITATION),
    ("user privilege gain", AttackCategory.EXPLOITATION),
    ("suspicious username", AttackCategory.BRUTE_FORCE),
    ("attempted login", AttackCategory.BRUTE_FORCE),
    ("non-standard protocol", AttackCategory.PROTOCOL_ANOMALY),
    ("unusual port", AttackCategory.PROTOCOL_ANOMALY),
    ("protocol command decode", AttackCategory.PROTOCOL_ANOMALY),
    ("potentially bad traffic", AttackCategory.UNKNOWN),
    ("misc attack", AttackCategory.UNKNOWN),
    ("misc activity", AttackCategory.POLICY_VIOLATION),
]

# Signature keyword patterns, most specific first.
SIGNATURE_PATTERNS: List[Tuple[re.Pattern, AttackCategory]] = [
    (re.compile(r"\bsyn\b[\w\s]{0,16}?flood|flood[\w\s]{0,16}?\bsyn\b", re.I),
     AttackCategory.SYN_FLOOD),
    (re.compile(r"\budp\b[\w\s]{0,16}?flood|flood[\w\s]{0,16}?\budp\b", re.I),
     AttackCategory.UDP_FLOOD),
    # "ICMP echo request flood" must not fall through to HTTP_FLOOD, so allow
    # words between the protocol and "flood" -- and require HTTP_FLOOD to
    # actually mention HTTP rather than matching any "... request flood".
    (re.compile(r"\b(icmp|ping)\b[\w\s]{0,24}?flood|smurf|ping\s*of\s*death",
                re.I), AttackCategory.ICMP_FLOOD),
    (re.compile(r"\bhttp\b[\w\s]{0,24}?flood|slowloris|"
                r"\b(get|post|http)\s+request\s*flood", re.I),
     AttackCategory.HTTP_FLOOD),
    (re.compile(r"\bdos\b|denial[\s-]of[\s-]service|\bddos\b", re.I),
     AttackCategory.DOS),

    (re.compile(r"brute[\s-]?force|password\s*guess|login\s*attempt|"
                r"logon\s*failure|failed\s*login|credential\s*stuff", re.I),
     AttackCategory.BRUTE_FORCE),

    (re.compile(r"port\s*scan|portscan|\bnmap\b|syn\s*scan|xmas\s*scan|"
                r"null\s*scan|fin\s*scan|scan\s*detected", re.I),
     AttackCategory.PORT_SCAN),
    (re.compile(r"ping\s*sweep|host\s*discovery|\bscan\b|enumeration|"
                r"reconnaissance|banner\s*grab|version\s*probe", re.I),
     AttackCategory.RECONNAISSANCE),

    (re.compile(r"arp\s*(spoof|poison|cache)|man[\s-]in[\s-]the[\s-]middle|\bmitm\b",
                re.I), AttackCategory.ARP_SPOOFING),
    (re.compile(r"dns\s*tunnel|excessive\s*txt|dns\s*exfil|dga\b", re.I),
     AttackCategory.DNS_TUNNELING),
    (re.compile(r"exfiltrat|data\s*leak|large\s*upload|unusual\s*outbound", re.I),
     AttackCategory.DATA_EXFILTRATION),

    (re.compile(r"sql\s*inject|union\s*select|xss|cross[\s-]site|"
                r"directory\s*traversal|path\s*traversal|"
                r"file\s*inclusion|command\s*inject|web[\s-]attack|webshell",
                re.I), AttackCategory.WEB_ATTACK),

    (re.compile(r"shellcode|noop\s*sled|buffer\s*overflow|heap\s*spray|"
                r"format\s*string|deserializ", re.I),
     AttackCategory.SUSPICIOUS_PAYLOAD),

    (re.compile(r"malware|trojan|\bcnc\b|command\s*and\s*control|c2\b|"
                r"botnet|ransomware|backdoor|exploit[\s-]?kit|"
                r"cryptomin|coinmin", re.I), AttackCategory.MALWARE),

    (re.compile(r"exploit|\bcve-\d{4}|remote\s*code\s*execution|\brce\b|"
                r"privilege\s*escalation|eternalblue|ms\d{2}-\d{3}", re.I),
     AttackCategory.EXPLOITATION),

    (re.compile(r"policy|cleartext|anonymous\s*login|default\s*credential|"
                r"unencrypted|deprecated\s*protocol", re.I),
     AttackCategory.POLICY_VIOLATION),

    (re.compile(r"malformed|invalid\s*(flag|header|checksum)|fragment|"
                r"protocol\s*anomal|non[\s-]standard|obfuscat|evasion", re.I),
     AttackCategory.PROTOCOL_ANOMALY),
]

# Well-known SID ranges from the community and Emerging Threats rule sets.
SID_RANGES: List[Tuple[int, int, AttackCategory]] = [
    (2000000, 2000999, AttackCategory.MALWARE),          # ET malware
    (2001000, 2001999, AttackCategory.RECONNAISSANCE),   # ET scan
    (2002000, 2002999, AttackCategory.RECONNAISSANCE),
    (2003000, 2003999, AttackCategory.WEB_ATTACK),
    (2010000, 2010999, AttackCategory.POLICY_VIOLATION),
]


def categorise(signature: str, classification: str = "",
               sid: Optional[int] = None) -> AttackCategory:
    """Map an alert onto the attack taxonomy."""
    text = (signature or "").strip()

    # 1. Signature keywords are the most reliable signal we have.
    for pattern, category in SIGNATURE_PATTERNS:
        if pattern.search(text):
            return category

    # 2. Fall back to Snort's own classification.
    lowered = (classification or "").strip().lower()
    if lowered:
        for needle, category in CLASSIFICATION_MAP:
            if needle in lowered:
                return category

    # 3. Then SID ranges, which are only a rough guide.
    if sid:
        try:
            sid_value = int(sid)
            for low, high, category in SID_RANGES:
                if low <= sid_value <= high:
                    return category
        except (TypeError, ValueError):
            pass

    return AttackCategory.UNKNOWN


def escalate(category: AttackCategory, base: Severity, *,
             repeat_count: int = 1, corroborated: bool = False,
             internal_source: bool = False) -> Severity:
    """Adjust severity using context the raw signature does not carry.

    A single scan is routine noise. The same scan repeated forty times, from an
    internal host, confirmed by two other subsystems, is not.
    """
    score = base.score

    if repeat_count >= 100:
        score += 20
    elif repeat_count >= 25:
        score += 12
    elif repeat_count >= 10:
        score += 6

    if corroborated:
        score += 15

    # An internal host attacking the network is more alarming than an external
    # one: it usually means something inside is already compromised.
    if internal_source and category in (
        AttackCategory.PORT_SCAN, AttackCategory.RECONNAISSANCE,
        AttackCategory.BRUTE_FORCE, AttackCategory.MALWARE,
        AttackCategory.ARP_SPOOFING, AttackCategory.DATA_EXFILTRATION,
    ):
        score += 15

    if category in (AttackCategory.MALWARE, AttackCategory.EXPLOITATION,
                    AttackCategory.DATA_EXFILTRATION, AttackCategory.ARP_SPOOFING):
        score = max(score, Severity.HIGH.score)

    return Severity.from_score(min(100, score))


#: Category -> the knowledge-base key that explains what to do about it.
CATEGORY_DESCRIPTIONS: Dict[AttackCategory, str] = {
    AttackCategory.PORT_SCAN:
        "Systematic probing of many ports to discover reachable services.",
    AttackCategory.RECONNAISSANCE:
        "Host and service discovery preceding a targeted attack.",
    AttackCategory.BRUTE_FORCE:
        "Repeated authentication attempts working through a password list.",
    AttackCategory.SYN_FLOOD:
        "Half-open TCP connections exhausting the target's connection backlog.",
    AttackCategory.UDP_FLOOD:
        "High-volume UDP datagrams consuming bandwidth and CPU.",
    AttackCategory.ICMP_FLOOD:
        "Sustained echo traffic saturating the target's link.",
    AttackCategory.HTTP_FLOOD:
        "Application-layer request flood exhausting server resources.",
    AttackCategory.DOS:
        "Resource exhaustion denying service to legitimate users.",
    AttackCategory.SUSPICIOUS_PAYLOAD:
        "Packet content matching exploitation patterns.",
    AttackCategory.MALWARE:
        "Traffic matching known malicious software or its control channel.",
    AttackCategory.EXPLOITATION:
        "An attempt to trigger a specific software vulnerability.",
    AttackCategory.POLICY_VIOLATION:
        "Activity that breaches configured security policy.",
    AttackCategory.PROTOCOL_ANOMALY:
        "Traffic that violates protocol expectations, often to evade filters.",
    AttackCategory.DATA_EXFILTRATION:
        "Unusual outbound transfer consistent with data theft.",
    AttackCategory.ARP_SPOOFING:
        "Layer-2 redirection placing an attacker between two hosts.",
    AttackCategory.DNS_TUNNELING:
        "DNS used as a covert channel for control traffic or exfiltration.",
    AttackCategory.WEB_ATTACK:
        "Injection or traversal attacks against a web application.",
    AttackCategory.UNKNOWN:
        "Flagged activity that does not match a known category.",
}


def describe(category: AttackCategory) -> str:
    return CATEGORY_DESCRIPTIONS.get(category, CATEGORY_DESCRIPTIONS[AttackCategory.UNKNOWN])
