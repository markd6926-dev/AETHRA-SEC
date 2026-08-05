"""Mitigation recommendation engine.

Every threat, vulnerability and alert must arrive with an answer attached --
that is the "immediate threat mitigation recommendation" half of the platform's
name. The recommender does three things:

1. Selects knowledge-base entries relevant to a finding, by exact key, by
   affected port, and by attack category, scoring each by relevance.
2. Contextualises the generic advice with the specifics of *this* finding --
   substituting the real IP addresses, ports and services into the commands so
   an operator can act without rewriting them.
3. Links the recommendation to the threat so the association is auditable and
   the "applied" state can be tracked.
"""
from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from ...core.constants import AttackCategory, Severity
from ...database.repositories import RepositoryBundle
from ...models.security import Alert, Mitigation, Threat, Vulnerability
from .knowledge_base import CATEGORY_TO_KEY, PORT_TO_KEY

log = logging.getLogger(__name__)


@dataclass
class Recommendation:
    """A knowledge-base entry rendered for one specific finding."""

    mitigation: Mitigation
    relevance: float
    reason: str = ""
    contextualised: Dict[str, str] = field(default_factory=dict)

    @property
    def title(self) -> str:
        return self.mitigation.title

    @property
    def threat_key(self) -> str:
        return self.mitigation.threat_key

    def section(self, name: str) -> str:
        """Contextualised text for a section, falling back to the generic entry."""
        return self.contextualised.get(name) or getattr(self.mitigation, name, "")

    def sections(self) -> List[Tuple[str, str]]:
        return [
            ("Explanation", self.section("explanation")),
            ("Why it is dangerous", self.section("why_dangerous")),
            ("Immediate action", self.section("immediate_action")),
            ("Long-term fix", self.section("long_term_fix")),
            ("Firewall recommendation", self.section("firewall_recommendation")),
            ("Monitoring recommendation", self.section("monitoring_recommendation")),
            ("Verification steps", self.section("verification_steps")),
            ("Reference commands", self.section("reference_commands")),
        ]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "threat_key": self.threat_key,
            "title": self.title,
            "severity": str(self.mitigation.severity),
            "category": self.mitigation.category,
            "relevance": round(self.relevance, 3),
            "reason": self.reason,
            "sections": {name: body for name, body in self.sections()},
        }


class MitigationRecommender:
    """Selects and contextualises mitigations for threats and findings."""

    CONTEXT_SECTIONS = (
        "immediate_action", "firewall_recommendation",
        "verification_steps", "reference_commands",
    )

    def __init__(self, repos: RepositoryBundle):
        self.repos = repos
        self._cache: Dict[str, Mitigation] = {}

    # ------------------------------------------------------------ lookup --
    def by_key(self, threat_key: str) -> Optional[Mitigation]:
        if threat_key in self._cache:
            return self._cache[threat_key]
        entry = self.repos.mitigations.by_key(threat_key)
        if entry:
            self._cache[threat_key] = entry
        return entry

    def invalidate(self) -> None:
        self._cache.clear()

    # -------------------------------------------------------- for threats --
    def recommend_for_threat(self, threat: Optional[Threat],
                             *, attach: bool = True,
                             limit: int = 4) -> List[Mitigation]:
        """Pick mitigations for a threat and link them in the database."""
        if threat is None:
            return []

        scored = self._score_candidates(
            threat_key=threat.threat_key,
            category=threat.attack,
            port=threat.target_port,
            severity=threat.level,
        )
        selected: List[Mitigation] = []
        for mitigation, relevance, _reason in scored[:limit]:
            selected.append(mitigation)
            if attach and threat.id:
                try:
                    self.repos.mitigations.attach(threat.id, mitigation.id, relevance)
                except Exception:
                    log.debug("Failed to attach mitigation %s to threat %s",
                              mitigation.id, threat.id)
        return selected

    def detailed_for_threat(self, threat: Threat,
                            limit: int = 4) -> List[Recommendation]:
        """Full, contextualised recommendations for the threat detail view."""
        scored = self._score_candidates(
            threat_key=threat.threat_key,
            category=threat.attack,
            port=threat.target_port,
            severity=threat.level,
        )
        context = {
            "ip": threat.dst_ip or threat.src_ip or "<host>",
            "target": threat.dst_ip or "<target>",
            "attacker": threat.src_ip or "<attacker-ip>",
            "port": str(threat.target_port) if threat.target_port else "<port>",
            "protocol": (threat.protocol or "tcp").lower(),
        }
        return [
            Recommendation(
                mitigation=mitigation,
                relevance=relevance,
                reason=reason,
                contextualised=self._contextualise(mitigation, context),
            )
            for mitigation, relevance, reason in scored[:limit]
        ]

    # ------------------------------------------------- for other findings --
    def recommend_for_vulnerability(self, vuln: Vulnerability,
                                    port: Optional[int] = None) -> List[Recommendation]:
        scored = self._score_candidates(
            threat_key=vuln.vuln_key,
            category=None,
            port=port,
            severity=vuln.level,
        )
        context = {"port": str(port) if port else "<port>", "ip": "<host>"}
        return [
            Recommendation(mitigation=m, relevance=r, reason=reason,
                           contextualised=self._contextualise(m, context))
            for m, r, reason in scored[:3]
        ]

    def recommend_for_alert(self, alert: Alert) -> List[Recommendation]:
        scored = self._score_candidates(
            threat_key=CATEGORY_TO_KEY.get(alert.attack, "UNKNOWN"),
            category=alert.attack,
            port=alert.dst_port,
            severity=alert.level,
        )
        context = {
            "ip": alert.dst_ip or "<host>",
            "target": alert.dst_ip or "<target>",
            "attacker": alert.src_ip or "<attacker-ip>",
            "port": str(alert.dst_port) if alert.dst_port else "<port>",
            "protocol": (alert.protocol or "tcp").lower(),
        }
        return [
            Recommendation(mitigation=m, relevance=r, reason=reason,
                           contextualised=self._contextualise(m, context))
            for m, r, reason in scored[:3]
        ]

    def recommend_for_port(self, port_number: int,
                           service: str = "") -> List[Recommendation]:
        key = PORT_TO_KEY.get(int(port_number))
        scored = self._score_candidates(
            threat_key=key or "POLICY_VIOLATION", category=None,
            port=port_number, severity=Severity.MEDIUM)
        context = {"port": str(port_number), "ip": "<host>"}
        return [
            Recommendation(mitigation=m, relevance=r, reason=reason,
                           contextualised=self._contextualise(m, context))
            for m, r, reason in scored[:2]
        ]

    # ---------------------------------------------------------- scoring --
    def _score_candidates(self, *, threat_key: str,
                          category: Optional[AttackCategory],
                          port: Optional[int],
                          severity: Severity) -> List[Tuple[Mitigation, float, str]]:
        """Rank knowledge-base entries by how well they fit this finding."""
        scored: Dict[int, Tuple[Mitigation, float, str]] = {}

        def consider(entry: Optional[Mitigation], score: float, reason: str) -> None:
            if entry is None or not entry.id:
                return
            current = scored.get(entry.id)
            if current is None or score > current[1]:
                scored[entry.id] = (entry, score, reason)

        # 1. Exact key match -- the strongest possible signal.
        if threat_key:
            consider(self.by_key(threat_key), 1.0,
                     f"Direct match for threat type {threat_key}")

        # 2. Port-specific guidance.
        if port:
            port_key = PORT_TO_KEY.get(int(port))
            if port_key and port_key != threat_key:
                consider(self.by_key(port_key), 0.82,
                         f"Applies to the affected service on port {port}")

        # 3. Category-level guidance.
        if category is not None:
            category_key = CATEGORY_TO_KEY.get(category)
            if category_key and category_key != threat_key:
                consider(self.by_key(category_key), 0.7,
                         f"Applies to {category.value.replace('_', ' ').lower()} "
                         "activity generally")

        # 4. Entries that list this port in applies_to_ports.
        if port:
            try:
                for entry in self.repos.mitigations.catalogue(limit=300):
                    if not entry.applies_to_ports:
                        continue
                    ports = {p.strip() for p in entry.applies_to_ports.split(",")}
                    if str(int(port)) in ports:
                        consider(entry, 0.55,
                                 f"Knowledge base lists port {port} as affected")
            except Exception:
                log.debug("Port-based mitigation lookup failed", exc_info=True)

        # 5. Never leave a finding without an answer.
        if not scored:
            consider(self.by_key("UNKNOWN"), 0.3,
                     "No specific entry matched; generic triage guidance")

        ranked = sorted(scored.values(), key=lambda item: item[1], reverse=True)

        # Nudge entries whose severity matches the finding's own.
        adjusted = []
        for entry, score, reason in ranked:
            if entry.level == severity:
                score = min(1.0, score + 0.05)
            adjusted.append((entry, score, reason))
        return sorted(adjusted, key=lambda item: item[1], reverse=True)

    # ---------------------------------------------------- contextualising --
    def _contextualise(self, mitigation: Mitigation,
                       context: Dict[str, str]) -> Dict[str, str]:
        """Substitute real values into placeholder-bearing command text.

        The knowledge base is written with ``<IP>``, ``<port>`` and similar
        placeholders. Filling them in with the actual addresses from the finding
        is the difference between advice an operator has to translate and a
        command they can paste.
        """
        substitutions = [
            (re.compile(r"<IP>|<attacker-ip>|<attacker>", re.I),
             context.get("attacker") or context.get("ip", "<IP>")),
            (re.compile(r"<target>|<host>", re.I),
             context.get("target") or context.get("ip", "<host>")),
            (re.compile(r"<port>", re.I), context.get("port", "<port>")),
            (re.compile(r"<destination>|<c2-ip>", re.I),
             context.get("target", "<destination>")),
        ]

        rendered: Dict[str, str] = {}
        for section in self.CONTEXT_SECTIONS:
            text = getattr(mitigation, section, "") or ""
            if not text:
                continue
            original = text
            for pattern, replacement in substitutions:
                if replacement and not replacement.startswith("<"):
                    text = pattern.sub(replacement, text)
            if text != original:
                rendered[section] = text
        return rendered

    # ------------------------------------------------------------- bulk --
    def recommendations_for_scan(self, scan_id: int) -> Dict[str, List[Recommendation]]:
        """Group recommendations by host for a whole scan -- used by reporting."""
        out: Dict[str, List[Recommendation]] = {}
        scan = self.repos.scans.with_details(scan_id)
        if not scan:
            return out
        for host in scan.hosts:
            seen: Dict[str, Recommendation] = {}
            for vuln in host.vulnerabilities:
                port_number = None
                for port in host.ports:
                    if port.id == vuln.port_id:
                        port_number = port.port_number
                        break
                for rec in self.recommend_for_vulnerability(vuln, port_number):
                    if rec.threat_key not in seen:
                        seen[rec.threat_key] = rec
            if seen:
                out[host.ip_address] = sorted(
                    seen.values(), key=lambda r: r.relevance, reverse=True)
        return out

    def catalogue(self, **filters) -> List[Mitigation]:
        return self.repos.mitigations.catalogue(**filters)

    def mark_applied(self, threat_id: int, mitigation_id: int,
                     user_id: Optional[int], notes: str = "") -> int:
        result = self.repos.mitigations.mark_applied(
            threat_id, mitigation_id, user_id, notes)
        self.repos.audit.record(
            action="MITIGATION_APPLIED", user_id=user_id,
            entity_type="threat", entity_id=threat_id,
            detail=f"mitigation={mitigation_id} {notes}"[:500])
        return result

    def coverage(self) -> Dict[str, Any]:
        """How many open threats currently have a recommendation attached."""
        threats = self.repos.threats.open_threats(limit=500)
        with_mitigation = 0
        for threat in threats:
            try:
                if self.repos.mitigations.for_threat(threat.id):
                    with_mitigation += 1
            except Exception:
                continue
        total = len(threats)
        return {
            "open_threats": total,
            "with_recommendations": with_mitigation,
            "coverage_percent": round((with_mitigation / total * 100) if total else 100.0, 1),
            "knowledge_base_size": self.repos.mitigations.count({"is_active": 1}),
            "applied": self.repos.mitigations.applied_count(),
        }
