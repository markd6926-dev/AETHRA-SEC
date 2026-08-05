"""Intrusion detection engine (Snort + built-in heuristics)."""
from .categorizer import categorise, describe, escalate, severity_for_priority
from .heuristics import Detection, Detector, HeuristicEngine
from .ids_engine import IDSEngine
from .snort_client import (
    BaseSnortClient,
    SimulatedSnortClient,
    SnortLogTailClient,
    SnortSocketClient,
    build_client,
    parse_alert_fast,
    snort_availability,
)

__all__ = [
    "IDSEngine", "HeuristicEngine", "Detector", "Detection",
    "BaseSnortClient", "SnortSocketClient", "SnortLogTailClient",
    "SimulatedSnortClient", "build_client", "parse_alert_fast",
    "snort_availability",
    "categorise", "escalate", "severity_for_priority", "describe",
]
