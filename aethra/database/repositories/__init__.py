"""Repositories -- the only layer that writes SQL.

:class:`RepositoryBundle` is the single object passed to services and engines so
that a constructor never grows a dozen repository arguments.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from ..connection import Database, get_database
from .base import BaseRepository
from .scan_repo import HostRepository, ScanRepository
from .system_repo import (
    AuditRepository,
    FeedbackRepository,
    LogRepository,
    MetricRepository,
    NotificationRepository,
    ReportRepository,
    SettingsRepository,
    SystemStatusRepository,
)
from .threat_repo import AlertRepository, MitigationRepository, ThreatRepository
from .traffic_repo import (
    CaptureRepository,
    FlowRepository,
    PacketRepository,
    TrafficStatRepository,
)
from .user_repo import SessionRepository, UserRepository


@dataclass
class RepositoryBundle:
    db: Database
    users: UserRepository
    sessions: SessionRepository
    hosts: HostRepository
    scans: ScanRepository
    captures: CaptureRepository
    packets: PacketRepository
    flows: FlowRepository
    traffic: TrafficStatRepository
    alerts: AlertRepository
    threats: ThreatRepository
    mitigations: MitigationRepository
    logs: LogRepository
    audit: AuditRepository
    reports: ReportRepository
    settings: SettingsRepository
    status: SystemStatusRepository
    metrics: MetricRepository
    feedback: FeedbackRepository
    notifications: NotificationRepository

    @classmethod
    def build(cls, db: Optional[Database] = None) -> "RepositoryBundle":
        db = db or get_database()
        return cls(
            db=db,
            users=UserRepository(db),
            sessions=SessionRepository(db),
            hosts=HostRepository(db),
            scans=ScanRepository(db),
            captures=CaptureRepository(db),
            packets=PacketRepository(db),
            flows=FlowRepository(db),
            traffic=TrafficStatRepository(db),
            alerts=AlertRepository(db),
            threats=ThreatRepository(db),
            mitigations=MitigationRepository(db),
            logs=LogRepository(db),
            audit=AuditRepository(db),
            reports=ReportRepository(db),
            settings=SettingsRepository(db),
            status=SystemStatusRepository(db),
            metrics=MetricRepository(db),
            feedback=FeedbackRepository(db),
            notifications=NotificationRepository(db),
        )


__all__ = [
    "BaseRepository", "RepositoryBundle",
    "UserRepository", "SessionRepository", "HostRepository", "ScanRepository",
    "CaptureRepository", "PacketRepository", "FlowRepository",
    "TrafficStatRepository", "AlertRepository", "ThreatRepository",
    "MitigationRepository", "LogRepository", "AuditRepository",
    "ReportRepository", "SettingsRepository", "SystemStatusRepository",
    "MetricRepository", "FeedbackRepository", "NotificationRepository",
]
