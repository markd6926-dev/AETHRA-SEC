"""Console views, and the registry the main window builds them from."""
from .administration import AboutView, HelpView, SettingsView, UsersView
from .base import BaseView
from .dashboard import DashboardView
from .detection import DetectionView
from .inventory import HostsView, TopologyView
from .mitigation import MitigationView
from .records import LogsView, ReportsView
from .threats import ThreatsView
from .traffic import TrafficView
from .vulnerability import VulnerabilityView

#: view key -> factory(master, window)
VIEW_REGISTRY = {
    "dashboard": DashboardView,
    "vulnerability": VulnerabilityView,
    "traffic": TrafficView,
    "ids": DetectionView,
    "threats": ThreatsView,
    "mitigation": MitigationView,
    "hosts": HostsView,
    "topology": TopologyView,
    "reports": ReportsView,
    "logs": LogsView,
    "users": UsersView,
    "settings": SettingsView,
    "help": HelpView,
    "about": AboutView,
}

__all__ = ["BaseView", "VIEW_REGISTRY", "DashboardView", "VulnerabilityView",
           "TrafficView", "DetectionView", "ThreatsView", "MitigationView",
           "HostsView", "TopologyView", "ReportsView", "LogsView", "UsersView",
           "SettingsView", "HelpView", "AboutView"]
