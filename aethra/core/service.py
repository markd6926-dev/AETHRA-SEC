"""Base class and registry for long-running background services.

Every engine that owns a thread (capture, IDS, correlation, health monitor)
derives from :class:`BackgroundService`. That gives the whole platform one
consistent lifecycle -- ``start / pause / resume / stop`` -- one state machine,
and one place where state transitions are announced on the event bus, which is
what lets the dashboard show honest subsystem status without each engine
inventing its own reporting.
"""
from __future__ import annotations

import logging
import threading
import time
import traceback
from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional

from .constants import ServiceState, Topic
from .event_bus import EventBus, get_bus

log = logging.getLogger(__name__)


class BackgroundService(ABC):
    """A named service running on a daemon thread.

    Subclasses implement :meth:`run_cycle` (called repeatedly) or override
    :meth:`run` for full control of the loop.
    """

    #: seconds between run_cycle invocations
    interval: float = 1.0
    #: human-facing name shown in the UI
    display_name: str = ""

    def __init__(self, name: str, bus: Optional[EventBus] = None):
        self.name = name
        self.display_name = self.display_name or name.replace("_", " ").title()
        self.bus = bus or get_bus()
        self._thread: Optional[threading.Thread] = None
        self._stop = threading.Event()
        self._pause = threading.Event()
        self._state = ServiceState.STOPPED
        self._lock = threading.RLock()
        self.last_error: str = ""
        self.started_at: Optional[float] = None
        self.cycles = 0
        self.errors = 0

    # ------------------------------------------------------------- state --
    @property
    def state(self) -> ServiceState:
        return self._state

    def _set_state(self, state: ServiceState, error: str = "") -> None:
        with self._lock:
            if state == self._state and not error:
                return
            self._state = state
            if error:
                self.last_error = error
        self.bus.publish(
            Topic.SERVICE_STATE,
            {
                "service": self.name,
                "display_name": self.display_name,
                "state": str(state),
                "error": error or self.last_error,
                "uptime": self.uptime,
            },
            source=self.name,
        )

    @property
    def is_running(self) -> bool:
        """Whether the service thread is alive.

        Deliberately the same question ``start()`` asks before refusing to
        start again. It used to be ``_state in (RUNNING, PAUSED)``, which
        excluded ERROR -- but a cycle that raises sets ERROR and leaves the
        loop running, so the two disagreed exactly when something had gone
        wrong. The console read ``is_running`` and offered "Start"; ``start()``
        saw the live thread and refused with "already running"; and because no
        "Stop" button was drawn there was no way out of it. A service that is
        failing is still running -- that is what makes it stoppable.
        """
        thread = self._thread
        return bool(thread and thread.is_alive())

    @property
    def is_healthy(self) -> bool:
        """Running *and* completing its cycles. False while in ERROR."""
        return self._state == ServiceState.RUNNING

    @property
    def is_degraded(self) -> bool:
        """Alive, but its last cycle raised. Data will be stale or absent."""
        return self.is_running and self._state == ServiceState.ERROR

    @property
    def uptime(self) -> float:
        return time.time() - self.started_at if self.started_at else 0.0

    # --------------------------------------------------------- lifecycle --
    def start(self) -> bool:
        if self.is_degraded:
            # Starting a service whose cycles are failing is a request to
            # recover it, not a mistake. Tear the thread down and start clean
            # rather than refusing and leaving the operator with no next move.
            log.info("Service %s is in error; restarting it", self.name)
            self.stop()

        with self._lock:
            if self._thread and self._thread.is_alive():
                log.debug("Service %s already running", self.name)
                return False
            self._stop.clear()
            self._pause.clear()
            self._set_state(ServiceState.STARTING)

        try:
            self.on_start()
        except Exception as exc:
            self.errors += 1
            log.exception("Service %s failed to start", self.name)
            self._set_state(ServiceState.ERROR, str(exc))
            return False

        self.started_at = time.time()
        self._thread = threading.Thread(
            target=self._loop, name=f"aethra-{self.name}", daemon=True
        )
        self._thread.start()
        self._set_state(ServiceState.RUNNING)
        log.info("Service %s started", self.name)
        return True

    def stop(self, timeout: float = 5.0) -> None:
        if self._state == ServiceState.STOPPED:
            return
        self._set_state(ServiceState.STOPPING)
        self._stop.set()
        self._pause.clear()
        thread = self._thread
        if thread and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=timeout)
        try:
            self.on_stop()
        except Exception:
            log.exception("Service %s failed during shutdown", self.name)
        self._thread = None
        self.started_at = None
        self._set_state(ServiceState.STOPPED)
        log.info("Service %s stopped", self.name)

    def pause(self) -> None:
        if self._state == ServiceState.RUNNING:
            self._pause.set()
            self._set_state(ServiceState.PAUSED)

    def resume(self) -> None:
        if self._state == ServiceState.PAUSED:
            self._pause.clear()
            self._set_state(ServiceState.RUNNING)

    def toggle_pause(self) -> bool:
        if self._state == ServiceState.PAUSED:
            self.resume()
            return False
        self.pause()
        return True

    def restart(self) -> bool:
        self.stop()
        return self.start()

    # -------------------------------------------------------------- loop --
    def _loop(self) -> None:
        while not self._stop.is_set():
            if self._pause.is_set():
                self._stop.wait(0.2)
                continue
            cycle_start = time.time()
            try:
                self.run_cycle()
                self.cycles += 1
                if self._state == ServiceState.ERROR:
                    # recovered
                    self._set_state(ServiceState.RUNNING)
            except Exception as exc:
                self.errors += 1
                log.error("Service %s cycle failed: %s", self.name, exc)
                log.debug(traceback.format_exc())
                self._set_state(ServiceState.ERROR, str(exc))
                self._stop.wait(min(self.interval * 3, 10.0))
                continue
            elapsed = time.time() - cycle_start
            self._stop.wait(max(0.0, self.interval - elapsed))

    # ------------------------------------------------------ subclass API --
    def on_start(self) -> None:
        """Acquire resources. Raise to abort the start."""

    def on_stop(self) -> None:
        """Release resources. Must not raise."""

    @abstractmethod
    def run_cycle(self) -> None:
        """One unit of work. Called every ``interval`` seconds."""

    # ---------------------------------------------------------- reporting --
    def status(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "display_name": self.display_name,
            "state": str(self._state),
            "uptime": round(self.uptime, 1),
            "cycles": self.cycles,
            "errors": self.errors,
            "last_error": self.last_error,
        }


class ServiceRegistry:
    """Owns every background service and drives orderly start-up/shutdown."""

    def __init__(self) -> None:
        self._services: Dict[str, BackgroundService] = {}
        self._order: List[str] = []
        self._lock = threading.RLock()

    def register(self, service: BackgroundService) -> BackgroundService:
        with self._lock:
            self._services[service.name] = service
            if service.name not in self._order:
                self._order.append(service.name)
        return service

    def get(self, name: str) -> Optional[BackgroundService]:
        return self._services.get(name)

    def __contains__(self, name: str) -> bool:
        return name in self._services

    def __iter__(self):
        return iter(self._services.values())

    def start(self, *names: str) -> Dict[str, bool]:
        targets = names or tuple(self._order)
        return {n: self._services[n].start() for n in targets if n in self._services}

    def stop_all(self, timeout: float = 5.0) -> None:
        # reverse registration order so producers stop before consumers
        for name in reversed(self._order):
            service = self._services.get(name)
            if service and service.is_running:
                try:
                    service.stop(timeout=timeout)
                except Exception:
                    log.exception("Failed stopping service %s", name)

    def statuses(self) -> List[Dict[str, Any]]:
        return [s.status() for s in self._services.values()]

    def summary(self) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        for service in self._services.values():
            key = str(service.state)
            counts[key] = counts.get(key, 0) + 1
        return counts
