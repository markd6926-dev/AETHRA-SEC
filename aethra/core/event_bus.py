"""Thread-safe publish/subscribe bus.

Every engine in AETHRA-SEC runs on its own background thread and never touches
Tk widgets directly. Instead it publishes an :class:`Event`; the UI drains a
queue on the Tk main loop and renders. That one rule is what keeps a packet
arriving at 3000 pps from corrupting the widget tree.

Two delivery styles are supported:

``subscribe(topic, callback)``
    Callback fires on the *publisher's* thread. Use for engine-to-engine wiring
    (for example the correlation engine reacting to an alert).

``queue_for(topic...)``
    Returns a :class:`EventQueue` the consumer drains itself. The UI uses this
    so that rendering happens on the Tk thread.
"""
from __future__ import annotations

import logging
import queue
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Optional

log = logging.getLogger(__name__)

WILDCARD = "*"


@dataclass
class Event:
    topic: str
    payload: Any = None
    source: str = ""
    ts: float = field(default_factory=time.time)
    event_id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])

    def get(self, key: str, default: Any = None) -> Any:
        """Convenience accessor for dict payloads."""
        if isinstance(self.payload, dict):
            return self.payload.get(key, default)
        return default


Callback = Callable[[Event], None]


class EventQueue:
    """A bounded queue bound to one or more topics.

    When the consumer falls behind, the *oldest* events are dropped rather than
    blocking the publisher -- a monitoring console must never stall packet
    capture because a table is slow to redraw. Drops are counted so the UI can
    show an honest "N events dropped" indicator.
    """

    def __init__(self, topics: Iterable[str], maxsize: int = 5000, name: str = ""):
        self.topics = set(topics)
        self.name = name or f"q-{uuid.uuid4().hex[:6]}"
        self._q: "queue.Queue[Event]" = queue.Queue(maxsize=maxsize)
        self.dropped = 0

    def put(self, event: Event) -> None:
        try:
            self._q.put_nowait(event)
        except queue.Full:
            self.dropped += 1
            try:
                self._q.get_nowait()          # discard oldest
                self._q.put_nowait(event)
            except (queue.Empty, queue.Full):  # pragma: no cover - race
                pass

    def drain(self, limit: int = 500) -> List[Event]:
        """Pop up to ``limit`` events without blocking."""
        out: List[Event] = []
        for _ in range(limit):
            try:
                out.append(self._q.get_nowait())
            except queue.Empty:
                break
        return out

    def get(self, timeout: float | None = None) -> Optional[Event]:
        try:
            return self._q.get(timeout=timeout)
        except queue.Empty:
            return None

    def qsize(self) -> int:
        return self._q.qsize()

    def clear(self) -> None:
        self.drain(limit=10 ** 6)


class EventBus:
    def __init__(self) -> None:
        self._subs: Dict[str, List[Callback]] = {}
        self._queues: List[EventQueue] = []
        self._lock = threading.RLock()
        self._history: Dict[str, Event] = {}   # last event per topic
        self.published = 0

    # ------------------------------------------------------------ wiring --
    def subscribe(self, topic: str, callback: Callback) -> Callback:
        with self._lock:
            self._subs.setdefault(str(topic), []).append(callback)
        return callback

    def unsubscribe(self, topic: str, callback: Callback) -> None:
        with self._lock:
            handlers = self._subs.get(str(topic), [])
            if callback in handlers:
                handlers.remove(callback)

    def queue_for(self, *topics: str, maxsize: int = 5000, name: str = "") -> EventQueue:
        eq = EventQueue([str(t) for t in topics], maxsize=maxsize, name=name)
        with self._lock:
            self._queues.append(eq)
        return eq

    def release(self, eq: EventQueue) -> None:
        with self._lock:
            if eq in self._queues:
                self._queues.remove(eq)

    # --------------------------------------------------------- publishing --
    def publish(self, topic: str, payload: Any = None, source: str = "") -> Event:
        event = Event(topic=str(topic), payload=payload, source=source)
        self.emit(event)
        return event

    def emit(self, event: Event) -> None:
        with self._lock:
            handlers = list(self._subs.get(event.topic, ()))
            handlers += list(self._subs.get(WILDCARD, ()))
            queues = [q for q in self._queues
                      if event.topic in q.topics or WILDCARD in q.topics]
            self._history[event.topic] = event
            self.published += 1

        for handler in handlers:
            try:
                handler(event)
            except Exception:
                # A misbehaving subscriber must not take down the publisher.
                log.exception("Event handler failed for topic %s", event.topic)

        for eq in queues:
            eq.put(event)

    # ------------------------------------------------------------- lookup --
    def last(self, topic: str) -> Optional[Event]:
        with self._lock:
            return self._history.get(str(topic))

    def stats(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "published": self.published,
                "topics": len(self._history),
                "subscribers": sum(len(v) for v in self._subs.values()),
                "queues": len(self._queues),
                "dropped": sum(q.dropped for q in self._queues),
            }

    def reset(self) -> None:
        with self._lock:
            self._subs.clear()
            self._queues.clear()
            self._history.clear()
            self.published = 0


_bus: EventBus | None = None


def get_bus() -> EventBus:
    global _bus
    if _bus is None:
        _bus = EventBus()
    return _bus


def set_bus(bus: EventBus) -> EventBus:
    global _bus
    _bus = bus
    return _bus
