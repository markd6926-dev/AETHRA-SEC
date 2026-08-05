"""Small threading helpers used across the engines."""
from __future__ import annotations

import functools
import logging
import threading
import time
from collections import deque
from typing import Any, Callable, Deque, Dict, Generic, Iterable, List, Optional, Tuple, TypeVar

log = logging.getLogger(__name__)

T = TypeVar("T")


def run_async(fn: Callable, *args, name: str = "", on_done: Optional[Callable] = None,
              on_error: Optional[Callable] = None, **kwargs) -> threading.Thread:
    """Run ``fn`` on a daemon thread, routing the result to callbacks."""

    def _target():
        try:
            result = fn(*args, **kwargs)
            if on_done:
                on_done(result)
        except Exception as exc:            # pragma: no cover - defensive
            log.exception("Async task %s failed", name or fn.__name__)
            if on_error:
                on_error(exc)

    thread = threading.Thread(target=_target, name=name or f"async-{fn.__name__}", daemon=True)
    thread.start()
    return thread


class RateLimiter:
    """Token-bucket limiter, used to cap event publication rates."""

    def __init__(self, rate: float, burst: int = 1):
        self.rate = float(rate)
        self.burst = max(1, burst)
        self._tokens = float(self.burst)
        self._last = time.monotonic()
        self._lock = threading.Lock()

    def allow(self, cost: float = 1.0) -> bool:
        with self._lock:
            now = time.monotonic()
            self._tokens = min(self.burst, self._tokens + (now - self._last) * self.rate)
            self._last = now
            if self._tokens >= cost:
                self._tokens -= cost
                return True
            return False


class SlidingWindow(Generic[T]):
    """Time-bounded event window -- the backbone of the flood/scan detectors."""

    def __init__(self, window_seconds: float, maxlen: int = 100_000):
        self.window = float(window_seconds)
        self._items: Deque[Tuple[float, T]] = deque(maxlen=maxlen)
        self._lock = threading.Lock()

    def add(self, item: T, ts: Optional[float] = None) -> None:
        with self._lock:
            self._items.append((ts if ts is not None else time.time(), item))
            self._evict()

    def _evict(self) -> None:
        cutoff = time.time() - self.window
        while self._items and self._items[0][0] < cutoff:
            self._items.popleft()

    def items(self) -> List[T]:
        with self._lock:
            self._evict()
            return [item for _, item in self._items]

    def count(self) -> int:
        with self._lock:
            self._evict()
            return len(self._items)

    def rate(self) -> float:
        """Events per second across the window."""
        with self._lock:
            self._evict()
            if len(self._items) < 2:
                return float(len(self._items))
            span = self._items[-1][0] - self._items[0][0]
            return len(self._items) / span if span > 0 else float(len(self._items))

    def unique(self, key: Callable[[T], Any]) -> int:
        return len({key(i) for i in self.items()})

    def clear(self) -> None:
        with self._lock:
            self._items.clear()


class Debouncer:
    """Collapse bursts of identical triggers into one call."""

    def __init__(self, delay: float):
        self.delay = delay
        self._timer: Optional[threading.Timer] = None
        self._lock = threading.Lock()

    def call(self, fn: Callable, *args, **kwargs) -> None:
        with self._lock:
            if self._timer:
                self._timer.cancel()
            self._timer = threading.Timer(self.delay, fn, args=args, kwargs=kwargs)
            self._timer.daemon = True
            self._timer.start()

    def cancel(self) -> None:
        with self._lock:
            if self._timer:
                self._timer.cancel()
                self._timer = None


class Throttle:
    """Suppress repeat firings of the same key within a cooldown period.

    Used to stop one long-running attack from generating a thousand identical
    threat records -- the correlation engine updates the existing threat
    instead.
    """

    def __init__(self, cooldown: float):
        self.cooldown = float(cooldown)
        self._seen: Dict[Any, float] = {}
        self._lock = threading.Lock()

    def should_fire(self, key: Any) -> bool:
        now = time.time()
        with self._lock:
            last = self._seen.get(key, 0.0)
            if now - last < self.cooldown:
                return False
            self._seen[key] = now
            if len(self._seen) > 10_000:      # bound memory on long runs
                cutoff = now - self.cooldown * 4
                self._seen = {k: v for k, v in self._seen.items() if v > cutoff}
            return True

    def reset(self, key: Any = None) -> None:
        with self._lock:
            if key is None:
                self._seen.clear()
            else:
                self._seen.pop(key, None)


class Counter:
    """Thread-safe integer counters keyed by name."""

    def __init__(self) -> None:
        self._values: Dict[Any, int] = {}
        self._lock = threading.Lock()

    def incr(self, key: Any, amount: int = 1) -> int:
        with self._lock:
            self._values[key] = self._values.get(key, 0) + amount
            return self._values[key]

    def get(self, key: Any, default: int = 0) -> int:
        with self._lock:
            return self._values.get(key, default)

    def top(self, n: int = 10) -> List[Tuple[Any, int]]:
        with self._lock:
            return sorted(self._values.items(), key=lambda kv: kv[1], reverse=True)[:n]

    def snapshot(self) -> Dict[Any, int]:
        with self._lock:
            return dict(self._values)

    def total(self) -> int:
        with self._lock:
            return sum(self._values.values())

    def clear(self) -> None:
        with self._lock:
            self._values.clear()


def synchronized(fn: Callable) -> Callable:
    """Serialise access to a method using a per-instance re-entrant lock."""

    @functools.wraps(fn)
    def wrapper(self, *args, **kwargs):
        lock = getattr(self, "_sync_lock", None)
        if lock is None:
            lock = threading.RLock()
            setattr(self, "_sync_lock", lock)
        with lock:
            return fn(self, *args, **kwargs)

    return wrapper


def chunked(items: Iterable[T], size: int) -> Iterable[List[T]]:
    batch: List[T] = []
    for item in items:
        batch.append(item)
        if len(batch) >= size:
            yield batch
            batch = []
    if batch:
        yield batch
