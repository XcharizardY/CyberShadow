"""Failed-login throttle: slows password guessing without adding a new failure mode for honest users.

Only FAILED attempts count, so a correct password never spends budget. State is process-local, like the request rate
limiter; a multi-worker deployment needs a shared store (for example Redis) behind this same interface.

The login and password-change endpoints are synchronous, so FastAPI runs them on a thread pool and several requests can
reach this object at once. Every public method holds one lock, which keeps the check-then-delete sequences and the
eviction scan atomic (an unlocked version can raise KeyError or "dictionary changed size during iteration", which would
surface as a 500 on login).
"""
import math
import threading
import time
from collections import deque
from collections.abc import Callable

MAX_TRACKED_KEYS = 10_000


class LoginThrottle:
    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._failures: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def _live(self, key: str, window: float, now: float) -> deque[float]:
        """Failures for `key` inside the window; expired entries (and empty keys) are dropped. Caller holds the lock."""
        entries = self._failures.get(key)
        if entries is None:
            return deque()
        while entries and entries[0] <= now - window:
            entries.popleft()
        if not entries:
            del self._failures[key]
        return entries

    def retry_after(self, key: str, max_failures: int, window: float) -> int:
        """Whole seconds the caller must wait before another attempt; 0 means it may proceed. max_failures <= 0 disables."""
        if max_failures <= 0:
            return 0
        with self._lock:
            now = self._clock()
            entries = self._live(key, window, now)
            if len(entries) < max_failures:
                return 0
            return max(1, math.ceil(entries[0] + window - now))

    def record_failure(self, key: str, window: float) -> None:
        with self._lock:
            now = self._clock()
            self._live(key, window, now)
            self._failures.setdefault(key, deque()).append(now)
            if len(self._failures) > MAX_TRACKED_KEYS:
                self._evict(now, window)

    def clear(self, key: str) -> None:
        with self._lock:
            self._failures.pop(key, None)

    def reset(self) -> None:
        with self._lock:
            self._failures.clear()

    def _evict(self, now: float, window: float) -> None:
        """Bound memory: drop expired keys first, then the oldest-tracked ones. Caller holds the lock."""
        for key in [name for name, entries in self._failures.items() if not entries or entries[-1] <= now - window]:
            del self._failures[key]
        while len(self._failures) > MAX_TRACKED_KEYS:
            del self._failures[next(iter(self._failures))]
