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
        self._in_flight: dict[str, int] = {}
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

    def begin_attempt(self, limits: tuple[tuple[str, int], ...], window: float) -> int:
        """Atomically check limits and reserve capacity for one authentication attempt.

        A reservation counts toward the limit while the password hash is being checked, so a burst cannot
        send an unlimited number of concurrent guesses through a check-then-record gap. Returns the retry
        delay, or zero when the caller must finish the reservation with `finish_attempt`.
        """
        active_limits = tuple((key, limit) for key, limit in limits if limit > 0)
        if not active_limits:
            return 0
        with self._lock:
            now = self._clock()
            entries_by_key = {key: self._live(key, window, now) for key, _limit in active_limits}
            for key, limit in active_limits:
                entries = entries_by_key[key]
                if len(entries) >= limit:
                    return max(1, math.ceil(entries[0] + window - now))
                if len(entries) + self._in_flight.get(key, 0) >= limit:
                    return max(1, math.ceil(entries[0] + window - now)) if entries else 1

            new_keys = {key for key, _limit in active_limits if key not in self._in_flight and key not in self._failures}
            if len(set(self._in_flight) | set(self._failures) | new_keys) > MAX_TRACKED_KEYS:
                return 1
            for key, _limit in active_limits:
                self._in_flight[key] = self._in_flight.get(key, 0) + 1
            return 0

    def finish_attempt(self, keys: tuple[str, ...], window: float, *, failed: bool) -> None:
        """Release an admitted attempt and atomically record failure or clear failures on success."""
        with self._lock:
            now = self._clock()
            for key in keys:
                count = self._in_flight.get(key, 0)
                if count <= 1:
                    self._in_flight.pop(key, None)
                else:
                    self._in_flight[key] = count - 1
                if failed:
                    self._live(key, window, now)
                    self._failures.setdefault(key, deque()).append(now)
                else:
                    self._failures.pop(key, None)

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
            self._in_flight.clear()

    def _evict(self, now: float, window: float) -> None:
        """Bound memory: drop expired keys first, then the oldest-tracked ones. Caller holds the lock."""
        for key in [name for name, entries in self._failures.items() if not entries or entries[-1] <= now - window]:
            del self._failures[key]
        while len(self._failures) > MAX_TRACKED_KEYS:
            del self._failures[next(iter(self._failures))]
