"""Process-wide admission control without an unbounded wait queue."""

from __future__ import annotations

import threading
from collections.abc import Callable

from starlette.responses import JSONResponse


class RequestGate:
    """A blocking-free concurrency counter for in-flight API requests.

    The lock protects only two integer updates. A request either enters immediately or is rejected with backpressure;
    it never waits in an in-memory queue that could grow without bound.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._active = 0

    @property
    def active(self) -> int:
        with self._lock:
            return self._active

    def try_enter(self, limit: int) -> bool:
        with self._lock:
            if self._active >= limit:
                return False
            self._active += 1
            return True

    def leave(self) -> None:
        with self._lock:
            if self._active <= 0:
                raise RuntimeError("request gate released without a matching entry")
            self._active -= 1


class AdmissionMiddleware:
    """Hold one admission slot for the complete ASGI call, including a streaming response body."""

    def __init__(self, app, *, gate: RequestGate, limit_provider: Callable[[], int]) -> None:
        self.app = app
        self.gate = gate
        self.limit_provider = limit_provider

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] != "http" or not scope.get("path", "").startswith("/api/"):
            await self.app(scope, receive, send)
            return
        if not self.gate.try_enter(self.limit_provider()):
            response = JSONResponse(
                {"detail": "The server is busy. Retry shortly."},
                status_code=503,
                headers={"Retry-After": "1"},
            )
            await response(scope, receive, send)
            return
        try:
            await self.app(scope, receive, send)
        finally:
            self.gate.leave()
