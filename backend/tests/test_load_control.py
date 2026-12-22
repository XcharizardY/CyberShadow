"""The global request gate bounds in-flight work and rejects excess requests instead of queueing them."""

from __future__ import annotations

import asyncio

import pytest

from app.admission import AdmissionMiddleware, RequestGate


def test_gate_counts_entries_and_releases():
    gate = RequestGate()
    assert gate.try_enter(1) is True
    assert gate.try_enter(1) is False
    assert gate.active == 1
    gate.leave()
    assert gate.try_enter(1) is True
    gate.leave()
    assert gate.active == 0


def test_admission_rejects_while_a_streaming_request_is_in_flight():
    async def scenario():
        entered = asyncio.Event()
        release = asyncio.Event()

        async def slow_app(scope, receive, send):
            entered.set()
            await release.wait()
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok"})

        gate = RequestGate()
        middleware = AdmissionMiddleware(slow_app, gate=gate, limit_provider=lambda: 1)
        scope = {"type": "http", "method": "GET", "path": "/api/v1/slow", "headers": []}

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        first_messages = []

        async def first_send(message):
            first_messages.append(message)

        first = asyncio.create_task(middleware(scope, receive, first_send))
        await entered.wait()

        second_messages = []

        async def second_send(message):
            second_messages.append(message)

        await middleware(scope, receive, second_send)
        assert second_messages[0]["status"] == 503
        assert any(name.lower() == b"retry-after" for name, _ in second_messages[0]["headers"])
        assert gate.active == 1

        release.set()
        await first
        assert first_messages[0]["status"] == 200
        assert gate.active == 0

    asyncio.run(scenario())


def test_admission_ignores_non_api_paths():
    gate = RequestGate()
    gate.try_enter(1)

    async def scenario():
        seen = []

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        async def app(scope, request_receive, send):
            seen.append(scope["path"])

        wrapped = AdmissionMiddleware(app, gate=gate, limit_provider=lambda: 1)
        await wrapped({"type": "http", "path": "/health", "headers": []}, receive, lambda message: None)
        assert seen == ["/health"]

    asyncio.run(scenario())


def test_admission_503_preserves_desktop_cors_headers(monkeypatch):
    from fastapi.testclient import TestClient

    from app.config import get_settings
    from app.main import app, request_gate

    monkeypatch.setenv("CYBERSHADOW_MAX_CONCURRENT_REQUESTS", "1")
    get_settings.cache_clear()
    entered = request_gate.try_enter(1)
    assert entered is True
    try:
        client = TestClient(app, raise_server_exceptions=False)
        response = client.get("/api/v1/auth/providers", headers={"Origin": "cybershadow://app"})
        assert response.status_code == 503
        assert response.headers.get("access-control-allow-origin") == "cybershadow://app"
        assert response.headers.get("access-control-allow-credentials") == "true"
    finally:
        request_gate.leave()
        get_settings.cache_clear()
