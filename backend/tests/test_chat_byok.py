"""Integration: chat actually uses the signed-in user's hosted model, and only when retrieval has content."""
import json
import os
from types import SimpleNamespace
from unittest.mock import Mock, patch

os.environ.setdefault("CYBERSHADOW_DATABASE_URL", "sqlite:///:memory:")
os.environ.setdefault("CYBERSHADOW_EMBEDDING_PROVIDER", "deterministic")

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app import main as main_module
from app.config import get_settings
from app.db import get_db
from app.embeddings import DeterministicEmbeddingProvider
from app.ingestion import index_upload
from app.main import app
from app.migrations import apply_migrations
from app.models import User
from app.security import hash_password, token_for
from app.services.ai_keys import save_setting


KEY = "sk-test-1234567890"


@pytest.fixture()
def byok(monkeypatch):
    monkeypatch.setenv("CYBERSHADOW_MODE", "CLOUD")
    monkeypatch.setenv("CYBERSHADOW_USER_AI_KEYS_ENABLED", "1")
    monkeypatch.setenv("CYBERSHADOW_KEY_ENCRYPTION_SECRET", "k" * 40)
    monkeypatch.setenv("CYBERSHADOW_AGENT_APPROVAL_SECRET", "a" * 40)  # agent tools are on by default; CLOUD mode requires a separate key
    monkeypatch.setenv("CYBERSHADOW_SQLITE_ENCRYPTION_ENABLED", "1")
    monkeypatch.setenv("CYBERSHADOW_SQLITE_ENCRYPTION_SECRET", "database-test-key-" + "x" * 40)
    get_settings.cache_clear()
    from app.main import rate_windows
    rate_windows.clear()
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    session_local = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    monkeypatch.setattr(main_module, "engine", engine)  # bootstrap must not touch the workspace database
    apply_migrations(engine)
    with session_local() as db:
        user = User(username="alice", password_hash=hash_password("test-password-123"), role="employee")
        db.add(user)
        db.commit()
        db.refresh(user)
        index_upload(db, "vacation-policy.md", "text/markdown", b"Every employee receives 20 paid vacation days.", "HR", ["employee"], DeterministicEmbeddingProvider())
        save_setting(db, get_settings(), user, provider="openai", model="gpt-4o-mini", api_key=KEY, active=True)
        user_id, token = user.id, token_for(user)

    def override_db():
        session = session_local()
        try:
            yield session
        finally:
            session.close()

    monkeypatch.setattr(main_module, "get_db", override_db)  # bootstrap uses this module-level name
    app.dependency_overrides[get_db] = override_db
    try:
        with TestClient(app) as client:
            yield SimpleNamespace(client=client, headers={"Authorization": f"Bearer {token}"}, user_id=user_id, session=session_local)
    finally:
        app.dependency_overrides.clear()
        from app.main import rate_windows
        rate_windows.clear()
        engine.dispose()
        get_settings.cache_clear()


def _chat_response(text):
    response = Mock()
    response.raise_for_status.return_value = None
    response.json.return_value = {"choices": [{"message": {"content": text}}]}
    return response


class FakeStream:
    def __init__(self, lines):
        self.lines = lines

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def raise_for_status(self):
        return None

    def iter_lines(self):
        return iter(self.lines)


def test_non_stream_chat_uses_the_users_key(byok):
    answer = "You receive 20 paid vacation days."
    with patch("app.llm.httpx.post", return_value=_chat_response(answer)) as post:
        body = byok.client.post("/api/v1/chat", headers=byok.headers, json={"query": "How many vacation days?", "limit": 3}).json()

    assert body["answer"] == answer
    assert body["generation_mode"] == "OpenAI:gpt-4o-mini (your API key)"
    assert post.call_args.args[0] == "https://api.openai.com/v1/chat/completions"
    assert post.call_args.kwargs["headers"]["Authorization"] == f"Bearer {KEY}"
    assert body["citations"] and body["citations"][0]["filename"] == "vacation-policy.md"


def test_non_stream_chat_does_not_call_the_provider_without_context(byok, monkeypatch):
    mock = Mock(side_effect=AssertionError("the provider was called on a refused query"))
    with patch("app.llm.httpx.post", mock):
        body = byok.client.post("/api/v1/chat", headers=byok.headers, json={"query": "quantum xylophone zeppelin", "limit": 3}).json()
    assert body["answer"] == "The available company documentation does not contain enough information to answer this question."
    assert body["citations"] == []
    mock.assert_not_called()


def test_stream_chat_uses_the_users_key(byok):
    lines = ['data: {"choices":[{"delta":{"content":"20 "}}]}', 'data: {"choices":[{"delta":{"content":"days"}}]}', "data: [DONE]"]
    with patch("app.llm.httpx.stream", return_value=FakeStream(lines)) as stream:
        response = byok.client.post("/api/v1/chat/stream", headers=byok.headers, json={"query": "How many vacation days?", "limit": 3})
    assert response.status_code == 200
    tokens = [json.loads(block.split("data: ", 1)[1]) for block in response.text.split("\n\n") if block.startswith("event: token")]
    assert "".join(tokens) == "20 days"
    assert stream.call_args.args[1] == "https://api.openai.com/v1/chat/completions"
    assert stream.call_args.kwargs["headers"]["Authorization"] == f"Bearer {KEY}"


def test_the_audit_trail_records_the_personal_provider_and_never_the_key(byok):
    with patch("app.llm.httpx.post", return_value=_chat_response("You receive 20 paid vacation days.")):
        byok.client.post("/api/v1/chat", headers=byok.headers, json={"query": "How many vacation days?", "limit": 3})
    with byok.session() as db:
        from app.models import AuditEvent
        events = [(event.action, event.target, event.outcome) for event in db.query(AuditEvent).order_by(AuditEvent.id)]
    assert ("chat", "OpenAI", "success") in events  # which provider received the question
    assert all(KEY not in (target or "") for _, target, _ in events)


def test_a_provider_outage_is_audited_as_a_failure(byok):
    with patch("app.llm.httpx.post", side_effect=httpx.ConnectError("down")):
        response = byok.client.post("/api/v1/chat", headers=byok.headers, json={"query": "How many vacation days?", "limit": 3})
    assert response.status_code == 503 and "could not be reached" in response.json()["detail"]
    with byok.session() as db:
        from app.models import AuditEvent
        assert [event.outcome for event in db.query(AuditEvent).filter_by(action="chat")] == ["failure"]