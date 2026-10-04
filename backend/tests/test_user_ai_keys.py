"""Bring-your-own-key: encryption, validation, provider behaviour and the deployment-mode guard."""
import os
from types import SimpleNamespace
from unittest.mock import Mock, patch

os.environ.setdefault("CYBERSHADOW_DATABASE_URL", "sqlite:///:memory:")
os.environ.setdefault("CYBERSHADOW_EMBEDDING_PROVIDER", "deterministic")

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app import main as main_module
from app.config import ConfigurationError, Settings, get_settings
from app.db import get_db
from app.llm import AI_PROVIDER_PRESETS, LLMProviderError, OpenAICompatibleLLMProvider
from app.main import app, rate_windows
from app.migrations import apply_migrations
from app.models import User, UserAISetting
from app.security import hash_password, token_for
from app.services.ai_keys import decrypt_key, provider_for, save_setting

KEY = "sk-test-1234567890"
MESSAGES = [{"role": "user", "content": "hello"}]


def _api(monkeypatch, enabled: bool):
    if enabled:
        monkeypatch.setenv("CYBERSHADOW_MODE", "CLOUD")
        monkeypatch.setenv("CYBERSHADOW_USER_AI_KEYS_ENABLED", "1")
        monkeypatch.setenv("CYBERSHADOW_KEY_ENCRYPTION_SECRET", "k" * 40)
        monkeypatch.setenv("CYBERSHADOW_AGENT_APPROVAL_SECRET", "a" * 40)  # agent tools are on by default; CLOUD mode requires a separate key
        monkeypatch.setenv("CYBERSHADOW_SQLITE_ENCRYPTION_ENABLED", "1")
        monkeypatch.setenv("CYBERSHADOW_SQLITE_ENCRYPTION_SECRET", "database-test-key-" + "x" * 40)
    get_settings.cache_clear()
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
        rate_windows.clear()
        engine.dispose()
        get_settings.cache_clear()


@pytest.fixture()
def api(monkeypatch):
    yield from _api(monkeypatch, enabled=False)


@pytest.fixture()
def api_enabled(monkeypatch):
    yield from _api(monkeypatch, enabled=True)


def save(api, **overrides):
    body = {"provider": "openai", "model": "gpt-4o-mini", "api_key": KEY, "active": True, "acknowledged": True, **overrides}
    return api.client.put("/api/v1/me/ai", json=body, headers=api.headers)


# --- off by default -------------------------------------------------------------------------------------------

def test_personal_keys_are_off_by_default(api):
    reported = api.client.get("/api/v1/me/ai", headers=api.headers).json()
    assert reported["enabled"] is False and reported["setting"] is None
    assert save(api).status_code == 403
    assert api.client.post("/api/v1/me/ai/test", headers=api.headers).status_code == 403


def test_the_feature_requires_cloud_mode():
    base = {"jwt_secret": "x" * 40, "key_encryption_secret": "k" * 40, "bootstrap_admin_password": "", "agent_tools_enabled": False,
            "sqlite_encryption_enabled": True, "sqlite_encryption_secret": "d" * 40}
    for mode in ("LOCAL", "ON_PREMISES"):
        with pytest.raises(ConfigurationError):
            Settings(mode=mode, user_ai_keys_enabled=True, **base).validate_for_runtime()
    Settings(mode="CLOUD", user_ai_keys_enabled=True, **base).validate_for_runtime()


def test_the_feature_requires_its_own_encryption_secret():
    base = {"mode": "CLOUD", "user_ai_keys_enabled": True, "jwt_secret": "x" * 40, "bootstrap_admin_password": "", "agent_tools_enabled": False,
            "sqlite_encryption_enabled": True, "sqlite_encryption_secret": "d" * 40}
    for secret in ("", "too-short", "x" * 40):  # missing, weak, and the JWT secret reused
        with pytest.raises(ConfigurationError, match="KEY_ENCRYPTION_SECRET"):
            Settings(key_encryption_secret=secret, **base).validate_for_runtime()
    Settings(key_encryption_secret="k" * 40, **base).validate_for_runtime()
    Settings(mode="CLOUD", user_ai_keys_enabled=False, jwt_secret="x" * 40, key_encryption_secret="", bootstrap_admin_password="", agent_tools_enabled=False,
             sqlite_encryption_enabled=True, sqlite_encryption_secret="d" * 40).validate_for_runtime()  # feature off: no extra key-encryption secret needed


# --- saving, encryption, validation -----------------------------------------------------------------------------

def test_saving_requires_the_user_to_acknowledge_data_leaves_the_machine(api_enabled):
    assert save(api_enabled, acknowledged=False).status_code == 422
    assert save(api_enabled, acknowledged=False, active=False).status_code == 200  # switching it off needs no confirmation


def test_the_key_is_encrypted_at_rest_and_never_returned(api_enabled):
    saved = save(api_enabled)
    assert saved.status_code == 200
    assert KEY not in saved.text and saved.json()["setting"]["key_hint"] == "7890"
    assert KEY not in api_enabled.client.get("/api/v1/me/ai", headers=api_enabled.headers).text
    with api_enabled.session() as db:
        row = db.get(UserAISetting, api_enabled.user_id)
        assert KEY not in row.api_key_encrypted
        assert decrypt_key(get_settings(), row.api_key_encrypted) == KEY


def test_ciphertext_made_under_another_secret_is_unreadable():
    mine = Settings(jwt_secret="a" * 40, key_encryption_secret="a" * 40)
    other = Settings(jwt_secret="b" * 40, key_encryption_secret="b" * 40)
    from app.services.ai_keys import encrypt_key
    assert decrypt_key(other, encrypt_key(mine, KEY)) is None


def test_bad_input_is_rejected(api_enabled):
    assert save(api_enabled, provider="evil").status_code == 422
    assert save(api_enabled, model="gpt 4 !").status_code == 422
    assert save(api_enabled, api_key="short").status_code == 422
    assert save(api_enabled, api_key="has a space inside it").status_code == 422
    assert save(api_enabled, api_key=None).status_code == 422  # nothing saved yet, so a key is required


def test_a_blank_key_keeps_the_saved_one_but_never_for_a_different_provider(api_enabled):
    assert save(api_enabled).status_code == 200
    assert save(api_enabled, model="gpt-4o", api_key=None).status_code == 200
    with api_enabled.session() as db:
        row = db.get(UserAISetting, api_enabled.user_id)
        assert row.model == "gpt-4o" and decrypt_key(get_settings(), row.api_key_encrypted) == KEY
    assert save(api_enabled, provider="groq", api_key=None).status_code == 422  # would send the OpenAI key to Groq


def test_removing_the_key_deletes_it(api_enabled):
    save(api_enabled)
    assert api_enabled.client.delete("/api/v1/me/ai", headers=api_enabled.headers).json() == {"removed": True}
    assert api_enabled.client.get("/api/v1/me/ai", headers=api_enabled.headers).json()["setting"] is None
    with api_enabled.session() as db:
        assert db.get(UserAISetting, api_enabled.user_id) is None


def test_the_audit_trail_records_the_provider_and_never_the_key(api_enabled):
    save(api_enabled)
    with api_enabled.session() as db:
        from app.models import AuditEvent
        events = [(e.action, e.target) for e in db.query(AuditEvent).all()]
    assert ("ai_key_set", "openai") in events
    assert all(KEY not in target for _, target in events)


# --- connection test and provider behaviour ----------------------------------------------------------------------

def test_connection_test_sends_the_key_only_to_the_fixed_provider_url(api_enabled):
    save(api_enabled)
    response = Mock(); response.raise_for_status.return_value = None; response.json.return_value = {"choices": [{"message": {"content": "OK"}}]}
    with patch("app.llm.httpx.post", return_value=response) as post:
        assert api_enabled.client.post("/api/v1/me/ai/test", headers=api_enabled.headers).json()["ok"] is True
    assert post.call_args.args[0] == "https://api.openai.com/v1/chat/completions"
    assert post.call_args.kwargs["headers"]["Authorization"] == f"Bearer {KEY}"


def test_a_rejected_key_gives_a_friendly_reason_without_leaking_it(api_enabled):
    save(api_enabled)
    response = Mock(); response.raise_for_status.side_effect = httpx.HTTPStatusError("boom", request=Mock(), response=Mock(status_code=401))
    with patch("app.llm.httpx.post", return_value=response):
        result = api_enabled.client.post("/api/v1/me/ai/test", headers=api_enabled.headers).json()
    assert result["ok"] is False and "rejected the API key" in result["detail"] and KEY not in result["detail"]


def test_provider_errors_are_explained_safely():
    provider = OpenAICompatibleLLMProvider("OpenAI", "https://api.openai.com/v1", KEY, "gpt-4o-mini", 5)
    response = Mock(); response.raise_for_status.side_effect = httpx.HTTPStatusError("x", request=Mock(), response=Mock(status_code=429))
    with patch("app.llm.httpx.post", return_value=response), pytest.raises(LLMProviderError) as caught:
        provider.generate(MESSAGES)
    assert "rate limit" in str(caught.value) and KEY not in str(caught.value)
    with patch("app.llm.httpx.post", side_effect=httpx.ConnectError("down")), pytest.raises(LLMProviderError, match="could not be reached"):
        provider.generate(MESSAGES)


def test_streaming_assembles_tokens_and_ignores_noise():
    class FakeStream:
        def __init__(self, lines): self.lines = lines
        def __enter__(self): return self
        def __exit__(self, *exc): return False
        def raise_for_status(self): return None
        def iter_lines(self): return iter(self.lines)
    lines = [": keep-alive", "", 'data: {"choices":[{"delta":{"role":"assistant"}}]}', 'data: {"choices":[{"delta":{"content":"Hel"}}]}', 'data: {"choices":[{"delta":{"content":"lo"}}]}', "data: [DONE]"]
    provider = OpenAICompatibleLLMProvider("OpenAI", "https://api.openai.com/v1", KEY, "gpt-4o-mini", 5)
    with patch("app.llm.httpx.stream", return_value=FakeStream(lines)):
        assert "".join(provider.stream(MESSAGES)) == "Hello"


def test_every_preset_is_https_and_credential_free():
    assert AI_PROVIDER_PRESETS
    for preset in AI_PROVIDER_PRESETS.values():
        assert preset["base_url"].startswith("https://") and "@" not in preset["base_url"]


# --- which provider answers ---------------------------------------------------------------------------------------

def test_provider_selection_follows_the_deployment_flag_and_the_users_switch(api_enabled):
    cloud = Settings(mode="CLOUD", user_ai_keys_enabled=True, jwt_secret="x" * 40)
    off = Settings(jwt_secret="x" * 40, user_ai_keys_enabled=False)
    with api_enabled.session() as db:
        user = db.get(User, api_enabled.user_id)
        assert provider_for(db, user, cloud) is None  # nothing saved yet
        save_setting(db, cloud, user, provider="openai", model="gpt-4o-mini", api_key=KEY, active=True)
        chosen = provider_for(db, user, cloud)
        assert isinstance(chosen, OpenAICompatibleLLMProvider) and chosen.model == "gpt-4o-mini"
        assert provider_for(db, user, off) is None  # deployment switched the feature off
        save_setting(db, cloud, user, provider="openai", model="gpt-4o-mini", api_key=None, active=False)
        assert provider_for(db, user, cloud) is None  # the user switched it off
        assert provider_for(db, user, cloud, require_active=False) is not None


def test_an_unreadable_saved_key_is_reported_not_guessed(api_enabled):
    mine = Settings(mode="CLOUD", user_ai_keys_enabled=True, jwt_secret="x" * 40, key_encryption_secret="a" * 40)
    rotated = Settings(mode="CLOUD", user_ai_keys_enabled=True, jwt_secret="x" * 40, key_encryption_secret="b" * 40)
    with api_enabled.session() as db:
        user = db.get(User, api_enabled.user_id)
        save_setting(db, mine, user, provider="openai", model="gpt-4o-mini", api_key=KEY, active=True)
        with pytest.raises(ValueError, match="enter it again"):
            provider_for(db, user, rotated)


def test_migration_005_creates_the_table():
    engine = create_engine("sqlite:///:memory:")
    apply_migrations(engine)
    assert "user_ai_settings" in inspect(engine).get_table_names()
