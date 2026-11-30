"""The deployment status shown to users must report what the server is actually configured to do."""
import os
from types import SimpleNamespace

os.environ.setdefault("CYBERSHADOW_DATABASE_URL", "sqlite:///:memory:")
os.environ.setdefault("CYBERSHADOW_EMBEDDING_PROVIDER", "deterministic")

import pytest

from app.config import DeploymentMode, Settings, WorkspaceType
from app.services.status import describe_deployment


def provider(name, model):
    return lambda _settings: SimpleNamespace(name=name, model=model)


def failing(message):
    def factory(_settings):
        raise RuntimeError(message)
    return factory


def test_local_mode_reports_the_providers_actually_in_use():
    status = describe_deployment(Settings(mode="LOCAL", ollama_url="http://localhost:11434"), provider("ollama", "nomic-embed-text"), provider("ollama", "llama3.2:3b"))
    assert status == {"mode": "LOCAL", "workspace_type": "PERSONAL", "desktop_company_setup_available": False, "local_enforced": True, "external_ai_enabled": False,
                      "web_access_enabled": False,
                      "embedding": {"provider": "ollama", "model": "nomic-embed-text"}, "llm": {"provider": "ollama", "model": "llama3.2:3b"}, "model_endpoint_host": "localhost"}


def test_a_deterministic_provider_is_not_reported_as_the_configured_model():
    status = describe_deployment(Settings(mode="LOCAL", embedding_model="nomic-embed-text"), provider("deterministic-test", "hashing-256"), provider("ollama", "llama3.2:3b"))
    assert status["embedding"] == {"provider": "deterministic-test", "model": "hashing-256"}


def test_no_endpoint_is_reported_when_nothing_uses_ollama():
    status = describe_deployment(Settings(mode="LOCAL"), provider("deterministic-test", "hashing-256"), provider("scripted", "x"))
    assert status["model_endpoint_host"] is None


def test_workspace_type_is_explicit_or_inferred_for_legacy_deployments():
    assert Settings().effective_workspace_type == WorkspaceType.PERSONAL
    assert Settings(mode="ON_PREMISES").effective_workspace_type == WorkspaceType.COMPANY
    status = describe_deployment(Settings(mode="ON_PREMISES"), provider("ollama", "m"), provider("ollama", "m"))
    assert status["workspace_type"] == "COMPANY"


def test_cloud_mode_is_reported_as_external_and_not_local():
    status = describe_deployment(Settings(mode="CLOUD"), provider("ollama", "m"), provider("ollama", "m"))
    assert status["mode"] == "CLOUD" and status["external_ai_enabled"] is True and status["local_enforced"] is False


def test_on_premises_is_not_presented_as_local():
    status = describe_deployment(Settings(mode="ON_PREMISES"), provider("ollama", "m"), provider("ollama", "m"))
    assert status["local_enforced"] is False and status["external_ai_enabled"] is False


def test_a_refused_endpoint_is_reported_instead_of_hidden():
    status = describe_deployment(Settings(mode="LOCAL", ollama_url="http://evil.example:11434"), failing("LOCAL mode permits only allow-listed model hosts"), provider("ollama", "m"))
    assert status["embedding"]["model"] is None and "allow-listed" in status["embedding"]["error"]
    assert status["local_enforced"] is True  # the refusal is the enforcement working


def test_the_report_contains_no_secrets():
    settings = Settings(mode="LOCAL", jwt_secret="super-secret-value-that-must-not-leak-0123456789", bootstrap_admin_password="hunter2-hunter2")
    text = str(describe_deployment(settings, provider("ollama", "m"), provider("ollama", "m")))
    assert "super-secret" not in text and "hunter2" not in text and "jwt" not in text.lower()


# --- through the HTTP API ----------------------------------------------------------------------------------------

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import get_settings
from app.db import get_db
from app.main import app, rate_windows
from app.migrations import apply_migrations
from app.models import User
from app.security import hash_password, token_for


@pytest.fixture()
def api():
    get_settings.cache_clear()
    rate_windows.clear()
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    session_local = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    apply_migrations(engine)
    with session_local() as db:
        user = User(username="emp", password_hash=hash_password("test-password-123"), role="employee")
        db.add(user); db.commit(); db.refresh(user)
        headers = {"Authorization": f"Bearer {token_for(user)}"}

    def override_db():
        session = session_local()
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db] = override_db
    try:
        with TestClient(app) as client:
            yield SimpleNamespace(client=client, headers=headers)
    finally:
        app.dependency_overrides.clear(); rate_windows.clear(); engine.dispose()


def test_status_requires_authentication(api):
    assert api.client.get("/api/v1/system/status").status_code == 401


def test_any_signed_in_role_can_read_the_status(api):
    response = api.client.get("/api/v1/system/status", headers=api.headers)
    assert response.status_code == 200
    body = response.json()
    assert set(body) == {"mode", "workspace_type", "desktop_company_setup_available", "local_enforced", "external_ai_enabled", "web_access_enabled", "embedding", "llm", "model_endpoint_host"}
    assert body["mode"] == get_settings().mode.value and body["embedding"]["provider"] == "deterministic-test"


def test_the_api_status_leaks_no_secret(api):
    text = api.client.get("/api/v1/system/status", headers=api.headers).text
    assert get_settings().jwt_secret not in text


def test_health_reports_only_availability_not_provider_details(api, monkeypatch):
    from app import main as main_module

    def broken(_settings):
        raise main_module.EmbeddingProviderError("http://internal-ollama:11434 refused")

    monkeypatch.setattr(main_module, "get_embedding_provider", broken)
    monkeypatch.setattr(main_module, "get_llm_provider", lambda _settings: SimpleNamespace(
        availability=lambda: {"available": False, "detail": "model 'secret-model' is not installed"}))
    response = api.client.get("/health")
    assert response.status_code == 200
    assert response.json()["embedding"] == {"available": False}
    assert response.json()["llm"] == {"available": False}
    assert "internal-ollama" not in response.text and "secret-model" not in response.text


def test_the_api_reports_cloud_mode_truthfully(api, monkeypatch):
    monkeypatch.setattr(get_settings(), "mode", DeploymentMode.CLOUD)
    body = api.client.get("/api/v1/system/status", headers=api.headers).json()
    assert body["external_ai_enabled"] is True and body["local_enforced"] is False
