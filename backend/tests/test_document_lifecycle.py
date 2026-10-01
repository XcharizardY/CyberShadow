"""Authority: a superseded document must not compete with its replacement, and marking one is an audited admin act.

Lifecycle is about which revision is authoritative, never about who may read: a superseded document that a caller may
not read stays unreadable even when history is requested.
"""
import os

os.environ["CYBERSHADOW_DATABASE_URL"] = "sqlite:///:memory:"
os.environ["CYBERSHADOW_EMBEDDING_PROVIDER"] = "deterministic"

import json
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app import main as main_module
from app.config import get_settings
from app.db import get_db
from app.embeddings import DeterministicEmbeddingProvider
from app.ingestion import index_upload
from app.migrations import _add_document_lifecycle, apply_migrations
from app.models import AuditEvent, User
from app.security import hash_password, token_for
from app.services.retrieval import retrieve

QUESTION = {"query": "remote work days each week", "limit": 10}
ALL_ROLES = ["employee", "manager", "admin"]


@pytest.fixture()
def env(monkeypatch):
    get_settings.cache_clear()
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    session_local = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    apply_migrations(engine)
    db = session_local()
    employee = User(username="employee", password_hash=hash_password("employee-password-12"), role="employee")
    admin = User(username="root", password_hash=hash_password("admin-password-1234"), role="admin")
    db.add_all([employee, admin]); db.commit()
    provider = DeterministicEmbeddingProvider()

    def add(name: str, text: str, roles: list[str]) -> int:
        return index_upload(db, name, "text/markdown", text.encode(), "HR", roles, provider)[0].id

    ids = SimpleNamespace(
        old=add("remote-2024.md", "Remote work policy 2024: employees may work remotely up to two days each week.", ALL_ROLES),
        new=add("remote-2026.md", "Remote work policy 2026: employees may work remotely up to three days each week.", ALL_ROLES),
        board=add("board-2024.md", "Board remote work days each week: directors work remotely five days each week.", ["admin"]),
    )
    employee_token, admin_token = token_for(employee), token_for(admin)
    db.close()

    def override_db():
        session = session_local()
        try:
            yield session
        finally:
            session.close()

    main_module.app.dependency_overrides[get_db] = override_db
    main_module.rate_windows.clear()
    monkeypatch.setattr(get_settings(), "minimum_retrieval_score", 0.0)
    monkeypatch.setattr(get_settings(), "llm_context_limit", 10)
    try:
        with TestClient(main_module.app) as client:
            yield SimpleNamespace(client=client, session=session_local, ids=ids, employee=employee_token, admin=admin_token)
    finally:
        main_module.app.dependency_overrides.clear()
        main_module.rate_windows.clear()
        engine.dispose()


def _search(env, token) -> set[str]:
    response = env.client.post("/api/v1/search", headers={"Authorization": f"Bearer {token}"}, json=QUESTION)
    assert response.status_code == 200
    return {hit["filename"] for hit in response.json()["results"]}


def _set(env, token, document_id, lifecycle, **extra):
    return env.client.post(f"/api/v1/documents/{document_id}/lifecycle", headers={"Authorization": f"Bearer {token}"}, json={"lifecycle": lifecycle, **extra})


def test_every_document_starts_current_and_competes(env):
    assert _search(env, env.employee) == {"remote-2024.md", "remote-2026.md"}


def test_a_superseded_document_stops_competing_in_search(env):
    response = _set(env, env.admin, env.ids.old, "superseded", effective_at="2024-01-01")
    assert response.status_code == 200 and response.json()["lifecycle"] == "superseded" and response.json()["effective_at"] == "2024-01-01"
    assert _search(env, env.employee) == {"remote-2026.md"}


def test_the_chat_prompt_never_contains_superseded_text(env):
    assert _set(env, env.admin, env.ids.old, "superseded").status_code == 200
    with patch("app.main.get_llm_provider") as factory:
        factory.return_value.generate.return_value = "Three days."
        response = env.client.post("/api/v1/chat", headers={"Authorization": f"Bearer {env.employee}"}, json=QUESTION)
        prompt = json.dumps(factory.return_value.generate.call_args.args[0])
    assert response.status_code == 200
    assert "up to three days" in prompt, "the current policy must reach the model, or this test proves nothing"
    assert "up to two days" not in prompt and "remote-2024.md" not in prompt
    assert "remote-2024.md" not in response.text


def test_only_admins_can_change_lifecycle(env):
    assert _set(env, env.employee, env.ids.old, "superseded").status_code == 403
    assert env.client.post(f"/api/v1/documents/{env.ids.old}/lifecycle", json={"lifecycle": "superseded"}).status_code in (401, 403)
    assert _search(env, env.employee) == {"remote-2024.md", "remote-2026.md"}  # nothing changed


def test_an_unknown_document_is_a_404_and_an_unknown_lifecycle_is_rejected(env):
    assert _set(env, env.admin, 99999, "superseded").status_code == 404
    assert _set(env, env.admin, env.ids.old, "deleted").status_code == 422


def test_restoring_a_document_makes_it_compete_again_and_both_changes_are_audited(env):
    assert _set(env, env.admin, env.ids.old, "superseded").status_code == 200
    assert _search(env, env.employee) == {"remote-2026.md"}
    assert _set(env, env.admin, env.ids.old, "current").status_code == 200
    assert _search(env, env.employee) == {"remote-2024.md", "remote-2026.md"}
    with env.session() as db:
        targets = [event.target for event in db.query(AuditEvent).filter_by(action="document_lifecycle").order_by(AuditEvent.id)]
    assert targets == ["remote-2024.md:superseded", "remote-2024.md:current"]


def test_the_document_list_and_reader_expose_the_lifecycle(env):
    _set(env, env.admin, env.ids.old, "superseded", effective_at="2024-01-01")
    listing = env.client.get("/api/v1/documents", headers={"Authorization": f"Bearer {env.employee}"}).json()["documents"]
    by_name = {item["filename"]: item for item in listing}
    assert by_name["remote-2024.md"]["lifecycle"] == "superseded" and by_name["remote-2024.md"]["effective_at"] == "2024-01-01"
    assert by_name["remote-2026.md"]["lifecycle"] == "current"
    detail = env.client.get(f"/api/v1/documents/{env.ids.old}", headers={"Authorization": f"Bearer {env.employee}"}).json()
    assert detail["lifecycle"] == "superseded"  # superseded documents stay readable; they just stop competing


def test_history_is_available_only_when_asked_for_and_never_widens_access(env):
    _set(env, env.admin, env.ids.old, "superseded")
    _set(env, env.admin, env.ids.board, "superseded")
    with env.session() as db:
        admin = db.query(User).filter_by(username="root").one()
        employee = db.query(User).filter_by(username="employee").one()
        names = lambda user, **kw: {item.filename for item in retrieve(db, user, QUESTION["query"], 10, **kw)}
        assert names(admin) == {"remote-2026.md"}
        assert names(admin, include_superseded=True) == {"remote-2024.md", "remote-2026.md", "board-2024.md"}
        assert names(employee, include_superseded=True) == {"remote-2024.md", "remote-2026.md"}  # the admin-only revision stays hidden


def test_migration_adds_the_columns_idempotently_and_defaults_existing_rows():
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    with engine.begin() as connection:
        connection.execute(text("CREATE TABLE documents (id INTEGER PRIMARY KEY, filename VARCHAR(255))"))
        connection.execute(text("INSERT INTO documents (filename) VALUES ('old.md')"))
        _add_document_lifecycle(connection)
        _add_document_lifecycle(connection)  # running it again must be harmless
        assert {"lifecycle", "effective_at"} <= {column["name"] for column in inspect(connection).get_columns("documents")}
        assert connection.execute(text("SELECT lifecycle FROM documents")).scalar() == "current"


def test_fresh_databases_record_the_migration():
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    apply_migrations(engine)
    apply_migrations(engine)  # idempotent
    assert {"lifecycle", "effective_at"} <= {column["name"] for column in inspect(engine).get_columns("documents")}
    with engine.connect() as connection:
        assert "004_document_lifecycle" in {row[0] for row in connection.execute(text("SELECT version FROM schema_migrations"))}
