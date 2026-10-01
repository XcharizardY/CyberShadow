"""Revision history: replacements keep the old version, history is authorization-filtered, and
history mode is an explicit, labelled opt-in rather than a retrieval default.
"""
import os

os.environ["CYBERSHADOW_DATABASE_URL"] = "sqlite:///:memory:"
os.environ["CYBERSHADOW_EMBEDDING_PROVIDER"] = "deterministic"

from types import SimpleNamespace
from unittest.mock import patch

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app import indexing
from app import main as main_module
from app.config import get_settings
from app.db import get_db
from app.embeddings import DeterministicEmbeddingProvider
from app.ingestion import index_upload
from app.migrations import _add_document_revisions, apply_migrations
from app.models import AuditEvent, Document, User
from app.security import hash_password, token_for
from app.services.retrieval import retrieve

ALL_ROLES = ["employee", "manager", "admin"]


@pytest.fixture()
def env(monkeypatch):
    get_settings.cache_clear()
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    session_local = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    apply_migrations(engine)
    db = session_local()
    employee = User(username="employee", password_hash=hash_password("employee-password-12"), role="employee")
    manager = User(username="manager", password_hash=hash_password("manager-password-123"), role="manager")
    admin = User(username="root", password_hash=hash_password("admin-password-1234"), role="admin")
    db.add_all([employee, manager, admin])
    db.commit()
    employee_token, manager_token, admin_token = token_for(employee), token_for(manager), token_for(admin)
    db.close()
    provider = DeterministicEmbeddingProvider()

    def add(name: str, body: str, roles: list[str], *, actor: str | None = None, supersedes_id: int | None = None,
            source: str = "HR") -> int:
        session = session_local()
        try:
            actor_user = session.query(User).filter_by(username=actor).one() if actor else None
            document, _ = index_upload(
                session, name, "text/markdown", body.encode(), source, roles, provider,
                actor=actor_user, supersedes_id=supersedes_id,
            )
            return document.id
        finally:
            session.close()

    def override_db():
        session = session_local()
        try:
            yield session
        finally:
            session.close()

    monkeypatch.setattr(indexing, "SessionLocal", session_local)
    main_module.app.dependency_overrides[get_db] = override_db
    main_module.rate_windows.clear()
    monkeypatch.setattr(get_settings(), "minimum_retrieval_score", 0.0)
    monkeypatch.setattr(get_settings(), "llm_context_limit", 10)
    try:
        with TestClient(main_module.app) as client:
            yield SimpleNamespace(
                client=client, session=session_local, add=add,
                employee=employee_token, manager=manager_token, admin=admin_token,
            )
    finally:
        main_module.app.dependency_overrides.clear()
        main_module.rate_windows.clear()
        engine.dispose()


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def test_revision_migration_is_idempotent_and_recorded():
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    with engine.begin() as connection:
        connection.execute(text("CREATE TABLE documents (id INTEGER PRIMARY KEY, filename VARCHAR(255))"))
        connection.execute(text("INSERT INTO documents (filename) VALUES ('old.md')"))
        _add_document_revisions(connection)
        _add_document_revisions(connection)
        columns = {column["name"] for column in inspect(connection).get_columns("documents")}
        indexes = {index["name"] for index in inspect(connection).get_indexes("documents")}
    assert {"supersedes_id", "revision_root_id"} <= columns
    assert {"ix_documents_supersedes_id", "ix_documents_revision_root_id"} <= indexes

    fresh = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    apply_migrations(fresh)
    apply_migrations(fresh)
    with fresh.connect() as connection:
        assert "015_document_revisions" in {row[0] for row in connection.execute(text("SELECT version FROM schema_migrations"))}


def test_same_name_replacement_preserves_and_links_the_old_revision(env):
    old = env.add("remote-policy.md", "Remote work policy 2024: two days each week.", ALL_ROLES)
    new = env.add("remote-policy.md", "Remote work policy 2026: three days each week.", ALL_ROLES)
    with env.session() as db:
        old_row, new_row = db.get(Document, old), db.get(Document, new)
        assert old_row.lifecycle == "superseded" and old_row.text.startswith("Remote work policy 2024")
        assert new_row.lifecycle == "current"
        assert new_row.supersedes_id == old and new_row.revision_root_id == old
        employee = db.query(User).filter_by(username="employee").one()
        current = retrieve(db, employee, "remote work days each week", 10)
        history = retrieve(db, employee, "remote work days each week", 10, include_superseded=True)
    assert {item.document_id for item in current} == {new}
    assert {item.document_id for item in history} == {old, new}


def test_history_endpoint_is_authorization_filtered(env):
    old = env.add("remote-policy.md", "Remote work policy 2024: two days each week.", ["employee"])
    new = env.add("remote-policy.md", "Remote work policy 2026: three days each week.", ["admin"], actor="root")
    employee = env.client.get(f"/api/v1/documents/{old}/history", headers=_auth(env.employee))
    assert employee.status_code == 200
    assert [row["id"] for row in employee.json()["revisions"]] == [old]
    assert employee.json()["revisions"][0]["lifecycle"] == "superseded"

    assert env.client.get(f"/api/v1/documents/{new}/history", headers=_auth(env.employee)).status_code == 404
    admin = env.client.get(f"/api/v1/documents/{old}/history", headers=_auth(env.admin))
    assert admin.status_code == 200
    assert [row["id"] for row in admin.json()["revisions"]] == [old, new]
    with env.session() as db:
        assert {event.outcome for event in db.query(AuditEvent).filter_by(action="document_history")} == {"success", "denied"}


def test_a_readable_revision_does_not_leak_an_unreadable_predecessor_id(env):
    hidden = env.add("policy.md", "Policy version one.", ["admin"])
    visible = env.add("policy.md", "Policy version two.", ["employee"], actor="root")
    history = env.client.get(f"/api/v1/documents/{visible}/history", headers=_auth(env.employee))
    assert history.status_code == 200
    revisions = history.json()["revisions"]
    assert [row["id"] for row in revisions] == [visible]
    assert revisions[0]["supersedes_id"] is None

    listing = env.client.get("/api/v1/documents", headers=_auth(env.employee)).json()["documents"]
    entry = next(row for row in listing if row["id"] == visible)
    assert entry["supersedes_id"] is None and entry["revision_root_id"] is None
    detail = env.client.get(f"/api/v1/documents/{visible}", headers=_auth(env.employee)).json()
    assert detail["supersedes_id"] is None and detail["revision_root_id"] is None

    admin = env.client.get(f"/api/v1/documents/{visible}/history", headers=_auth(env.admin)).json()["revisions"]
    assert [row["id"] for row in admin] == [hidden, visible]
    assert admin[1]["supersedes_id"] == hidden


def test_search_history_mode_is_opt_in_and_never_widens_access(env):
    old = env.add("remote-policy.md", "Remote work policy 2024: two days each week.", ["employee"])
    new = env.add("remote-policy.md", "Remote work policy 2026: three days each week.", ["admin"], actor="root")
    body = {"query": "remote work days each week", "limit": 10}
    default = env.client.post("/api/v1/search", headers=_auth(env.employee), json=body)
    history = env.client.post("/api/v1/search", headers=_auth(env.employee), json={**body, "include_superseded": True})
    admin = env.client.post("/api/v1/search", headers=_auth(env.admin), json={**body, "include_superseded": True})
    assert default.status_code == 200 and default.json()["results"] == []
    assert {row["document_id"] for row in history.json()["results"]} == {old}
    assert {row["lifecycle"] for row in history.json()["results"]} == {"superseded"}
    assert {row["document_id"] for row in admin.json()["results"]} == {old, new}


def test_the_chat_prompt_labels_superseded_sources_in_history_mode(env):
    old = env.add("remote-policy.md", "Remote work policy 2024: employees may work remotely up to two days each week.", ALL_ROLES)
    env.add("remote-policy.md", "Remote work policy 2026: employees may work remotely up to three days each week.", ALL_ROLES)
    with patch("app.main.get_llm_provider") as factory:
        factory.return_value.generate.return_value = "Employees may work remotely up to three days each week."
        response = env.client.post(
            "/api/v1/chat",
            headers=_auth(env.employee),
            json={"query": "remote work two days each week", "include_superseded": True, "limit": 10},
        )
        prompt = "\n".join(message["content"] for message in factory.return_value.generate.call_args.args[0])
    assert response.status_code == 200
    assert "up to two days" in prompt and "up to three days" in prompt
    assert 'lifecycle="superseded"' in prompt
    assert "SUPERSEDED: historical revision; not current policy." in prompt
    assert response.json()["history_mode"] is True
    assert any(citation["document_id"] == old and citation["lifecycle"] == "superseded" for citation in response.json()["citations"])


def test_an_explicit_supersedes_link_replaces_a_renamed_policy(env):
    old = env.add("travel-policy-2024.md", "Travel policy 2024: economy class is required.", ALL_ROLES)
    new = env.add("travel-policy-2026.md", "Travel policy 2026: business class is allowed.", ALL_ROLES, actor="root", supersedes_id=old)
    with env.session() as db:
        old_row, new_row = db.get(Document, old), db.get(Document, new)
        assert old_row.lifecycle == "superseded" and new_row.lifecycle == "current"
        assert new_row.supersedes_id == old and new_row.revision_root_id == old
        actions = [event.action for event in db.query(AuditEvent).order_by(AuditEvent.id)]
        assert actions.count("document_replace") == 1
        assert actions.count("document_lifecycle_auto") == 1
    history = env.client.get(f"/api/v1/documents/{old}/history", headers=_auth(env.employee))
    assert [row["filename"] for row in history.json()["revisions"]] == ["travel-policy-2024.md", "travel-policy-2026.md"]


def test_an_administrator_can_restore_a_superseded_revision_but_a_non_admin_cannot(env):
    old = env.add("policy.md", "Policy version one.", ["employee", "manager"])
    new = env.add("policy.md", "Policy version two.", ["employee", "manager"], actor="root")
    with pytest.raises(HTTPException) as caught:
        env.add("policy.md", "Policy version one.", ["employee", "manager"], actor="manager")
    assert caught.value.status_code == 409
    restored = env.add("policy.md", "Policy version one.", ["employee", "manager"], actor="root")
    assert restored == old
    with env.session() as db:
        assert db.get(Document, old).lifecycle == "current"
        assert db.get(Document, new).lifecycle == "superseded"
        assert db.query(AuditEvent).filter_by(action="document_restore").count() == 1


def test_making_a_revision_current_retires_its_current_sibling(env):
    old = env.add("policy.md", "Policy version one.", ALL_ROLES)
    new = env.add("policy.md", "Policy version two.", ALL_ROLES)
    response = env.client.post(
        f"/api/v1/documents/{old}/lifecycle", headers=_auth(env.admin), json={"lifecycle": "current"},
    )
    assert response.status_code == 200 and response.json()["lifecycle"] == "current"
    with env.session() as db:
        assert db.get(Document, old).lifecycle == "current"
        assert db.get(Document, new).lifecycle == "superseded"
        assert db.query(AuditEvent).filter_by(action="document_lifecycle_auto").count() == 1


def test_upload_endpoint_passes_supersedes_to_the_indexing_job(env):
    old = env.add("travel-policy-2024.md", "Travel policy 2024: economy class is required.", ["employee"])
    response = env.client.post(
        "/api/v1/documents",
        headers=_auth(env.admin),
        data={"source": "HR", "roles": "employee", "supersedes_document_id": str(old)},
        files={"file": ("travel-policy-2026.md", b"Travel policy 2026: business class is allowed.", "text/markdown")},
    )
    assert response.status_code == 202
    with env.session() as db:
        job = db.query(indexing.IndexingJob).order_by(indexing.IndexingJob.id.desc()).first()
        assert job.status == "COMPLETED"
        new_row = db.query(Document).filter_by(filename="travel-policy-2026.md").one()
        assert db.get(Document, old).lifecycle == "superseded"
        assert new_row.supersedes_id == old and new_row.lifecycle == "current"


def test_a_replacement_target_must_be_current(env):
    old = env.add("policy.md", "Policy version one.", ["employee"])
    env.add("policy.md", "Policy version two.", ["employee"], actor="root")
    with pytest.raises(HTTPException) as caught:
        env.add("travel-policy.md", "Policy version three.", ["employee"], actor="root", supersedes_id=old)
    assert caught.value.status_code == 409
    response = env.client.post(
        "/api/v1/documents",
        headers=_auth(env.admin),
        data={"roles": "employee", "supersedes_document_id": str(old)},
        files={"file": ("travel-policy.md", b"Policy version three.", "text/markdown")},
    )
    assert response.status_code == 409


def test_a_replacement_cannot_change_source(env):
    old = env.add("policy.md", "Policy version one.", ["employee"])
    with pytest.raises(HTTPException) as caught:
        env.add("policy.md", "Policy version two.", ["employee"], actor="root", supersedes_id=old, source="Finance")
    assert caught.value.status_code == 422
