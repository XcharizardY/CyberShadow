"""Bounded document listing: authorization happens in SQL, and pages are stable across calls."""
import os
from datetime import datetime
from types import SimpleNamespace

os.environ.setdefault("CYBERSHADOW_DATABASE_URL", "sqlite:///:memory:")
os.environ.setdefault("CYBERSHADOW_EMBEDDING_PROVIDER", "deterministic")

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
from app.migrations import apply_migrations
from app.models import User
from app.security import hash_password, token_for
from app.services.authorization import readable_document_ids


@pytest.fixture()
def env(monkeypatch):
    get_settings.cache_clear()
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    session_local = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    apply_migrations(engine)
    with session_local() as db:
        employee = User(username="employee", password_hash=hash_password("employee-password-12"), role="employee")
        admin = User(username="root", password_hash=hash_password("admin-password-1234"), role="admin")
        db.add_all([employee, admin]); db.commit()
        provider = DeterministicEmbeddingProvider()
        rows = [
            ("oldest.md", ["employee"], datetime(2026, 1, 1, 12, 0)),
            ("admin-newest.md", ["admin"], datetime(2026, 1, 6, 12, 0)),
            ("third.md", ["employee"], datetime(2026, 1, 3, 12, 0)),
            ("second.md", ["employee"], datetime(2026, 1, 2, 12, 0)),
            ("fourth.md", ["admin"], datetime(2026, 1, 4, 12, 0)),
            ("fifth.md", ["employee"], datetime(2026, 1, 5, 12, 0)),
            ("fifth-tie.md", ["employee"], datetime(2026, 1, 5, 12, 0)),
        ]
        ids = {}
        for name, roles, created_at in rows:
            document, _ = index_upload(db, name, "text/markdown", name.encode(), "HR", roles, provider)
            document.created_at = created_at
            ids[name] = document.id
        db.commit()
        employee_id, admin_id = employee.id, admin.id
        employee_token, admin_token = token_for(employee), token_for(admin)
        expected_employee = {
            document.id for document in db.query(main_module.Document)
            if document.id in readable_document_ids(db, db.get(User, employee_id))
        }

    def override_db():
        session = session_local()
        try:
            yield session
        finally:
            session.close()

    main_module.app.dependency_overrides[get_db] = override_db
    main_module.rate_windows.clear()
    try:
        with TestClient(main_module.app) as client:
            yield SimpleNamespace(
                client=client, ids=ids, employee=employee_token, admin=admin_token,
                expected_employee=expected_employee,
            )
    finally:
        main_module.app.dependency_overrides.clear()
        main_module.rate_windows.clear()
        engine.dispose()


def _page(env, token, **params):
    response = env.client.get("/api/v1/documents", headers={"Authorization": f"Bearer {token}"}, params=params)
    assert response.status_code == 200
    return response.json()


def _ids(page):
    return [item["id"] for item in page["documents"]]


def test_document_list_pages_in_reverse_creation_order_with_a_stable_tie_break(env):
    first = _page(env, env.admin, limit=3)
    assert _ids(first) == [env.ids["admin-newest.md"], env.ids["fifth-tie.md"], env.ids["fifth.md"]]
    assert first["limit"] == 3 and first["offset"] == 0
    assert first["has_more"] is True and first["next_offset"] == 3

    second = _page(env, env.admin, limit=3, offset=first["next_offset"])
    assert _ids(second) == [env.ids["fourth.md"], env.ids["third.md"], env.ids["second.md"]]
    assert second["has_more"] is True and second["next_offset"] == 6

    last = _page(env, env.admin, limit=3, offset=second["next_offset"])
    assert _ids(last) == [env.ids["oldest.md"]]
    assert last["has_more"] is False and last["next_offset"] is None


def test_authorization_is_applied_before_pagination(env):
    first = _page(env, env.employee, limit=2)
    second = _page(env, env.employee, limit=2, offset=first["next_offset"])
    last = _page(env, env.employee, limit=2, offset=second["next_offset"])
    seen = _ids(first) + _ids(second) + _ids(last)
    assert seen == [
        env.ids["fifth-tie.md"], env.ids["fifth.md"], env.ids["third.md"],
        env.ids["second.md"], env.ids["oldest.md"],
    ]
    assert set(seen) == env.expected_employee
    assert env.ids["admin-newest.md"] not in seen and env.ids["fourth.md"] not in seen
    assert len(seen) == 5 and last["has_more"] is False


def test_document_page_defaults_and_bounds(env):
    default = _page(env, env.employee)
    assert default["limit"] == 100 and default["offset"] == 0 and default["has_more"] is False
    for params in ({"limit": 0}, {"limit": 501}, {"offset": -1}):
        response = env.client.get("/api/v1/documents", headers={"Authorization": f"Bearer {env.employee}"}, params=params)
        assert response.status_code == 422
