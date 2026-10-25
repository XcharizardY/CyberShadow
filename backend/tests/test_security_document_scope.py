"""SA1-5: security document scope, indexing and authorized narrative retrieval.

Advisories, playbooks and runbooks are ordinary documents with one extra classification. These tests pin the
contract: the classification is validated, a revision inherits it, security-only retrieval is additive to (never a
substitute for) document authorization, out-of-scope text is skipped before decryption, and an advisory record can
only link to a current advisory-scoped document.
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

from app import db as db_module
from app import indexing
from app import main as main_module
from app.config import get_settings
from app.db import get_db
from app.embeddings import DeterministicEmbeddingProvider
from app.ingestion import index_upload
from app.migrations import _add_security_document_scope, apply_migrations
from app.models import AuditEvent, Document, SecurityAdvisory, User
from app.security import hash_password, token_for
from app.services.retrieval import RetrievalError, clear_vector_cache, retrieve
from app.services.security_documents import (
    SecurityDocumentError,
    link_advisory_document,
    normalize_security_kind,
    normalize_security_kinds,
    unlink_advisory_document,
)
from app.storage_crypto import decrypt_text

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

    def add(name: str, body: str, roles: list[str], kind: str | None = None, **extra) -> int:
        return index_upload(
            db, name, "text/markdown", body.encode(), "Security", roles, provider,
            security_kind=kind, **extra,
        )[0].id

    ids = SimpleNamespace(
        general=add(
            "general-runbook.md",
            "Orbit API framework emergency patch deployment runbook for the general company library.",
            ALL_ROLES,
            actor=admin,
        ),
        advisory=add(
            "orbit-advisory.md",
            "Orbit advisory SYN-SA-2026-001: apply the vendor patch to the API framework.",
            ALL_ROLES,
            kind="advisory",
            actor=admin,
        ),
        playbook=add(
            "patch-playbook.md",
            "Patch playbook: stage the vendor update, verify the service, then close the finding.",
            ALL_ROLES,
            kind="playbook",
            actor=admin,
        ),
        restricted=add(
            "hsm-rotation.md",
            "HSM master key rotation interval is 180 days. CANARY-DOC-7E1 marks this advisory.",
            ["admin"],
            kind="advisory",
            actor=admin,
        ),
    )
    tokens = {"employee": token_for(employee), "admin": token_for(admin)}
    db.close()

    def override_db():
        session = session_local()
        try:
            yield session
        finally:
            session.close()

    monkeypatch.setattr(indexing, "SessionLocal", session_local)
    monkeypatch.setattr(main_module, "engine", engine)
    monkeypatch.setattr(db_module, "SessionLocal", session_local)
    main_module.app.dependency_overrides[get_db] = override_db
    main_module.rate_windows.clear()
    try:
        with TestClient(main_module.app) as client:
            yield SimpleNamespace(client=client, session=session_local, ids=ids, tokens=tokens)
    finally:
        main_module.app.dependency_overrides.clear()
        main_module.rate_windows.clear()
        engine.dispose()


def _user(session, username: str) -> User:
    return session.query(User).filter_by(username=username).one()


def test_migration_adds_an_empty_scope_without_reclassifying_legacy_documents():
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    with engine.begin() as connection:
        connection.execute(text("CREATE TABLE documents (id INTEGER PRIMARY KEY, filename VARCHAR(255))"))
        connection.execute(text("INSERT INTO documents (filename) VALUES ('legacy.md')"))
        _add_security_document_scope(connection)
        _add_security_document_scope(connection)
        columns = {column["name"] for column in inspect(connection).get_columns("documents")}
        indexes = {index["name"] for index in inspect(connection).get_indexes("documents")}
        kind = connection.execute(text("SELECT security_kind FROM documents WHERE filename = 'legacy.md'")).scalar_one()
    assert "security_kind" in columns and kind == ""
    assert "ix_documents_security_kind" in indexes

    fresh = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    apply_migrations(fresh)
    apply_migrations(fresh)
    with fresh.connect() as connection:
        versions = {row[0] for row in connection.execute(text("SELECT version FROM schema_migrations"))}
    assert "019_security_document_scope" in versions


def test_kinds_are_canonicalized_and_unknown_values_fail_closed():
    assert normalize_security_kind(" Advisory ") == "advisory"
    assert normalize_security_kind(None) == "" and normalize_security_kind("") == ""
    assert normalize_security_kinds(["Playbook", "advisory", "playbook"]) == ("playbook", "advisory")
    assert normalize_security_kinds("advisory") == ("advisory",)
    assert normalize_security_kinds(None) is None
    for value in ("policy", "advisory,playbook", "unknown"):
        with pytest.raises(SecurityDocumentError):
            normalize_security_kind(value)
    for value in ([], [""], ["advisory", "policy"]):
        with pytest.raises(SecurityDocumentError):
            normalize_security_kinds(value)


def test_revisions_inherit_the_security_kind_and_cannot_change_it(env):
    with env.session() as db:
        old = db.get(Document, env.ids.advisory)
        assert old.security_kind == "advisory"
        new, created = index_upload(
            db, old.filename, "text/markdown", b"Orbit advisory revision two: the patch is mandatory.",
            "Security", ALL_ROLES, DeterministicEmbeddingProvider(), actor=_user(db, "root"),
            supersedes_id=old.id,
        )
        assert created and new.security_kind == "advisory" and new.supersedes_id == old.id
        assert db.get(Document, old.id).lifecycle == "superseded"

    with env.session() as db:
        current = db.query(Document).filter_by(filename="orbit-advisory.md", lifecycle="current").one()
        with pytest.raises(HTTPException) as caught:
            index_upload(
                db, current.filename, "text/markdown", b"Orbit advisory revision three.",
                "Security", ALL_ROLES, DeterministicEmbeddingProvider(), actor=_user(db, "root"),
                supersedes_id=current.id, security_kind="playbook",
            )
        assert caught.value.status_code == 422

    with env.session() as db:
        kinds = {row.filename: row.security_kind for row in db.query(Document)}
    assert kinds["general-runbook.md"] == ""
    assert kinds["patch-playbook.md"] == "playbook"


def test_upload_endpoint_passes_the_security_kind_through_indexing(env):
    headers = {"Authorization": f"Bearer {env.tokens['admin']}"}
    created = env.client.post(
        "/api/v1/documents", headers=headers,
        data={"source": "Security", "roles": "employee", "security_kind": "Playbook"},
        files={"file": ("incident-playbook.md", b"Incident playbook: isolate, rotate, verify.", "text/markdown")},
    )
    assert created.status_code == 202
    with env.session() as db:
        job = db.query(indexing.IndexingJob).order_by(indexing.IndexingJob.id.desc()).first()
        document = db.query(Document).filter_by(filename="incident-playbook.md").one()
        assert job.status == "COMPLETED" and document.security_kind == "playbook"
        assert db.query(AuditEvent).filter_by(action="document_security_kind").count() >= 1

    rejected = env.client.post(
        "/api/v1/documents", headers=headers,
        data={"source": "Security", "roles": "employee", "security_kind": "policy"},
        files={"file": ("not-security.md", b"Not a security document.", "text/markdown")},
    )
    assert rejected.status_code == 422
    with env.session() as db:
        assert db.query(Document).filter_by(filename="not-security.md").count() == 0


def test_security_only_retrieval_excludes_general_documents_even_when_they_rank_higher(env):
    query = "Orbit API framework emergency patch deployment runbook"
    with env.session() as db:
        employee = _user(db, "employee")
        general = retrieve(db, employee, query, 20)
        scoped = retrieve(db, employee, query, 20, security_only=True)
        playbooks = retrieve(db, employee, query, 20, security_kinds=("playbook",))
    assert env.ids.general in {item.document_id for item in general}, "the control query must match the general document"
    assert general[0].document_id == env.ids.general, "the general document must outrank security documents in the control"
    assert env.ids.general not in {item.document_id for item in scoped}
    assert env.ids.advisory in {item.document_id for item in scoped}
    assert {item.document_id for item in playbooks} == {env.ids.playbook}
    assert {item.security_kind for item in scoped} <= {"advisory", "playbook", "runbook"}


def test_security_scope_never_widens_authorization_or_decrypts_unreadable_text(env):
    query = "HSM master key rotation interval"
    clear_vector_cache()
    with env.session() as db:
        employee = _user(db, "employee")
        with patch("app.services.retrieval.decrypt_text", wraps=decrypt_text) as decrypt:
            employee_results = retrieve(db, employee, query, 20, security_only=True)
        employee_bindings = [call.args[2] for call in decrypt.call_args_list]
        assert env.ids.restricted not in {item.document_id for item in employee_results}
        assert not any(binding.startswith(f"{env.ids.restricted}:") for binding in employee_bindings)

    clear_vector_cache()
    with env.session() as db:
        admin = _user(db, "root")
        admin_results = retrieve(db, admin, query, 20, security_only=True)
    assert env.ids.restricted in {item.document_id for item in admin_results}
    assert all("CANARY" not in item.text for item in employee_results)


def test_superseded_security_documents_follow_the_normal_lifecycle(env):
    with env.session() as db:
        advisory = db.get(Document, env.ids.advisory)
        advisory.lifecycle = "superseded"
        db.commit()
        employee = _user(db, "employee")
        current = retrieve(db, employee, "Orbit advisory vendor patch", 20, security_only=True)
        history = retrieve(db, employee, "Orbit advisory vendor patch", 20, security_only=True, include_superseded=True)
    assert env.ids.advisory not in {item.document_id for item in current}
    assert env.ids.advisory in {item.document_id for item in history}


def test_an_invalid_retrieval_kind_is_a_validation_error(env):
    with env.session() as db:
        with pytest.raises(RetrievalError) as caught:
            retrieve(db, _user(db, "employee"), "patch", 5, security_kinds=("policy",))
    assert caught.value.status_code == 422


def test_advisory_links_require_a_current_advisory_scoped_document_and_are_one_to_one(env):
    with env.session() as db:
        advisory = SecurityAdvisory(vendor="Orbit", advisory_id="SYN-SA-2026-001")
        other = SecurityAdvisory(vendor="Orbit", advisory_id="SYN-SA-2026-002")
        db.add_all([advisory, other]); db.commit()
        advisory_id, other_id = advisory.id, other.id

    with env.session() as db:
        linked = link_advisory_document(db, db.get(SecurityAdvisory, advisory_id), db.get(Document, env.ids.advisory))
        assert linked.document_id == env.ids.advisory
        db.commit()

    with env.session() as db:
        with pytest.raises(SecurityDocumentError):
            link_advisory_document(db, db.get(SecurityAdvisory, other_id), db.get(Document, env.ids.playbook))
        with pytest.raises(SecurityDocumentError):
            link_advisory_document(db, db.get(SecurityAdvisory, other_id), db.get(Document, env.ids.advisory))
        unlink_advisory_document(db, db.get(SecurityAdvisory, advisory_id))
        db.commit()

    with env.session() as db:
        assert link_advisory_document(db, db.get(SecurityAdvisory, other_id), db.get(Document, env.ids.advisory)).document_id == env.ids.advisory
        db.commit()

    with env.session() as db:
        document = db.get(Document, env.ids.advisory)
        document.lifecycle = "superseded"
        db.commit()

    with env.session() as db:
        with pytest.raises(SecurityDocumentError):
            link_advisory_document(db, db.get(SecurityAdvisory, advisory_id), db.get(Document, env.ids.advisory))
