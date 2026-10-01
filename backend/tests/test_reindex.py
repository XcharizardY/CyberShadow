"""Re-indexing: re-embed stored text after the embedding setup changes, without touching anything else.

What must hold: ids, access rules, deny rules and lifecycle survive; one failing document never damages its own old index or
any other document; running it twice is a no-op; and retrieval goes from refusing (409) to working.
"""
import os

os.environ["CYBERSHADOW_DATABASE_URL"] = "sqlite:///:memory:"
os.environ["CYBERSHADOW_EMBEDDING_PROVIDER"] = "deterministic"

from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app import main as main_module
from app.config import get_settings
from app.db import get_db
from app.embeddings import DeterministicEmbeddingProvider, EmbeddingProviderError
from app.ingestion import index_upload, reindex_documents
from app.migrations import apply_migrations
from app.models import AuditEvent, Chunk, Document, DocumentACL, User
from app.security import hash_password, token_for
from app.services.retrieval import RetrievalError, retrieve

NEW = "hashing+taskprefix1"


class Tagged(DeterministicEmbeddingProvider):
    @property
    def identity(self) -> str:
        return NEW


class Boom(Tagged):
    def embed_documents(self, texts):
        if any("BOOM" in text for text in texts):
            raise EmbeddingProviderError("provider exploded")
        return super().embed_documents(texts)


@pytest.fixture()
def db():
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    apply_migrations(engine)
    session = sessionmaker(bind=engine)()
    session.add_all([User(username="root", password_hash=hash_password("admin-password-1234"), role="admin"),
                     User(username="employee", password_hash=hash_password("employee-password-12"), role="employee")])
    session.commit()
    yield session
    session.close()
    engine.dispose()


def add(db, name, text, roles, provider=None):
    return index_upload(db, name, "text/markdown", text.encode(), "HR", roles, provider or DeterministicEmbeddingProvider())[0]


def test_stale_vectors_are_replaced_and_everything_else_is_preserved(db):
    admin = db.query(User).filter_by(username="root").one()
    a = add(db, "a.md", "alpha remote work policy", ["employee"])
    b = add(db, "b.md", "beta board policy", ["admin"])
    b.lifecycle = "superseded"
    db.add(DocumentACL(document_id=a.id, user_id=admin.id, effect="deny"))
    db.commit()
    ids = (a.id, b.id)
    summary = reindex_documents(db, Tagged())
    assert summary["reindexed"] == 2 and summary["skipped"] == 0 and summary["failed"] == [] and summary["embedding_identity"] == NEW
    db.expire_all()
    assert {chunk.embedding_model for chunk in db.query(Chunk)} == {NEW}
    docs = {document.filename: document for document in db.query(Document)}
    assert (docs["a.md"].id, docs["b.md"].id) == ids
    assert docs["a.md"].allowed_roles == "employee" and docs["b.md"].allowed_roles == "admin"
    assert docs["b.md"].lifecycle == "superseded"
    assert db.query(DocumentACL).count() == 1


def test_running_it_twice_is_a_no_op_and_force_re_embeds_everything(db):
    add(db, "a.md", "alpha policy", ["employee"], Tagged())
    add(db, "b.md", "beta policy", ["employee"], Tagged())
    assert reindex_documents(db, Tagged()) == {"embedding_identity": NEW, "documents": 2, "reindexed": 0, "skipped": 2, "failed": []}
    assert reindex_documents(db, Tagged(), force=True)["reindexed"] == 2


def test_a_failing_document_keeps_its_old_index_and_does_not_stop_the_others(db):
    old = DeterministicEmbeddingProvider()
    add(db, "good.md", "good policy text", ["employee"], old)
    add(db, "bad.md", "this one has BOOM inside", ["employee"], old)
    before = {document.filename: (chunk.embedding_model, chunk.embedding) for document, chunk in db.query(Document, Chunk).join(Chunk, Chunk.document_id == Document.id)}
    summary = reindex_documents(db, Boom())
    assert summary["reindexed"] == 1 and [item["filename"] for item in summary["failed"]] == ["bad.md"]
    assert "provider exploded" in summary["failed"][0]["error"]
    db.expire_all()
    after = {document.filename: (chunk.embedding_model, chunk.embedding) for document, chunk in db.query(Document, Chunk).join(Chunk, Chunk.document_id == Document.id)}
    assert after["good.md"][0] == NEW
    assert after["bad.md"] == before["bad.md"]  # old model name AND old vector untouched
    assert db.query(Document).count() == 2


def test_a_long_document_keeps_the_same_number_of_chunks_in_order(db):
    text = " ".join(f"Sentence {i} about the leave policy." for i in range(200))
    document = add(db, "long.md", text, ["employee"])
    count = db.query(Chunk).filter_by(document_id=document.id).count()
    assert count > 1
    reindex_documents(db, Tagged())
    chunks = db.query(Chunk).filter_by(document_id=document.id).order_by(Chunk.ordinal).all()
    assert [chunk.ordinal for chunk in chunks] == list(range(count)) and {chunk.embedding_model for chunk in chunks} == {NEW}


def test_retrieval_refuses_until_the_index_is_converted_then_works(db, monkeypatch):
    admin = db.query(User).filter_by(username="root").one()
    add(db, "a.md", "alpha remote work policy", ["employee"])
    monkeypatch.setattr("app.services.retrieval.get_embedding_provider", lambda settings: Tagged())
    with pytest.raises(RetrievalError) as error:
        retrieve(db, admin, "alpha remote work", 3)
    assert error.value.status_code == 409 and "re-index" in str(error.value)
    reindex_documents(db, Tagged())
    assert [item.filename for item in retrieve(db, admin, "alpha remote work", 3)] == ["a.md"]


# --- endpoint ------------------------------------------------------------------------------------------------------------

@pytest.fixture()
def env(monkeypatch):
    get_settings.cache_clear()
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    session_local = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    apply_migrations(engine)
    session = session_local()
    employee = User(username="employee", password_hash=hash_password("employee-password-12"), role="employee")
    admin = User(username="root", password_hash=hash_password("admin-password-1234"), role="admin")
    session.add_all([employee, admin]); session.commit()
    add(session, "a.md", "alpha policy", ["employee"], Tagged())  # built with a different identity than the app's default
    add(session, "b.md", "beta policy", ["employee"], Tagged())
    employee_token, admin_token = token_for(employee), token_for(admin)
    session.close()

    def override_db():
        db_session = session_local()
        try:
            yield db_session
        finally:
            db_session.close()

    main_module.app.dependency_overrides[get_db] = override_db
    main_module.rate_windows.clear()
    try:
        with TestClient(main_module.app) as client:
            yield SimpleNamespace(client=client, session=session_local, admin=admin_token, employee=employee_token)
    finally:
        main_module.app.dependency_overrides.clear()
        main_module.rate_windows.clear()
        engine.dispose()


def test_admin_can_reindex_over_http_and_it_is_audited(env):
    headers = {"Authorization": f"Bearer {env.admin}"}
    first = env.client.post("/api/v1/admin/reindex", headers=headers)
    assert first.status_code == 200
    assert first.json() == {"embedding_identity": DeterministicEmbeddingProvider().model, "documents": 2, "reindexed": 2, "skipped": 0, "failed": []}
    assert env.client.post("/api/v1/admin/reindex", headers=headers).json()["skipped"] == 2
    assert env.client.post("/api/v1/admin/reindex?force=true", headers=headers).json()["reindexed"] == 2
    with env.session() as db:
        targets = [event.target for event in db.query(AuditEvent).filter_by(action="admin_reindex").order_by(AuditEvent.id)]
    assert targets == ["reindexed=2 skipped=0 failed=0", "reindexed=0 skipped=2 failed=0", "reindexed=2 skipped=0 failed=0"]


def test_only_admins_can_reindex(env):
    assert env.client.post("/api/v1/admin/reindex", headers={"Authorization": f"Bearer {env.employee}"}).status_code == 403
    assert env.client.post("/api/v1/admin/reindex").status_code in (401, 403)
