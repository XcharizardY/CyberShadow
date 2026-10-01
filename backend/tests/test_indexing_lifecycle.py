"""Tests for upload indexing job state, failure recovery, and lifecycle transitions."""

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from app.db import Base
from app.embeddings import DeterministicEmbeddingProvider
from app.ingestion import index_upload
from app.models import Chunk, Document


def test_incremental_indexing_skips_unchanged_and_replaces_changed_revision():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine); db = sessionmaker(bind=engine)()
    provider = DeterministicEmbeddingProvider()
    first, indexed = index_upload(db, "policy.txt", "text/plain", b"Vacation is twenty days.", "HR", ["employee"], provider)
    assert indexed and db.query(Chunk).filter_by(document_id=first.id).count() == 1
    unchanged, indexed = index_upload(db, "policy.txt", "text/plain", b"Vacation is twenty days.", "HR", ["employee"], provider)
    assert not indexed and unchanged.id == first.id
    changed, indexed = index_upload(db, "policy.txt", "text/plain", b"Vacation is now twenty five days.", "HR", ["employee"], provider)
    assert indexed and changed.text == "Vacation is now twenty five days."
    revisions = db.query(Document).filter_by(filename="policy.txt").order_by(Document.id).all()
    assert len(revisions) == 2  # the old revision is preserved as history, not deleted
    assert revisions[0].id == first.id and revisions[0].lifecycle == "superseded"
    assert changed.lifecycle == "current" and changed.supersedes_id == first.id
    assert changed.revision_root_id == first.id
    assert [chunk.text for chunk in db.query(Chunk).filter_by(document_id=changed.id)] == ["Vacation is now twenty five days."]
    assert [chunk.text for chunk in db.query(Chunk).filter_by(document_id=first.id)] == ["Vacation is twenty days."]


def test_unsafe_filename_is_rejected_before_indexing():
    engine = create_engine("sqlite:///:memory:"); Base.metadata.create_all(engine); db = sessionmaker(bind=engine)()
    import pytest
    from fastapi import HTTPException
    with pytest.raises(HTTPException):
        index_upload(db, "../secrets.txt", "text/plain", b"text", "Uploads", ["employee"], DeterministicEmbeddingProvider())


def test_background_job_completes_with_a_local_provider(monkeypatch):
    from app import indexing
    from app.models import IndexingJob
    engine = create_engine("sqlite:///:memory:"); Base.metadata.create_all(engine); factory = sessionmaker(bind=engine)
    db = factory(); job = IndexingJob(source_name="HR", filename="queued.txt"); db.add(job); db.commit(); job_id = job.id; db.close()
    monkeypatch.setattr(indexing, "SessionLocal", factory)
    monkeypatch.setattr(indexing, "get_embedding_provider", lambda _: DeterministicEmbeddingProvider())
    indexing.run_upload_job(job_id, "queued.txt", "text/plain", b"A queued policy.", "HR", ["employee"])
    db = factory(); done = db.get(IndexingJob, job_id)
    assert done.status == "COMPLETED" and done.chunk_count == 1 and done.duration_ms is not None


def test_background_worker_does_not_overwrite_a_cancelled_job(monkeypatch):
    from app import indexing
    from app.models import IndexingJob
    engine = create_engine("sqlite:///:memory:"); Base.metadata.create_all(engine); factory = sessionmaker(bind=engine)
    db = factory(); job = IndexingJob(source_name="HR", filename="cancelled.txt"); db.add(job); db.commit(); job_id = job.id
    job.status = "CANCELLED"; db.commit(); db.close()
    monkeypatch.setattr(indexing, "SessionLocal", factory)
    monkeypatch.setattr(indexing, "get_embedding_provider", lambda _: DeterministicEmbeddingProvider())

    indexing.run_upload_job(job_id, "cancelled.txt", "text/plain", b"Must not be indexed.", "HR", ["employee"])

    db = factory(); cancelled = db.get(IndexingJob, job_id)
    assert cancelled.status == "CANCELLED"
    assert db.query(Document).filter_by(filename="cancelled.txt").count() == 0
