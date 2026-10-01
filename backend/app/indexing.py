"""In-process indexing jobs; replace with a durable worker before multi-process deployment."""
from datetime import datetime, timezone
from time import perf_counter
from sqlalchemy import update
from .db import SessionLocal
from .embeddings import get_embedding_provider
from .ingestion import index_upload
from .models import DocumentChangeRequest, IndexingJob, User
from .config import get_settings
from .services.accounts import is_user_active
from .services.audit import audit


INTERRUPTED_JOB_MESSAGE = "Interrupted by a server restart; upload the document again"


def fail_interrupted_jobs(db) -> int:
    """Mark every PENDING or RUNNING job as FAILED and return how many changed.

    Jobs run as in-process background tasks, so when the process starts none can still be in flight: a row left in one of
    those states was cut off by a restart or crash and would otherwise show as queued or running forever. This relies on the
    documented single-process deployment; with several workers a starting worker would fail another worker's live jobs.
    """
    result = db.execute(
        update(IndexingJob)
        .where(IndexingJob.status.in_(("PENDING", "RUNNING")))
        .values(status="FAILED", error=INTERRUPTED_JOB_MESSAGE, completed_at=datetime.now(timezone.utc))
    )
    # A process may have stopped after an approver queued indexing. Keep the encrypted proposal so another reviewer can retry.
    db.query(DocumentChangeRequest).filter_by(status="processing").update(
        {"status": "pending", "reviewed_by_id": None, "reviewed_at": None, "indexing_job_id": None},
        synchronize_session=False,
    )
    db.commit()
    return result.rowcount


def run_upload_job(job_id: int, filename: str, content_type: str, raw: bytes, source: str, roles: list[str] | None, actor_id: int | None = None, folder_id: int | None = None, supersedes_id: int | None = None, security_kind: str | None = None, change_request_id: int | None = None) -> None:
    """actor_id identifies the uploading user so replacement rules are enforced; None is a trusted system call."""
    db = SessionLocal(); job = None; started = perf_counter(); claimed = False
    try:
        # Claim only a still-pending row. A cancellation that wins this race cannot be
        # overwritten by a worker that loaded the job just before it was cancelled.
        result = db.execute(
            update(IndexingJob)
            .where(IndexingJob.id == job_id, IndexingJob.status == "PENDING")
            .values(status="RUNNING", started_at=datetime.now(timezone.utc))
        )
        db.commit()
        if result.rowcount != 1:
            return
        claimed = True
        job = db.get(IndexingJob, job_id)
        actor = db.get(User, actor_id) if actor_id is not None else None
        if actor_id is not None and not is_user_active(actor):
            raise PermissionError("Uploading user is no longer active")
        if change_request_id is not None:
            change = db.get(DocumentChangeRequest, change_request_id)
            if change is None or change.status != "processing":
                raise PermissionError("Approved file change is no longer available")
        # Approval already checked the reviewer can read the target. A read-only reviewer must be able to approve
        # the proposal without gaining direct contributor permissions, so only this indexed write runs as trusted work.
        indexing_actor = None if change_request_id is not None else actor
        document, _ = index_upload(db, filename, content_type, raw, source, roles, get_embedding_provider(get_settings()), actor=indexing_actor, folder_id=folder_id, supersedes_id=supersedes_id, security_kind=security_kind)
        job.status, job.chunk_count = "COMPLETED", len(document.chunks)
        if change_request_id is not None:
            change = db.get(DocumentChangeRequest, change_request_id)
            if change is not None and change.status == "processing":
                change.status = "approved"
                change.raw_content_encrypted = ""
                change.reviewed_at = datetime.now(timezone.utc).replace(tzinfo=None)
                audit(db, actor.username if actor else "system", "document_change_approved", f"{change.id}:{change.filename}")
    except Exception as exc:
        db.rollback()  # never commit a half-finished re-index
        if change_request_id is not None:
            change = db.get(DocumentChangeRequest, change_request_id)
            if change is not None and change.status == "processing":
                change.status = "pending"
                change.reviewed_by_id = None
                change.reviewed_at = None
                change.indexing_job_id = None
        if job: job.status, job.error = "FAILED", str(getattr(exc, "detail", None) or exc)[:500]
    finally:
        if claimed and job:
            job.duration_ms = round((perf_counter()-started)*1000); job.completed_at = datetime.now(timezone.utc); db.commit()
        db.close()
