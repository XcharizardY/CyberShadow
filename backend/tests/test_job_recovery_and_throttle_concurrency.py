"""Restart recovery for background indexing jobs, and thread safety of the failed-login throttle."""
import threading

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app import indexing
from app.db import Base
from app.indexing import INTERRUPTED_JOB_MESSAGE, fail_interrupted_jobs
from app.models import IndexingJob
from app.services import login_throttle
from app.services.login_throttle import LoginThrottle


def _session():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine)()


def test_jobs_left_pending_or_running_by_a_restart_are_failed_and_finished_ones_are_untouched():
    db = _session()
    db.add_all([IndexingJob(source_name="HR", filename=f"{status.lower()}.md", status=status) for status in ("PENDING", "RUNNING", "COMPLETED", "FAILED", "CANCELLED")])
    db.commit()

    assert fail_interrupted_jobs(db) == 2

    db.expire_all()
    rows = {job.filename: job for job in db.query(IndexingJob)}
    for name in ("pending.md", "running.md"):
        assert rows[name].status == "FAILED" and rows[name].error == INTERRUPTED_JOB_MESSAGE and rows[name].completed_at is not None
    assert [rows[name].status for name in ("completed.md", "failed.md", "cancelled.md")] == ["COMPLETED", "FAILED", "CANCELLED"]
    assert all(rows[name].error == "" for name in ("completed.md", "failed.md", "cancelled.md"))
    assert fail_interrupted_jobs(db) == 0  # idempotent


def test_a_worker_does_not_run_a_job_that_recovery_already_failed(monkeypatch):
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine)
    db = factory()
    job = IndexingJob(source_name="HR", filename="stale.md")
    db.add(job)
    db.commit()
    job_id = job.id
    fail_interrupted_jobs(db)
    db.close()
    monkeypatch.setattr(indexing, "SessionLocal", factory)

    indexing.run_upload_job(job_id, "stale.md", "text/plain", b"Must not be indexed.", "HR", ["employee"])

    with factory() as check:
        assert check.get(IndexingJob, job_id).status == "FAILED"


def _run_threads(count: int, target) -> list[Exception]:
    errors: list[Exception] = []
    start = threading.Barrier(count)

    def runner(index: int) -> None:
        try:
            start.wait()
            target(index)
        except Exception as exc:  # collected so the assertion reports every failure, not only the first thread's
            errors.append(exc)

    threads = [threading.Thread(target=runner, args=(index,)) for index in range(count)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    return errors


def test_concurrent_failures_on_one_key_are_all_counted():
    throttle = LoginThrottle(clock=lambda: 100.0)
    threads, per_thread = 8, 250

    def hammer(_: int) -> None:
        for _ in range(per_thread):
            throttle.record_failure("account|10.0.0.1|alice", 300)
            throttle.retry_after("account|10.0.0.1|alice", 5, 300)

    assert _run_threads(threads, hammer) == []
    total = threads * per_thread
    assert throttle.retry_after("account|10.0.0.1|alice", total, 300) > 0  # exactly `total` failures were recorded...
    assert throttle.retry_after("account|10.0.0.1|alice", total + 1, 300) == 0  # ...and not more


def test_concurrent_recording_clearing_and_eviction_never_raise_and_stay_bounded(monkeypatch):
    monkeypatch.setattr(login_throttle, "MAX_TRACKED_KEYS", 50)
    ticks = iter(range(1, 10_000_000))
    throttle = LoginThrottle(clock=lambda: float(next(ticks)))

    def hammer(index: int) -> None:
        for n in range(400):
            key = f"ip|{index}.{n % 120}"  # more distinct keys than the bound, shared between threads
            throttle.record_failure(key, 5)
            throttle.retry_after(key, 1, 5)
            if n % 5 == 0:
                throttle.clear(f"ip|{(index + 1) % 8}.{n % 120}")

    assert _run_threads(8, hammer) == []
    assert len(throttle._failures) <= 50
