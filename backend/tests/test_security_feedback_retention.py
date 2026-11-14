"""SA3-4/SA3-5: answer-trace projection and audited retention pruning.

These are service-level tests: they pin what a trace is allowed to retain, when a trace may be deleted, and that every
deleting run writes one metadata-only audit row. The HTTP contract (ownership, admin review, encrypted comments) lives
in `test_security_api.py`.
"""
import os
from datetime import datetime, timedelta

os.environ.setdefault("CYBERSHADOW_DATABASE_URL", "sqlite:///:memory:")
os.environ.setdefault("CYBERSHADOW_EMBEDDING_PROVIDER", "deterministic")

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import ConfigurationError, Settings
from app.migrations import apply_migrations
from app.models import AuditEvent, SecurityAnswerTrace, SecurityFeedback, User
from app.security import hash_password
from app.services.security_answers import SecurityAnswer
from app.services.security_feedback import (
    ACTION_RETENTION,
    count_prunable_security_history,
    prune_security_history,
    record_answer_trace,
)

NOW = datetime(2026, 11, 19, 12, 0, 0)
CANARY = "CANARY-TRACE-CONTENT"


@pytest.fixture()
def db():
    engine = create_engine(
        "sqlite:///:memory:", connect_args={"check_same_thread": False}, poolclass=StaticPool,
    )
    apply_migrations(engine)
    session = sessionmaker(bind=engine, autoflush=False, autocommit=False)()
    admin = User(username="root", password_hash=hash_password("password-123456"), role="admin")
    employee = User(username="employee", password_hash=hash_password("password-123456"))
    session.add_all([admin, employee])
    session.commit()
    try:
        yield session, admin, employee
    finally:
        session.close()
        engine.dispose()


def _trace(db, user, trace_id: str, *, expires_at: datetime, question: str = "Which assets?", answer: str = "Two."):
    trace = SecurityAnswerTrace(
        id=trace_id,
        user_id=user.id,
        expires_at=expires_at,
        created_at=expires_at - timedelta(days=30),
    )
    trace.question = question
    trace.answer = answer
    db.add(trace)
    db.commit()
    return trace


def _feedback(db, user, answer_id: str, *, status: str = "new", reviewed_at: datetime | None = None):
    row = SecurityFeedback(
        answer_id=answer_id,
        user_id=user.id,
        rating="useful",
        status=status,
        reviewed_at=reviewed_at,
        created_at=NOW - timedelta(days=120),
    )
    db.add(row)
    db.flush()
    row.comment = f"{CANARY} comment"
    db.commit()
    return row


def _retention_audit(db):
    return db.query(AuditEvent).filter(AuditEvent.action == ACTION_RETENTION).all()


def test_expired_traces_are_pruned_and_audited_without_content(db):
    session, _, employee = db
    _trace(session, employee, "11111111-1111-1111-1111-111111111111", expires_at=NOW - timedelta(days=1))
    _trace(session, employee, "22222222-2222-2222-2222-222222222222", expires_at=NOW + timedelta(days=1))

    result = prune_security_history(session, feedback_days=90, now=NOW)

    assert (result.answer_traces, result.feedback) == (1, 0)
    assert session.get(SecurityAnswerTrace, "11111111-1111-1111-1111-111111111111") is None
    assert session.get(SecurityAnswerTrace, "22222222-2222-2222-2222-222222222222") is not None
    rows = _retention_audit(session)
    assert len(rows) == 1
    assert rows[0].actor == "system" and rows[0].outcome == "success"
    assert "removed 1 expired answer trace" in rows[0].target
    assert CANARY not in rows[0].target and "Which assets?" not in rows[0].target


def test_open_feedback_blocks_trace_pruning_until_review(db):
    session, _, employee = db
    for trace_id, status, reviewed_at in (
        ("aaaaaaaa-1111-1111-1111-111111111111", "new", None),
        ("bbbbbbbb-2222-2222-2222-222222222222", "reviewing", None),
        ("cccccccc-3333-3333-3333-333333333333", "resolved", NOW - timedelta(days=2)),
    ):
        _trace(session, employee, trace_id, expires_at=NOW - timedelta(days=1))
        _feedback(session, employee, trace_id, status=status, reviewed_at=reviewed_at)

    first = prune_security_history(session, feedback_days=90, now=NOW)
    assert first.answer_traces == 1
    assert session.get(SecurityAnswerTrace, "aaaaaaaa-1111-1111-1111-111111111111") is not None
    assert session.get(SecurityAnswerTrace, "bbbbbbbb-2222-2222-2222-222222222222") is not None
    assert session.get(SecurityAnswerTrace, "cccccccc-3333-3333-3333-333333333333") is None

    reviewed = session.query(SecurityFeedback).filter_by(answer_id="aaaaaaaa-1111-1111-1111-111111111111").one()
    reviewed.status = "resolved"
    reviewed.reviewed_at = NOW
    session.commit()

    second = prune_security_history(session, feedback_days=90, now=NOW)
    assert second.answer_traces == 1
    assert session.get(SecurityAnswerTrace, "aaaaaaaa-1111-1111-1111-111111111111") is None
    assert session.get(SecurityAnswerTrace, "bbbbbbbb-2222-2222-2222-222222222222") is not None


def test_reviewed_feedback_is_pruned_after_its_window_but_open_feedback_is_kept(db):
    session, _, employee = db
    _feedback(session, employee, "a" * 36, status="resolved", reviewed_at=NOW - timedelta(days=91))
    _feedback(session, employee, "b" * 36, status="dismissed", reviewed_at=NOW - timedelta(days=91))
    _feedback(session, employee, "c" * 36, status="resolved", reviewed_at=NOW - timedelta(days=10))
    _feedback(session, employee, "d" * 36, status="new", reviewed_at=None)

    result = prune_security_history(session, feedback_days=90, now=NOW)

    assert (result.answer_traces, result.feedback) == (0, 2)
    remaining = {row.answer_id for row in session.query(SecurityFeedback).all()}
    assert remaining == {"c" * 36, "d" * 36}


def test_a_run_that_removes_nothing_writes_no_audit_row(db):
    session, _, employee = db
    _trace(session, employee, "eeeeeeee-1111-1111-1111-111111111111", expires_at=NOW + timedelta(days=1))
    _feedback(session, employee, "eeeeeeee-1111-1111-1111-111111111111", status="new")

    result = prune_security_history(session, feedback_days=90, now=NOW)

    assert (result.answer_traces, result.feedback) == (0, 0)
    assert _retention_audit(session) == []


def test_dry_run_counts_match_the_real_run_and_write_nothing(db):
    session, _, employee = db
    _trace(session, employee, "ffffffff-1111-1111-1111-111111111111", expires_at=NOW - timedelta(days=1))
    _trace(session, employee, "99999999-2222-2222-2222-222222222222", expires_at=NOW - timedelta(days=1))
    _feedback(
        session, employee, "99999999-2222-2222-2222-222222222222",
        status="new", reviewed_at=None,
    )
    _feedback(
        session, employee, "88888888-3333-3333-3333-333333333333",
        status="resolved", reviewed_at=NOW - timedelta(days=100),
    )

    counts = count_prunable_security_history(session, feedback_days=90, now=NOW)
    assert (counts.answer_traces, counts.feedback) == (1, 1)
    assert len(session.query(SecurityAnswerTrace).all()) == 2
    assert len(session.query(SecurityFeedback).all()) == 2

    result = prune_security_history(session, feedback_days=90, now=NOW)
    assert (result.answer_traces, result.feedback) == (counts.answer_traces, counts.feedback)


def test_trace_projection_keeps_identities_counts_and_no_free_text(db):
    session, _, employee = db
    answer = SecurityAnswer(
        question="Which assets are affected?",
        answer="Two readable assets are affected.",
        intent="affected_assets",
        citations=(
            {"kind": "asset", "id": 7, "name": "pay1", "asset_key": "pay1", "criticality": "high"},
            {"kind": "vulnerability", "id": 3, "canonical_id": "CVE-2026-91001", "title": "Orbit flaw"},
            {"kind": "patch", "id": 4, "patch_id": "ORB-KB-2026-101", "url": "https://vendor.invalid/secret"},
            {"kind": "document", "document_id": 9, "chunk_id": 2, "filename": "playbook.md", "excerpt": CANARY},
            {"kind": "unknown", "id": 1, "name": "should be dropped"},
        ),
        tool_calls=(
            {"tool": "list_findings", "ok": True, "summary": "2 finding(s), 2 readable total"},
            {"tool": "get_asset", "ok": False, "summary": f"{CANARY} failed with an internal name"},
        ),
        generation_mode="fake:security-test",
        prompt_version="security-answer-v1",
        withheld_reason=None,
    )
    trace = record_answer_trace(session, employee, answer, latency_ms=125, retention_days=30, now=NOW)

    assert trace.question == answer.question and trace.answer == answer.answer
    citations = trace.citations_json
    for forbidden in ("pay1", "Orbit flaw", "vendor.invalid", "playbook.md", CANARY, "should be dropped"):
        assert forbidden not in citations
    assert '"kind":"asset"' in citations and '"id":7' in citations
    assert '"canonical_id":"CVE-2026-91001"' in citations
    tool_calls = trace.tool_calls_json
    assert CANARY not in tool_calls and "2 finding(s)" in tool_calls
    assert '"ok":false' in tool_calls and '"summary":""' not in tool_calls
    assert trace.expires_at == NOW + timedelta(days=30)
    assert trace.latency_ms == 125 and trace.model == "fake:security-test"


def test_retention_configuration_rejects_unbounded_windows():
    Settings(_env_file=None, answer_trace_retention_days=30, security_feedback_retention_days=90).validate_for_runtime()
    for field, value in (
        ("answer_trace_retention_days", 0),
        ("answer_trace_retention_days", 3651),
        ("security_feedback_retention_days", 0),
        ("security_feedback_retention_days", 3651),
    ):
        settings = Settings(_env_file=None, **{field: value})
        with pytest.raises(ConfigurationError):
            settings.validate_for_runtime()
