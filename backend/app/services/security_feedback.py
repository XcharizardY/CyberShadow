"""Answer traces, feedback and audited retention pruning (SA3-4/SA3-5, plan sections 8.5, 9.3 and 15.4).

Rules enforced here:
  1. `POST /feedback` accepts only an answer id the caller owns. An absent, malformed or foreign answer id is
     `not_found`, so feedback cannot probe which answer ids exist.
  2. One feedback row exists per (answer, user). A repeat submission updates it while it is still `new`; once a
     reviewer has picked it up, a second submission is a conflict instead of silently resetting the review.
  3. Comments and review notes are encrypted with the row-bound column pattern. Audit rows name the feedback id and
     the rating or review status only; they never contain the comment, the note, the question or the answer.
  4. Answer traces store typed citation identities (kind + ids), tool names and server-authored count summaries. They
     never store titles, names, URLs or excerpts.
  5. Pruning is irreversible and audited. An answer trace with feedback still in `new`/`reviewing` is never deleted,
     regardless of its retention window. Reviewed feedback is purged `feedback_days` after review.
"""
from __future__ import annotations

import json
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, aliased

from ..models import AuditEvent, SecurityAnswerTrace, SecurityFeedback, User
from .audit import audit
from .security_answers import MAX_ANSWER_CHARS, MAX_QUESTION_CHARS, SecurityAnswer

RATINGS = ("useful", "not_useful", "incorrect", "unsafe")
REASONS = ("wrong_fact", "missing_source", "stale_data", "access_issue", "other")
FEEDBACK_STATUSES = ("new", "reviewing", "resolved", "dismissed")
OPEN_STATUSES = frozenset({"new", "reviewing"})
REVIEW_TRANSITIONS: dict[str, frozenset[str]] = {
    "new": frozenset({"reviewing", "resolved", "dismissed"}),
    "reviewing": frozenset({"resolved", "dismissed"}),
    "resolved": frozenset(),
    "dismissed": frozenset(),
}
REVIEW_TARGETS = frozenset({"reviewing", "resolved", "dismissed"})
MAX_COMMENT_CHARS = 2_000
MAX_REVIEW_NOTE_CHARS = 2_000
MAX_TRACE_CITATIONS = 40
MAX_TRACE_TOOL_CALLS = 8
MAX_MODEL_CHARS = 120
MAX_PROMPT_VERSION_CHARS = 40
MAX_WITHHELD_REASON_CHARS = 40
MIN_RETENTION_DAYS = 1
MAX_RETENTION_DAYS = 3_650

NOT_FOUND = "not_found"    # 404: absent, malformed or owned by someone else, indistinguishable
CONFLICT = "conflict"      # 409: the feedback was already reviewed, or the transition is not allowed
INVALID = "invalid"        # 422: the request itself is malformed

ACTION_FEEDBACK = "security_feedback"
ACTION_FEEDBACK_REVIEW = "security_feedback_review"
ACTION_RETENTION = "security_retention_prune"

_TRACE_CITATION_KEYS: dict[str, tuple[str, ...]] = {
    "vulnerability": ("kind", "id", "canonical_id"),
    "patch": ("kind", "id", "patch_id"),
    "advisory": ("kind", "id", "advisory_id"),
    "asset": ("kind", "id"),
    "finding": ("kind", "id", "external_id"),
    "scan": ("kind", "id"),
    "document": ("kind", "document_id", "chunk_id"),
}


class SecurityFeedbackError(Exception):
    """A rejected feedback request. `kind` is one of the constants above; `message` is safe to show."""

    def __init__(self, kind: str, message: str) -> None:
        super().__init__(message)
        self.kind = kind
        self.message = message


class _Unset:
    """Marks an omitted review note, which differs from an explicit `null`/empty value."""

    def __repr__(self) -> str:
        return "UNSET"


UNSET = _Unset()


@dataclass(frozen=True)
class FeedbackList:
    feedback: tuple[dict[str, Any], ...]
    total_visible: int
    limit: int
    offset: int
    has_more: bool
    next_offset: int | None


@dataclass(frozen=True)
class RetentionResult:
    answer_traces: int
    feedback: int


def _utcnow(now: datetime | None = None) -> datetime:
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is not None:
        current = current.astimezone(timezone.utc).replace(tzinfo=None)
    return current


def _clean_text(value: object, limit: int, what: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise SecurityFeedbackError(INVALID, f"{what} must be text")
    text = value.strip()
    if not text:
        return None
    if len(text) > limit:
        raise SecurityFeedbackError(INVALID, f"{what} is too long (the limit is {limit} characters)")
    if any((ord(char) < 32 and char not in "\n\r\t") or ord(char) == 127 for char in text):
        raise SecurityFeedbackError(INVALID, f"{what} must not contain control characters")
    return text


def _clean_rating(value: object) -> str:
    if not isinstance(value, str) or value not in RATINGS:
        raise SecurityFeedbackError(INVALID, "rating must be one of: " + ", ".join(RATINGS))
    return value


def _clean_reason(value: object) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or value not in REASONS:
        raise SecurityFeedbackError(INVALID, "reason must be one of: " + ", ".join(REASONS))
    return value


def _clean_rating_filter(value: object) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or value not in RATINGS:
        raise SecurityFeedbackError(INVALID, "rating must be one of: " + ", ".join(RATINGS))
    return value


def canonical_answer_id(value: object) -> str | None:
    """A canonical UUID string, or None when the caller supplied anything else. Never raises."""
    if not isinstance(value, str) or len(value) > 64:
        return None
    try:
        return str(uuid.UUID(value))
    except (ValueError, AttributeError, TypeError):
        return None


def _trace_citations(citations: tuple[dict[str, Any], ...]) -> str:
    """Typed citation identities only: no titles, names, URLs or excerpts are retained in the trace."""
    rows: list[dict[str, Any]] = []
    for citation in citations[:MAX_TRACE_CITATIONS]:
        keys = _TRACE_CITATION_KEYS.get(str(citation.get("kind")))
        if keys is None:
            continue
        rows.append({key: citation.get(key) for key in keys if citation.get(key) is not None})
    return json.dumps(rows, ensure_ascii=False, separators=(",", ":"), default=str)


def _trace_tool_calls(tool_calls: tuple[dict[str, Any], ...]) -> str:
    """Tool name, outcome and the server-authored count summary. A failed call keeps no error text."""
    rows: list[dict[str, Any]] = []
    for call in tool_calls[:MAX_TRACE_TOOL_CALLS]:
        tool = str(call.get("tool") or "")[:80]
        if not tool:
            continue
        ok = bool(call.get("ok"))
        row: dict[str, Any] = {"tool": tool, "ok": ok}
        if ok:
            row["summary"] = str(call.get("summary") or "")[:200]
        rows.append(row)
    return json.dumps(rows, ensure_ascii=False, separators=(",", ":"), default=str)


def record_answer_trace(
    db: Session,
    user: User,
    answer: SecurityAnswer,
    *,
    latency_ms: int,
    retention_days: int,
    now: datetime | None = None,
) -> SecurityAnswerTrace:
    """Persist the encrypted answer trace and return it. The caller returns `trace.id` as the answer id."""
    if (
        not isinstance(retention_days, int)
        or isinstance(retention_days, bool)
        or not MIN_RETENTION_DAYS <= retention_days <= MAX_RETENTION_DAYS
    ):
        raise ValueError(
            f"answer trace retention must be between {MIN_RETENTION_DAYS} and {MAX_RETENTION_DAYS} days"
        )
    current = _utcnow(now)
    trace = SecurityAnswerTrace(
        id=str(uuid.uuid4()),
        user_id=user.id,
        citations_json=_trace_citations(answer.citations),
        tool_calls_json=_trace_tool_calls(answer.tool_calls),
        model=(answer.generation_mode or "")[:MAX_MODEL_CHARS],
        prompt_version=(answer.prompt_version or "")[:MAX_PROMPT_VERSION_CHARS],
        withheld_reason=answer.withheld_reason[:MAX_WITHHELD_REASON_CHARS] if answer.withheld_reason else None,
        latency_ms=max(0, int(latency_ms)),
        created_at=current,
        expires_at=current + timedelta(days=retention_days),
    )
    trace.question = answer.question[:MAX_QUESTION_CHARS]
    trace.answer = answer.answer[:MAX_ANSWER_CHARS]
    db.add(trace)
    try:
        db.commit()
    except Exception:
        db.rollback()
        raise
    return trace


def submit_feedback(
    db: Session,
    user: User,
    *,
    answer_id: object,
    rating: object,
    reason: object = None,
    comment: object = None,
    now: datetime | None = None,
) -> SecurityFeedback:
    """Attach one rating to an answer the caller owns; a repeat before review updates the same row."""
    canonical = canonical_answer_id(answer_id)
    trace = db.get(SecurityAnswerTrace, canonical) if canonical else None
    if trace is None or trace.user_id != user.id:
        raise SecurityFeedbackError(NOT_FOUND, "Answer not found")
    clean_rating = _clean_rating(rating)
    clean_reason = _clean_reason(reason)
    clean_comment = _clean_text(comment, MAX_COMMENT_CHARS, "comment")
    current = _utcnow(now)

    row = (
        db.query(SecurityFeedback)
        .filter(SecurityFeedback.answer_id == canonical, SecurityFeedback.user_id == user.id)
        .one_or_none()
    )
    if row is None:
        row = SecurityFeedback(
            answer_id=canonical,
            user_id=user.id,
            rating=clean_rating,
            reason=clean_reason,
            status="new",
            created_at=current,
        )
        db.add(row)
        try:
            db.flush()
        except IntegrityError as exc:
            db.rollback()
            raise SecurityFeedbackError(CONFLICT, "Feedback was already recorded for this answer") from exc
    else:
        if row.status != "new":
            raise SecurityFeedbackError(CONFLICT, "Feedback has already been reviewed")
        row.rating = clean_rating
        row.reason = clean_reason
    row.comment = clean_comment
    audit(
        db,
        user.username,
        ACTION_FEEDBACK,
        f"feedback {row.id} {clean_rating}",
    )
    return row


def feedback_summary(db: Session) -> dict[str, Any]:
    """Aggregate counts only; no comment or note is read or returned."""
    by_rating = {name: 0 for name in RATINGS}
    by_reason = {name: 0 for name in REASONS}
    by_status = {name: 0 for name in FEEDBACK_STATUSES}
    for name, count in (
        db.query(SecurityFeedback.rating, func.count(SecurityFeedback.id))
        .group_by(SecurityFeedback.rating)
        .all()
    ):
        if name in by_rating:
            by_rating[name] = int(count)
    for name, count in (
        db.query(SecurityFeedback.reason, func.count(SecurityFeedback.id))
        .group_by(SecurityFeedback.reason)
        .all()
    ):
        if name in by_reason:
            by_reason[name] = int(count)
    for name, count in (
        db.query(SecurityFeedback.status, func.count(SecurityFeedback.id))
        .group_by(SecurityFeedback.status)
        .all()
    ):
        if name in by_status:
            by_status[name] = int(count)
    total = sum(by_status.values())
    open_count = sum(by_status[name] for name in OPEN_STATUSES)
    return {
        "total": total,
        "open": open_count,
        "reviewed": total - open_count,
        "by_rating": by_rating,
        "by_reason": by_reason,
        "by_status": by_status,
    }


def _feedback_filters(query, *, status: str, rating: str | None):
    if status == "open":
        query = query.filter(SecurityFeedback.status.in_(tuple(OPEN_STATUSES)))
    else:
        query = query.filter(SecurityFeedback.status == status)
    if rating is not None:
        query = query.filter(SecurityFeedback.rating == rating)
    return query


def list_feedback(
    db: Session,
    *,
    status: str = "open",
    rating: str | None = None,
    limit: int = 25,
    offset: int = 0,
) -> FeedbackList:
    """The admin review queue: newest first, comments visible to the reviewer, bounded and paged."""
    if status != "open" and status not in FEEDBACK_STATUSES:
        raise SecurityFeedbackError(INVALID, "status must be open or one of: " + ", ".join(FEEDBACK_STATUSES))
    clean_rating = _clean_rating_filter(rating)
    if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 100:
        raise SecurityFeedbackError(INVALID, "limit must be a whole number between 1 and 100")
    if not isinstance(offset, int) or isinstance(offset, bool) or not 0 <= offset <= 10_000:
        raise SecurityFeedbackError(INVALID, "offset must be a whole number between 0 and 10000")

    submitter = aliased(User)
    reviewer = aliased(User)
    base = db.query(SecurityFeedback, submitter.username, reviewer.username).outerjoin(
        submitter, submitter.id == SecurityFeedback.user_id
    ).outerjoin(reviewer, reviewer.id == SecurityFeedback.reviewed_by)
    base = _feedback_filters(base, status=status, rating=clean_rating)
    total = _feedback_filters(
        db.query(func.count(SecurityFeedback.id)), status=status, rating=clean_rating
    ).scalar() or 0
    rows = (
        base.order_by(SecurityFeedback.created_at.desc(), SecurityFeedback.id.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )
    items = tuple(
        {
            "id": row.id,
            "answer_id": row.answer_id,
            "rating": row.rating,
            "reason": row.reason,
            "comment": row.comment,
            "status": row.status,
            "submitted_by": submitted_by or "",
            "created_at": row.created_at,
            "reviewed_by": reviewed_by,
            "reviewed_at": row.reviewed_at,
            "review_note": row.review_note,
        }
        for row, submitted_by, reviewed_by in rows
    )
    returned = offset + len(items)
    return FeedbackList(
        feedback=items,
        total_visible=int(total),
        limit=limit,
        offset=offset,
        has_more=returned < total,
        next_offset=returned if returned < total else None,
    )


def review_feedback(
    db: Session,
    admin: User,
    feedback_id: int,
    *,
    status: object,
    note: object = UNSET,
    now: datetime | None = None,
) -> SecurityFeedback:
    """Set the review state once; reviewed feedback is terminal and can no longer be edited by its author."""
    if not isinstance(status, str) or status not in REVIEW_TARGETS:
        raise SecurityFeedbackError(INVALID, "status must be one of: " + ", ".join(sorted(REVIEW_TARGETS)))
    row = db.get(SecurityFeedback, feedback_id)
    if row is None:
        raise SecurityFeedbackError(NOT_FOUND, "Feedback not found")
    if status not in REVIEW_TRANSITIONS.get(row.status, frozenset()):
        raise SecurityFeedbackError(
            CONFLICT, f"Feedback cannot move from {row.status} to {status}"
        )
    if note is not UNSET:
        clean_note = _clean_text(note, MAX_REVIEW_NOTE_CHARS, "note")
    else:
        clean_note = None
    row.status = status
    row.reviewed_by = admin.id
    row.reviewed_at = _utcnow(now)
    if note is not UNSET:
        row.review_note = clean_note
    audit(
        db,
        admin.username,
        ACTION_FEEDBACK_REVIEW,
        f"feedback {row.id} {status}",
    )
    return row


def _open_feedback_answer_ids():
    return select(SecurityFeedback.answer_id).where(SecurityFeedback.status.in_(tuple(OPEN_STATUSES)))


def count_prunable_security_history(
    db: Session,
    *,
    now: datetime | None = None,
    feedback_days: int = 90,
) -> RetentionResult:
    """How many rows a prune would remove, for `--dry-run`; performs no writes."""
    current = _utcnow(now)
    traces = (
        db.query(func.count(SecurityAnswerTrace.id))
        .filter(
            SecurityAnswerTrace.expires_at < current,
            ~SecurityAnswerTrace.id.in_(_open_feedback_answer_ids()),
        )
        .scalar()
        or 0
    )
    reviewed_cutoff = current - timedelta(days=max(1, int(feedback_days)))
    feedback = (
        db.query(func.count(SecurityFeedback.id))
        .filter(
            SecurityFeedback.status.in_(("resolved", "dismissed")),
            SecurityFeedback.reviewed_at.isnot(None),
            SecurityFeedback.reviewed_at < reviewed_cutoff,
        )
        .scalar()
        or 0
    )
    return RetentionResult(answer_traces=int(traces), feedback=int(feedback))


def prune_security_history(
    db: Session,
    *,
    feedback_days: int,
    now: datetime | None = None,
) -> RetentionResult:
    """Delete expired answer traces and reviewed feedback, then write one audit row when anything was removed.

    A trace with feedback still in `new` or `reviewing` is kept even after `expires_at`; it becomes eligible after
    the review, when the next run sees only resolved or dismissed feedback. The audit row holds counts and cutoffs
    only, never a question, answer, comment or note, and uses the same clock value as the cutoffs so it cannot
    delete its own record.
    """
    current = _utcnow(now)
    traces = (
        db.query(SecurityAnswerTrace)
        .filter(
            SecurityAnswerTrace.expires_at < current,
            ~SecurityAnswerTrace.id.in_(_open_feedback_answer_ids()),
        )
        .delete(synchronize_session="fetch")
    )
    reviewed_cutoff = current - timedelta(days=max(1, int(feedback_days)))
    feedback = (
        db.query(SecurityFeedback)
        .filter(
            SecurityFeedback.status.in_(("resolved", "dismissed")),
            SecurityFeedback.reviewed_at.isnot(None),
            SecurityFeedback.reviewed_at < reviewed_cutoff,
        )
        .delete(synchronize_session="fetch")
    )
    if traces or feedback:
        target = (
            f"removed {traces} expired answer trace(s) (cutoff {current.isoformat(timespec='seconds')}); "
            f"removed {feedback} reviewed feedback row(s) (cutoff {reviewed_cutoff.isoformat(timespec='seconds')})"
        )
        db.add(AuditEvent(
            actor="system",
            action=ACTION_RETENTION,
            target=target[:255],
            outcome="success",
            created_at=current,
        ))
    try:
        db.commit()
    except Exception:
        db.rollback()
        raise
    return RetentionResult(answer_traces=int(traces), feedback=int(feedback))


__all__ = [
    "ACTION_FEEDBACK",
    "ACTION_FEEDBACK_REVIEW",
    "ACTION_RETENTION",
    "CONFLICT",
    "FEEDBACK_STATUSES",
    "FeedbackList",
    "INVALID",
    "MAX_COMMENT_CHARS",
    "MAX_REVIEW_NOTE_CHARS",
    "NOT_FOUND",
    "OPEN_STATUSES",
    "RATINGS",
    "REASONS",
    "REVIEW_TARGETS",
    "REVIEW_TRANSITIONS",
    "RetentionResult",
    "SecurityFeedbackError",
    "UNSET",
    "canonical_answer_id",
    "count_prunable_security_history",
    "feedback_summary",
    "list_feedback",
    "prune_security_history",
    "record_answer_trace",
    "review_feedback",
    "submit_feedback",
]
