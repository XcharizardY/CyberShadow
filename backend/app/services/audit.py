"""Audit helper shared by the HTTP API and the MCP server.

Audit rows never contain query text or document content; only who did what to which target.
"""
import re
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from ..models import AuditEvent

_REQUEST_ID = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
AUDIT_RETENTION_ACTION = "audit_retention_prune"


def clean_request_id(candidate: str | None) -> str:
    """Accept a caller-supplied request ID only if it is short and log-safe; otherwise mint one."""
    return candidate if candidate and _REQUEST_ID.fullmatch(candidate) else str(uuid.uuid4())


def audit(db: Session, actor: str, action: str, target: str = "", outcome: str = "success", request_id: str = "") -> None:
    # Truncate to column widths so attacker-controlled values cannot break inserts on strict databases.
    db.add(AuditEvent(actor=actor[:80], action=action[:80], target=target[:255], outcome=outcome[:20], request_id=request_id[:64]))
    db.commit()


def prune_audit_events(db: Session, retention_days: int, now: datetime | None = None) -> int:
    """Delete audit events older than `retention_days` and return how many were removed.

    0 (or a negative value) keeps everything: the audit trail is only ever shortened by an explicit operator choice.
    `created_at` is naive UTC (the SQLite server default), so the cutoff is computed the same way.

    A run that deletes something writes one `system` audit row with the window, cutoff and removed count, in the same
    transaction. It never copies deleted event data, and its timestamp is the same clock value used to compute the
    cutoff, so the run cannot delete its own record. A run that removes nothing writes no row: the audit trail records
    deletions, not starts.
    """
    if retention_days <= 0:
        return 0
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is not None:
        current = current.astimezone(timezone.utc).replace(tzinfo=None)
    cutoff = current - timedelta(days=retention_days)
    removed = db.query(AuditEvent).filter(AuditEvent.created_at < cutoff).delete(synchronize_session=False)
    if removed:
        db.add(AuditEvent(
            actor="system",
            action=AUDIT_RETENTION_ACTION,
            target=(
                f"removed {removed} audit event(s) older than {retention_days} days "
                f"(cutoff {cutoff.isoformat(timespec='seconds')})"
            ),
            outcome="success",
            created_at=current,
        ))
    try:
        db.commit()
    except Exception:
        db.rollback()
        raise
    return removed
