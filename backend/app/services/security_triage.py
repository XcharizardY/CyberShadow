"""Finding triage: the state machine, assignment and visible history (US-7, plan sections 9.3 and 15.2).

Rules enforced here, in this order:
  1. A finding the caller cannot read is "not found", exactly like an absent one (404 at the interface).
  2. A caller who can read it but is not an administrator or a manager of the asset's folder is "forbidden" (403).
  3. Input is validated before anything changes, so a rejected request leaves no partial update.
  4. Status changes follow the transition table. A move out of `remediated` or `closed` back to `open` also needs a scanner
     observation newer than the resolution; a person cannot reopen a finding the scanner has not seen again.
  5. An assignee must be an active user who can read the finding's asset.

Every accepted change writes `SecurityFindingEvent` rows (comments are encrypted and bound to the event row) and one audit
row (`security_finding_triage`, or `security_finding_reopen`) holding the actor and the finding id but never the comment.
`audit()` commits, so the change, its events and its audit row land in one transaction. A request that changes nothing
writes nothing. Two managers racing on one finding is resolved by a guarded UPDATE (`WHERE status = <the status that was
validated>`): the loser gets a conflict and writes nothing, so the history can never show two transitions out of one state.
"""
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import func
from sqlalchemy.orm import Session

from ..models import SecurityFinding, SecurityFindingEvent, SecurityFindingObservation, User
from .accounts import active_user_predicate, is_user_active
from .audit import audit
from .security_authorization import can_read_asset, can_triage_asset, readable_findings_query

ALLOWED_TRANSITIONS: dict[str, frozenset[str]] = {
    "open": frozenset({"triaged", "remediated", "accepted_risk", "false_positive", "closed"}),
    "triaged": frozenset({"open", "remediated", "accepted_risk", "false_positive", "closed"}),
    "remediated": frozenset({"closed", "open"}),
    "accepted_risk": frozenset({"open", "closed"}),
    "false_positive": frozenset({"open", "closed"}),
    "closed": frozenset({"open"}),
}
FINDING_STATUSES = tuple(ALLOWED_TRANSITIONS)
# Moves that are only legal when the scanner has seen the finding again after it was resolved.
NEEDS_NEW_OBSERVATION = frozenset({("remediated", "open"), ("closed", "open")})
RESOLVED_STATUSES = frozenset({"remediated", "closed", "false_positive"})
REOPENED_FROM = frozenset({"remediated", "closed", "accepted_risk", "false_positive"})
MAX_COMMENT_CHARS = 2_000
MAX_ASSIGNEES = 100

NOT_FOUND = "not_found"    # 404: absent or unreadable, indistinguishable
FORBIDDEN = "forbidden"    # 403: readable, but the caller may not triage
CONFLICT = "conflict"      # 409: the transition is not allowed from the current state
INVALID = "invalid"        # 422: the request itself is malformed or names an unusable assignee

ACTION_TRIAGE = "security_finding_triage"
ACTION_REOPEN = "security_finding_reopen"


class SecurityTriageError(Exception):
    """A rejected triage request. `kind` is one of the constants above; `message` is safe to show to the caller."""

    def __init__(self, kind: str, message: str) -> None:
        super().__init__(message)
        self.kind = kind
        self.message = message


class _Unset:
    """Marks an omitted `assigned_to`, which differs from `None` (unassign)."""

    def __repr__(self) -> str:
        return "UNSET"


UNSET = _Unset()


@dataclass(frozen=True)
class TriageResult:
    finding_id: int
    status: str
    assigned_to: int | None
    changed: bool
    events: tuple[str, ...]
    reopened: bool


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _positive_int(value: object, what: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise SecurityTriageError(INVALID, f"{what} must be a whole number of at least 1")
    return value


def _clean_status(value: object) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or value not in ALLOWED_TRANSITIONS:
        raise SecurityTriageError(INVALID, "status must be one of: " + ", ".join(FINDING_STATUSES))
    return value


def _clean_comment(value: object) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise SecurityTriageError(INVALID, "comment must be text")
    text = value.strip()
    if not text:
        return None
    if len(text) > MAX_COMMENT_CHARS:
        raise SecurityTriageError(INVALID, f"comment is too long (the limit is {MAX_COMMENT_CHARS} characters)")
    if any((ord(char) < 32 and char not in "\n\r\t") or ord(char) == 127 for char in text):
        raise SecurityTriageError(INVALID, "comment must not contain control characters")
    return text


def _has_new_observation(db: Session, finding: SecurityFinding) -> bool:
    """True when a scan saw the finding after it was last resolved (by a person or by a full-snapshot import)."""
    latest_event = (
        db.query(func.max(SecurityFindingEvent.created_at))
        .filter(SecurityFindingEvent.finding_id == finding.id, SecurityFindingEvent.to_status.in_(("remediated", "closed")))
        .scalar()
    )
    marks = [mark for mark in (latest_event, finding.resolved_at) if mark is not None]
    if not marks:
        return False  # fail closed: without a resolution time there is nothing a later scan can be compared with
    return (
        db.query(SecurityFindingObservation.id)
        .filter(SecurityFindingObservation.finding_id == finding.id, SecurityFindingObservation.observed_at > max(marks))
        .first()
        is not None
    )


def _status_event_name(previous: str, new: str) -> str:
    if new == "triaged":
        return "triaged"
    if new == "open" and previous in REOPENED_FROM:
        return "reopened"
    return "status_changed"


def _check_assignee(db: Session, finding: SecurityFinding, assignee_id: int) -> None:
    assignee = db.get(User, assignee_id)
    if not is_user_active(assignee) or not can_read_asset(db, assignee, finding.asset_id):
        raise SecurityTriageError(INVALID, "assignee must be an active user who can read this asset")


def _add_event(
    db: Session, finding: SecurityFinding, actor: User, name: str, previous: str | None, new: str | None,
    comment: str | None, stamp: datetime,
) -> None:
    row = SecurityFindingEvent(
        finding_id=finding.id, actor_id=actor.id, event=name, from_status=previous, to_status=new, created_at=stamp,
    )
    db.add(row)
    db.flush()  # the encrypted comment is bound to the event's id
    if comment:
        row.comment = comment


def _assignee_payload(user: User) -> dict[str, Any]:
    return {"id": user.id, "username": user.username, "role": user.role, "active": is_user_active(user)}


def get_triage_options(db: Session, user: User, finding_id: int) -> dict[str, Any] | None:
    """The caller's permitted transitions and assignees for one readable finding, or None when it is unreadable.

    This is the read half of the triage contract. It never changes state, and it only lists active users who can read the
    finding's asset because `triage_finding` refuses anyone else. A user who can read the finding but cannot triage it
    receives `can_triage=false` with no transition or assignee list, rather than a misleading 403 on a read.
    """
    finding_pk = _positive_int(finding_id, "finding id")
    finding = readable_findings_query(db, user).filter(SecurityFinding.id == finding_pk).one_or_none()
    if finding is None:
        return None
    allowed = can_triage_asset(db, user, finding.asset_id)
    transitions = (
        tuple(status for status in FINDING_STATUSES if status in ALLOWED_TRANSITIONS.get(finding.status, ()))
        if allowed
        else ()
    )
    reopen_allowed = None
    if allowed and (finding.status, "open") in NEEDS_NEW_OBSERVATION:
        reopen_allowed = _has_new_observation(db, finding)

    current = db.get(User, finding.assigned_to) if finding.assigned_to else None
    assignees: list[dict[str, Any]] = []
    truncated = False
    if allowed:
        rows = (
            db.query(User)
            .filter(active_user_predicate())
            .order_by(func.lower(User.username), User.id)
            .limit(MAX_ASSIGNEES + 1)
            .all()
        )
        truncated = len(rows) > MAX_ASSIGNEES
        assignees = [
            _assignee_payload(row) for row in rows[:MAX_ASSIGNEES] if can_read_asset(db, row, finding.asset_id)
        ]
    return {
        "finding_id": finding.id,
        "status": finding.status,
        "can_triage": allowed,
        "allowed_transitions": list(transitions),
        "reopen_allowed": reopen_allowed,
        "assigned_to": _assignee_payload(current) if allowed and current is not None else None,
        "assignees": assignees,
        "assignees_truncated": truncated,
    }


def triage_finding(
    db: Session,
    actor: User,
    finding_id: int,
    *,
    status: str | None = None,
    assigned_to: int | None | _Unset = UNSET,
    comment: str | None = None,
    request_id: str = "",
    now: datetime | None = None,
) -> TriageResult:
    """Apply a status change, an assignment and/or a comment to one finding; see the module docstring for the rules."""
    stamp = now or _utcnow()
    finding_pk = _positive_int(finding_id, "finding id")
    finding = readable_findings_query(db, actor).filter(SecurityFinding.id == finding_pk).one_or_none()
    if finding is None:
        raise SecurityTriageError(NOT_FOUND, "finding not found")
    if not can_triage_asset(db, actor, finding.asset_id):
        raise SecurityTriageError(FORBIDDEN, "triage requires administrator or folder manager access")

    new_status = _clean_status(status)
    note = _clean_comment(comment)
    assignee_id: int | None = None
    assignment_requested = not isinstance(assigned_to, _Unset)
    if assignment_requested and assigned_to is not None:
        assignee_id = _positive_int(assigned_to, "assigned_to")
    if new_status is None and not assignment_requested and note is None:
        raise SecurityTriageError(INVALID, "provide a status, an assignee or a comment")

    previous = finding.status
    status_changes = new_status is not None and new_status != previous
    if status_changes:
        if new_status not in ALLOWED_TRANSITIONS.get(previous, frozenset()):
            raise SecurityTriageError(CONFLICT, f"a finding cannot move from {previous} to {new_status}")
        if (previous, new_status) in NEEDS_NEW_OBSERVATION and not _has_new_observation(db, finding):
            raise SecurityTriageError(CONFLICT, f"a {previous} finding can only be reopened after a new scanner observation")
    assignment_changes = assignment_requested and assignee_id != finding.assigned_to
    if assignment_changes and assignee_id is not None:
        _check_assignee(db, finding, assignee_id)

    if not status_changes and not assignment_changes and note is None:
        return TriageResult(finding.id, previous, finding.assigned_to, False, (), False)

    events: list[str] = []
    pending = note
    reopened = False
    if status_changes:
        claimed = (
            db.query(SecurityFinding)
            .filter(SecurityFinding.id == finding.id, SecurityFinding.status == previous)
            .update({SecurityFinding.status: new_status}, synchronize_session=False)
        )
        if claimed != 1:
            db.rollback()
            raise SecurityTriageError(CONFLICT, "the finding was changed by someone else; reload it and try again")
        name = _status_event_name(previous, new_status)
        _add_event(db, finding, actor, name, previous, new_status, pending, stamp)
        events.append(name)
        pending = None
        reopened = name == "reopened"
        finding.status = new_status
        if new_status in RESOLVED_STATUSES:
            if previous not in RESOLVED_STATUSES:
                finding.resolved_at = stamp
        else:
            finding.resolved_at = None
    if assignment_changes:
        _add_event(db, finding, actor, "assigned", None, None, pending, stamp)
        events.append("assigned")
        pending = None
        finding.assigned_to = assignee_id
    if pending is not None:
        _add_event(db, finding, actor, "commented", None, None, pending, stamp)
        events.append("commented")

    db.flush()
    audit(db, actor.username, ACTION_REOPEN if reopened else ACTION_TRIAGE, f"finding:{finding.id}", request_id=request_id)
    return TriageResult(finding.id, finding.status, finding.assigned_to, True, tuple(events), reopened)


__all__ = [
    "ACTION_REOPEN", "ACTION_TRIAGE", "ALLOWED_TRANSITIONS", "CONFLICT", "FINDING_STATUSES", "FORBIDDEN", "INVALID",
    "MAX_ASSIGNEES", "MAX_COMMENT_CHARS", "NEEDS_NEW_OBSERVATION", "NOT_FOUND", "RESOLVED_STATUSES",
    "SecurityTriageError", "TriageResult", "UNSET", "get_triage_options", "triage_finding",
]
