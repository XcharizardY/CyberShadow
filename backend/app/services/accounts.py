"""Account activity helpers shared by HTTP, chat, MCP and background work."""
from datetime import datetime, timezone

from sqlalchemy import and_, or_

from ..models import User


def utcnow_naive() -> datetime:
    """Return UTC as a naive datetime, matching the database's existing DateTime convention."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def is_user_active(user: User | None, *, now: datetime | None = None) -> bool:
    if user is None or not user.active:
        return False
    if user.expires_at is None:
        return True
    expiry = user.expires_at
    if expiry.tzinfo is not None:
        expiry = expiry.astimezone(timezone.utc).replace(tzinfo=None)
    current = now or utcnow_naive()
    if current.tzinfo is not None:
        current = current.astimezone(timezone.utc).replace(tzinfo=None)
    return expiry > current


def active_user_predicate(*, now: datetime | None = None):
    """SQL predicate matching is_user_active for account listings and assignments."""
    current = now or utcnow_naive()
    if current.tzinfo is not None:
        current = current.astimezone(timezone.utc).replace(tzinfo=None)
    return and_(User.active.is_(True), or_(User.expires_at.is_(None), User.expires_at > current))


def utc_iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
