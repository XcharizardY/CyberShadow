"""Acknowledge or reopen a firewall alert.

An acknowledgement is a workflow decision, not new evidence: the alert, its source and its details are never changed.
The transition records who acknowledged it and when, and writes one audit row with the alert id only. Reopening clears
those fields. Sending the current status is a no-op, so a repeated click cannot create audit noise.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from ..models import FirewallAlert
from .audit import audit
from .firewall_queries import ALERT_STATUSES, alert_payload

ACTION_ACKNOWLEDGE = "firewall_alert_acknowledged"
ACTION_REOPEN = "firewall_alert_reopened"


class FirewallAlertError(ValueError):
    """A rejected alert status change; the message is safe to return to the caller."""


class FirewallAlertNotFound(FirewallAlertError):
    """The requested alert does not exist."""


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _naive_utc(value: datetime) -> datetime:
    aware = value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
    return aware.astimezone(timezone.utc).replace(tzinfo=None)


def set_alert_status(
    db: Session,
    alert_id: int,
    status: str,
    *,
    actor: str,
    actor_id: int | None = None,
    request_id: str = "",
    now: datetime | None = None,
) -> dict[str, Any]:
    """Move one alert to ``open`` or ``acknowledged`` and return its public shape."""
    normalized = str(status or "").strip().lower()
    if normalized not in ALERT_STATUSES:
        raise FirewallAlertError("status must be open or acknowledged")

    alert = db.get(FirewallAlert, alert_id)
    if alert is None:
        raise FirewallAlertNotFound("alert not found")
    if alert.status == normalized:
        return alert_payload(alert)

    if normalized == "acknowledged":
        alert.status = "acknowledged"
        alert.acknowledged_at = _naive_utc(now) if now is not None else _utcnow()
        alert.acknowledged_by = actor[:80]
        alert.acknowledged_by_id = actor_id
        action = ACTION_ACKNOWLEDGE
    else:
        alert.status = "open"
        alert.acknowledged_at = None
        alert.acknowledged_by = ""
        alert.acknowledged_by_id = None
        action = ACTION_REOPEN

    db.flush()
    # audit() commits the status change and its audit row together.
    audit(db, actor, action, f"alert:{alert.id}", request_id=request_id)
    return alert_payload(alert)


__all__ = [
    "ACTION_ACKNOWLEDGE",
    "ACTION_REOPEN",
    "FirewallAlertError",
    "FirewallAlertNotFound",
    "set_alert_status",
]
