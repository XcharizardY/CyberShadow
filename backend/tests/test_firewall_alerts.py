"""Firewall alert acknowledgement: transition, idempotency and value-free audit."""
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.migrations import apply_migrations
from app.models import AuditEvent, FirewallAlert, User
from app.services.firewall_alerts import (
    ACTION_ACKNOWLEDGE,
    ACTION_REOPEN,
    FirewallAlertError,
    FirewallAlertNotFound,
    set_alert_status,
)

NOW = datetime(2026, 11, 18, 12, 0, 0)


@pytest.fixture()
def env():
    engine = create_engine(
        "sqlite:///:memory:", connect_args={"check_same_thread": False}, poolclass=StaticPool,
    )
    apply_migrations(engine)
    db = sessionmaker(bind=engine, autoflush=False, autocommit=False)()
    user = User(username="root", password_hash="x", role="admin")
    db.add(user)
    db.commit()
    db.refresh(user)
    try:
        yield db, user
    finally:
        db.close()
        engine.dispose()


def _alert(db, **values) -> FirewallAlert:
    row = FirewallAlert(
        occurred_at=NOW,
        rule="blocked_burst",
        severity="high",
        src_ip="198.51.100.77",
        details="10 blocked attempts from 198.51.100.77 within 60 seconds",
        **values,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


def _audits(db) -> list[AuditEvent]:
    return db.query(AuditEvent).order_by(AuditEvent.id).all()


def test_acknowledge_records_actor_and_time_without_changing_evidence(env):
    db, user = env
    alert = _alert(db)
    assert alert.status == "open" and alert.acknowledged_at is None and alert.acknowledged_by == ""

    result = set_alert_status(
        db, alert.id, "acknowledged", actor="root", actor_id=user.id, now=NOW,
    )

    assert result["status"] == "acknowledged"
    assert result["acknowledged_by"] == "root"
    assert result["acknowledged_at"] == "2026-11-18T12:00:00Z"
    assert result["src_ip"] == "198.51.100.77"
    assert result["details"] == "10 blocked attempts from 198.51.100.77 within 60 seconds"
    db.refresh(alert)
    assert alert.acknowledged_by_id == user.id

    audit = _audits(db)
    assert len(audit) == 1
    assert (audit[0].action, audit[0].target, audit[0].actor, audit[0].outcome) == (
        ACTION_ACKNOWLEDGE, f"alert:{alert.id}", "root", "success",
    )
    assert "198.51.100.77" not in (audit[0].target + audit[0].action + audit[0].outcome)


def test_reopen_clears_the_acknowledgement_and_is_audited(env):
    db, user = env
    alert = _alert(db)
    set_alert_status(db, alert.id, "acknowledged", actor="root", actor_id=user.id, now=NOW)

    result = set_alert_status(db, alert.id, "open", actor="root", actor_id=user.id, now=NOW)

    assert result["status"] == "open"
    assert result["acknowledged_at"] is None
    assert result["acknowledged_by"] == ""
    db.refresh(alert)
    assert alert.acknowledged_by_id is None
    assert [row.action for row in _audits(db)] == [ACTION_ACKNOWLEDGE, ACTION_REOPEN]


def test_sending_the_current_status_is_a_noop(env):
    db, user = env
    alert = _alert(db)
    set_alert_status(db, alert.id, "acknowledged", actor="root", actor_id=user.id, now=NOW)
    first_count = len(_audits(db))

    result = set_alert_status(
        db, alert.id, " Acknowledged ", actor="other", actor_id=None, now=NOW + timedelta(hours=1),
    )

    assert result["acknowledged_by"] == "root"
    assert len(_audits(db)) == first_count
    db.refresh(alert)
    assert alert.acknowledged_by_id == user.id


def test_invalid_status_is_refused_without_a_write(env):
    db, _ = env
    alert = _alert(db)

    with pytest.raises(FirewallAlertError, match="open or acknowledged"):
        set_alert_status(db, alert.id, "closed", actor="root")
    db.refresh(alert)
    assert alert.status == "open"
    assert _audits(db) == []


def test_missing_alert_is_not_found(env):
    db, _ = env
    with pytest.raises(FirewallAlertNotFound, match="alert not found"):
        set_alert_status(db, 999_999, "acknowledged", actor="root")
    assert _audits(db) == []


def test_acknowledgement_time_is_normalized_to_utc(env):
    db, _ = env
    alert = _alert(db)
    offset = timezone(timedelta(hours=3))
    result = set_alert_status(
        db, alert.id, "acknowledged", actor="root",
        now=datetime(2026, 11, 18, 15, 0, 0, tzinfo=offset),
    )
    assert result["acknowledged_at"] == "2026-11-18T12:00:00Z"
