"""Audit retention: opt-in pruning that never touches recent events and is bounded by validated configuration."""
from datetime import datetime, timedelta

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import ConfigurationError, Settings
from app.migrations import apply_migrations
from app.models import AuditEvent
from app.services.audit import AUDIT_RETENTION_ACTION, prune_audit_events

NOW = datetime(2026, 11, 15, 12, 0, 0)


@pytest.fixture
def db():
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    apply_migrations(engine)
    session = sessionmaker(bind=engine)()
    try:
        yield session
    finally:
        session.close()
        engine.dispose()


def _add(db, age_days: int, action: str) -> None:
    db.add(AuditEvent(actor="tester", action=action, created_at=NOW - timedelta(days=age_days)))
    db.commit()


def _actions(db) -> set[str]:
    return {row.action for row in db.query(AuditEvent).all()}


def test_prunes_only_events_older_than_the_window(db):
    _add(db, 400, "old")
    _add(db, 91, "just_past")
    _add(db, 89, "inside")
    _add(db, 0, "today")
    assert prune_audit_events(db, 90, now=NOW) == 2
    assert _actions(db) == {"inside", "today", AUDIT_RETENTION_ACTION}


def test_pruning_audits_the_deletion_without_event_content(db):
    _add(db, 400, "sensitive_old_action")
    _add(db, 0, "today")
    assert prune_audit_events(db, 90, now=NOW) == 1
    row = db.query(AuditEvent).filter_by(action=AUDIT_RETENTION_ACTION).one()
    assert row.actor == "system"
    assert row.outcome == "success"
    assert "removed 1" in row.target
    assert "90" in row.target
    assert (NOW - timedelta(days=90)).isoformat(timespec="seconds") in row.target
    assert "sensitive_old_action" not in row.target
    assert row.created_at == NOW


def test_zero_or_negative_retention_keeps_everything(db):
    _add(db, 5000, "ancient")
    assert prune_audit_events(db, 0, now=NOW) == 0
    assert prune_audit_events(db, -7, now=NOW) == 0
    assert _actions(db) == {"ancient"}


def test_pruning_is_idempotent(db):
    _add(db, 200, "old")
    _add(db, 1, "new")
    assert prune_audit_events(db, 90, now=NOW) == 1
    assert prune_audit_events(db, 90, now=NOW) == 0
    assert _actions(db) == {"new", AUDIT_RETENTION_ACTION}
    assert db.query(AuditEvent).filter_by(action=AUDIT_RETENTION_ACTION).count() == 1


def test_default_setting_keeps_the_audit_trail():
    assert Settings(_env_file=None).audit_retention_days == 0


@pytest.mark.parametrize("days", [1, 29, 3651, -1])
def test_out_of_range_retention_is_refused_at_startup(days):
    with pytest.raises(ConfigurationError, match="AUDIT_RETENTION_DAYS"):
        Settings(_env_file=None, audit_retention_days=days).validate_for_runtime()


@pytest.mark.parametrize("days", [0, 30, 365, 3650])
def test_valid_retention_values_pass_validation(days):
    Settings(_env_file=None, audit_retention_days=days, jwt_secret="t" * 40).validate_for_runtime()
