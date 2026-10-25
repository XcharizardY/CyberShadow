"""Triage concurrency: a status change that lost a race is rejected and writes nothing (US-7, plan section 9.3).

`triage_finding` validates a transition against the status it read, then writes. Without a guard, two managers acting
on one finding could both be judged against `open` and the second would silently overwrite the first, leaving a history
with two transitions out of the same state. The write is therefore a guarded UPDATE (`WHERE status = <validated>`).

The race needs two independent connections, so these tests use a file-backed SQLite database: one session runs the
triage call while a second engine commits the competing change in the middle of it, after the first request has read
and validated but before it writes.
"""
import os
from datetime import datetime

os.environ.setdefault("CYBERSHADOW_DATABASE_URL", "sqlite:///:memory:")
os.environ.setdefault("CYBERSHADOW_EMBEDDING_PROVIDER", "deterministic")

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from app.migrations import apply_migrations
from app.models import AuditEvent, SecurityAsset, SecurityConnector, SecurityFinding, SecurityFindingEvent, User
from app.services import security_triage as triage

NOW = datetime(2026, 11, 1, 12, 0, 0)


@pytest.fixture()
def world(tmp_path):
    url = f"sqlite:///{tmp_path / 'triage.db'}"
    engine = create_engine(url)
    rival = create_engine(url)  # a second connection standing in for another request
    apply_migrations(engine)
    db = sessionmaker(bind=engine, autoflush=False, autocommit=False)()
    admin = User(username="admin", password_hash="x", role="admin")
    connector = SecurityConnector(name="scanner-a")
    asset = SecurityAsset(asset_key="srv-1", name="srv-1", first_seen=NOW, last_seen=NOW)
    db.add_all([admin, connector, asset])
    db.flush()
    finding = SecurityFinding(
        asset_id=asset.id, connector_id=connector.id, external_id="F-1", first_seen=NOW, last_seen=NOW, status="open",
    )
    db.add(finding)
    db.commit()
    ids = {"finding": finding.id}
    try:
        yield db, rival, admin, ids
    finally:
        db.close()
        engine.dispose()
        rival.dispose()


def rival_sets_status(rival, finding_id: int, status: str) -> None:
    with rival.begin() as connection:
        connection.execute(text("UPDATE security_findings SET status = :s WHERE id = :id"), {"s": status, "id": finding_id})


def counts(db, finding_id: int) -> tuple[int, int]:
    db.expire_all()
    events = db.query(SecurityFindingEvent).filter(SecurityFindingEvent.finding_id == finding_id).count()
    audits = db.query(AuditEvent).filter(AuditEvent.action.in_((triage.ACTION_TRIAGE, triage.ACTION_REOPEN))).count()
    return events, audits


def test_an_uncontested_status_change_is_recorded_once(world):
    db, _rival, admin, ids = world
    result = triage.triage_finding(db, admin, ids["finding"], status="triaged", comment="Owner notified.")
    assert (result.status, result.changed, result.events, result.reopened) == ("triaged", True, ("triaged",), False)
    assert counts(db, ids["finding"]) == (1, 1)
    assert db.get(SecurityFinding, ids["finding"]).status == "triaged"


def test_a_change_that_lost_a_race_is_rejected_and_writes_nothing(world, monkeypatch):
    db, rival, admin, ids = world
    real = triage.can_triage_asset

    def competing_write_lands_mid_request(session, user, asset):
        allowed = real(session, user, asset)  # the request has read and is validating against "open"
        rival_sets_status(rival, ids["finding"], "remediated")  # another manager commits first
        return allowed

    monkeypatch.setattr(triage, "can_triage_asset", competing_write_lands_mid_request)
    with pytest.raises(triage.SecurityTriageError) as raised:
        triage.triage_finding(db, admin, ids["finding"], status="triaged", comment="Looks real.")
    assert raised.value.kind == triage.CONFLICT

    assert counts(db, ids["finding"]) == (0, 0)  # no event, no audit row, no partial update
    assert db.get(SecurityFinding, ids["finding"]).status == "remediated"  # the winner's change stands untouched


def test_the_loser_can_retry_against_the_state_the_winner_left(world, monkeypatch):
    db, rival, admin, ids = world
    real = triage.can_triage_asset
    fired = []

    def once(session, user, asset):
        allowed = real(session, user, asset)
        if not fired:
            fired.append(True)
            rival_sets_status(rival, ids["finding"], "accepted_risk")
        return allowed

    monkeypatch.setattr(triage, "can_triage_asset", once)
    with pytest.raises(triage.SecurityTriageError) as raised:
        triage.triage_finding(db, admin, ids["finding"], status="triaged")
    assert raised.value.kind == triage.CONFLICT

    db.expire_all()
    retry = triage.triage_finding(db, admin, ids["finding"], status="closed")  # open is gone; closed is legal from accepted_risk
    assert (retry.status, retry.events) == ("closed", ("status_changed",))
    events = db.query(SecurityFindingEvent).filter(SecurityFindingEvent.finding_id == ids["finding"]).all()
    assert [(e.from_status, e.to_status) for e in events] == [("accepted_risk", "closed")]  # one clean transition in the history
