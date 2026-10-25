"""SA1-1: the security-domain tables, their indexes and their row-bound encrypted columns.

The migration is tested from an empty database and from the pre-018 schema, and every encrypted security column is
checked for ciphertext at rest plus a binding that refuses ciphertext moved to another row.
"""
import os
from datetime import datetime
from types import SimpleNamespace

os.environ.setdefault("CYBERSHADOW_DATABASE_URL", "sqlite:///:memory:")
os.environ.setdefault("CYBERSHADOW_EMBEDDING_PROVIDER", "deterministic")

import pytest
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import get_settings
from app.migrations import apply_migrations
from app.models import (
    SecurityAnswerTrace,
    SecurityAsset,
    SecurityConnector,
    SecurityConnectorRun,
    SecurityFeedback,
    SecurityFinding,
    SecurityFindingEvent,
    SecurityRemediationTask,
    SecuritySourceRecord,
    User,
)

MIGRATION = "018_security_domain"

SECURITY_TABLES = {
    "security_connectors",
    "security_connector_runs",
    "security_source_records",
    "security_assets",
    "security_asset_identifiers",
    "security_vulnerabilities",
    "security_vulnerability_sources",
    "security_advisories",
    "security_patches",
    "security_vulnerability_advisories",
    "security_vulnerability_patches",
    "security_findings",
    "security_finding_events",
    "security_finding_observations",
    "security_risk_scores",
    "security_remediation_tasks",
    "security_feedback",
    "security_answer_traces",
}

# Drop order for simulating the pre-018 schema: children first so this also works with SQLite foreign keys enabled.
DROP_ORDER = (
    "security_answer_traces",
    "security_feedback",
    "security_remediation_tasks",
    "security_risk_scores",
    "security_finding_observations",
    "security_finding_events",
    "security_findings",
    "security_vulnerability_patches",
    "security_vulnerability_advisories",
    "security_patches",
    "security_advisories",
    "security_vulnerability_sources",
    "security_vulnerabilities",
    "security_asset_identifiers",
    "security_assets",
    "security_source_records",
    "security_connector_runs",
    "security_connectors",
)

EXPECTED_INDEXES = {
    "security_assets": {
        "ix_security_assets_asset_key": ["asset_key"],
        "ix_security_assets_folder_id": ["folder_id"],
        "ix_security_assets_criticality": ["criticality"],
    },
    "security_findings": {
        "ix_security_findings_asset_status": ["asset_id", "status"],
        "ix_security_findings_vulnerability_status": ["vulnerability_id", "status"],
        "ix_security_findings_status_severity": ["status", "scanner_severity"],
    },
    "security_finding_observations": {
        "ix_security_finding_observations_run_observed": ["connector_run_id", "observed_at"],
    },
    "security_answer_traces": {
        "ix_security_answer_traces_expires_at": ["expires_at"],
    },
    "security_feedback": {
        "ux_security_feedback_answer_user": ["answer_id", "user_id"],
    },
}


def _engine():
    return create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False}, poolclass=StaticPool)


def _indexes(engine, table):
    return {index["name"]: index["column_names"] for index in inspect(engine).get_indexes(table)}


def _assert_indexes(engine):
    for table, expected in EXPECTED_INDEXES.items():
        present = _indexes(engine, table)
        for name, columns in expected.items():
            assert present.get(name) == columns, f"{table}.{name} missing or on the wrong columns: {present}"


def _applied(engine):
    with engine.connect() as connection:
        return {row[0] for row in connection.execute(text("SELECT version FROM schema_migrations"))}


def test_fresh_database_creates_the_security_domain_and_records_018():
    engine = _engine()
    apply_migrations(engine)
    assert SECURITY_TABLES <= set(inspect(engine).get_table_names())
    assert MIGRATION in _applied(engine)
    _assert_indexes(engine)

    asset_columns = {column["name"] for column in inspect(engine).get_columns("security_assets")}
    assert {"asset_key", "folder_id", "owner_user_id", "criticality", "first_seen", "last_seen"} <= asset_columns
    finding_columns = {column["name"] for column in inspect(engine).get_columns("security_findings")}
    assert {"description", "evidence", "last_seen_estimated", "source_record_id"} <= finding_columns

    with engine.connect() as connection:
        unique = {item["name"] for item in inspect(engine).get_unique_constraints("security_findings")}
    assert "uq_security_finding_connector_external" in unique
    engine.dispose()


def test_pre_018_database_upgrades_without_touching_existing_rows():
    engine = _engine()
    apply_migrations(engine)
    with engine.begin() as connection:
        connection.execute(text(
            "INSERT INTO users (username, password_hash, role, active, session_version) "
            "VALUES ('legacy-user', 'x', 'employee', 1, 0)"
        ))
        for table in DROP_ORDER:
            connection.execute(text(f"DROP TABLE {table}"))
        connection.execute(text("DELETE FROM schema_migrations WHERE version = :version"), {"version": MIGRATION})
    assert not SECURITY_TABLES & set(inspect(engine).get_table_names())

    apply_migrations(engine)

    assert SECURITY_TABLES <= set(inspect(engine).get_table_names())
    assert MIGRATION in _applied(engine)
    _assert_indexes(engine)
    with engine.connect() as connection:
        assert connection.execute(text("SELECT username FROM users")).scalar_one() == "legacy-user"
    engine.dispose()


def test_migration_is_idempotent_and_repairs_a_missing_index():
    engine = _engine()
    apply_migrations(engine)
    apply_migrations(engine)
    with engine.begin() as connection:
        connection.execute(text("DROP INDEX ix_security_findings_asset_status"))
        connection.execute(text("DELETE FROM schema_migrations WHERE version = :version"), {"version": MIGRATION})
    assert "ix_security_findings_asset_status" not in _indexes(engine, "security_findings")

    apply_migrations(engine)

    assert _indexes(engine, "security_findings")["ix_security_findings_asset_status"] == ["asset_id", "status"]
    engine.dispose()


@pytest.fixture()
def encrypted_security_db(monkeypatch):
    monkeypatch.setenv("CYBERSHADOW_STORAGE_ENCRYPTION_ENABLED", "1")
    monkeypatch.setenv("CYBERSHADOW_STORAGE_ENCRYPTION_SECRET", "security-domain-test-key-" + "s" * 40)
    get_settings.cache_clear()
    engine = _engine()
    apply_migrations(engine)
    session_local = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    try:
        yield engine, session_local
    finally:
        engine.dispose()
        get_settings.cache_clear()


def _seed_encrypted_rows(session_local):
    now = datetime(2026, 1, 2, 3, 4, 5)
    with session_local() as db:
        user = User(username="security-owner", password_hash="x", role="employee")
        db.add(user)
        db.flush()
        connector = SecurityConnector(name="scanner-a", kind="scanner_csv")
        db.add(connector)
        db.flush()
        run = SecurityConnectorRun(connector_id=connector.id, status="completed", complete_snapshot=True)
        db.add(run)
        db.flush()
        source = SecuritySourceRecord(connector_id=connector.id, record_type="finding", payload_hash="a" * 64)
        db.add(source)
        db.flush()
        source.raw_payload = '{"finding": "F-1"}'
        asset = SecurityAsset(
            asset_key="asset-1", name="prod-api-01", kind="server", criticality="high",
            first_seen=now, last_seen=now,
        )
        db.add(asset)
        db.flush()
        finding = SecurityFinding(
            asset_id=asset.id, connector_id=connector.id, source_record_id=source.id,
            external_id="F-1", title="Test finding", first_seen=now, last_seen=now,
        )
        db.add(finding)
        db.flush()
        finding.description = "Path /srv/app on prod-api-01"
        finding.evidence = 'header: "x-test"'
        second = SecurityFinding(
            asset_id=asset.id, connector_id=connector.id, external_id="F-2",
            title="Second finding", first_seen=now, last_seen=now,
        )
        db.add(second)
        db.flush()
        second.description = "Second description"
        event = SecurityFindingEvent(finding_id=finding.id, actor_id=user.id, event="created")
        db.add(event)
        db.flush()
        event.comment = "triage comment"
        remediation = SecurityRemediationTask(finding_id=finding.id, recommendation_hash="b" * 64)
        db.add(remediation)
        db.flush()
        remediation.recommendation = "Upgrade to 4.2.1"
        feedback = SecurityFeedback(
            answer_id="11111111-1111-1111-1111-111111111111", user_id=user.id, rating="useful",
        )
        db.add(feedback)
        db.flush()
        feedback.comment = "helpful answer"
        feedback.review_note = "review note"
        trace = SecurityAnswerTrace(
            id="22222222-2222-2222-2222-222222222222", user_id=user.id, expires_at=now,
        )
        db.add(trace)
        trace.question = "Which assets are affected?"
        trace.answer = "Two readable assets."
        other_trace = SecurityAnswerTrace(
            id="33333333-3333-3333-3333-333333333333", user_id=user.id, expires_at=now,
        )
        db.add(other_trace)
        other_trace.question = "Second question"
        db.commit()
        return SimpleNamespace(
            source=source.id, finding=finding.id, second_finding=second.id,
            event=event.id, remediation=remediation.id, feedback=feedback.id,
            trace=trace.id, other_trace=other_trace.id,
        )


def test_security_free_text_is_ciphertext_at_rest_and_row_bound(encrypted_security_db):
    _, session_local = encrypted_security_db
    ids = _seed_encrypted_rows(session_local)

    with session_local() as db:
        source = db.get(SecuritySourceRecord, ids.source)
        finding = db.get(SecurityFinding, ids.finding)
        event = db.get(SecurityFindingEvent, ids.event)
        remediation = db.get(SecurityRemediationTask, ids.remediation)
        feedback = db.get(SecurityFeedback, ids.feedback)
        trace = db.get(SecurityAnswerTrace, ids.trace)
        for encrypted in (
            source.raw_payload_encrypted, finding.description_encrypted, finding.evidence_encrypted,
            event.comment_encrypted, remediation.recommendation_encrypted, feedback.comment_encrypted,
            feedback.review_note_encrypted, trace.question_encrypted, trace.answer_encrypted,
        ):
            assert encrypted.startswith("enc:v2:")
        assert source.raw_payload == '{"finding": "F-1"}'
        assert finding.description == "Path /srv/app on prod-api-01"
        assert finding.evidence == 'header: "x-test"'
        assert event.comment == "triage comment"
        assert remediation.recommendation == "Upgrade to 4.2.1"
        assert feedback.comment == "helpful answer"
        assert feedback.review_note == "review note"
        assert trace.question == "Which assets are affected?"
        assert trace.answer == "Two readable assets."

        first = db.get(SecurityFinding, ids.finding)
        second = db.get(SecurityFinding, ids.second_finding)
        second.description_encrypted = first.description_encrypted  # move ciphertext between rows
        first_trace = db.get(SecurityAnswerTrace, ids.trace)
        other_trace = db.get(SecurityAnswerTrace, ids.other_trace)
        other_trace.question_encrypted = first_trace.question_encrypted
        db.commit()

    with pytest.raises(RuntimeError):
        with session_local() as db:
            db.get(SecurityFinding, ids.second_finding).description
    with pytest.raises(RuntimeError):
        with session_local() as db:
            db.get(SecurityAnswerTrace, ids.other_trace).question
