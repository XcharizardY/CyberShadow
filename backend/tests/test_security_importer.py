"""SA1-3: scanner CSV/JSON import, dry run, provenance and run history.

These are integration tests against migration 018. They pin the plan's import contract: bounded parsing, configured
column mapping, row-level failures that do not poison the batch, one source record per payload, one observation per
finding/run, dry runs that leave no domain rows, idempotent re-imports, older snapshots that never move `last_seen`
back, and full-snapshot reconciliation that closes only absent open/triaged findings.
"""
import csv
import io
import json
import os
from datetime import datetime
from hashlib import sha256

os.environ.setdefault("CYBERSHADOW_DATABASE_URL", "sqlite:///:memory:")
os.environ.setdefault("CYBERSHADOW_EMBEDDING_PROVIDER", "deterministic")

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import get_settings
from app.migrations import apply_migrations
from app.models import (
    AuditEvent,
    Folder,
    SecurityAsset,
    SecurityAssetIdentifier,
    SecurityConnector,
    SecurityConnectorRun,
    SecurityFinding,
    SecurityFindingEvent,
    SecurityFindingObservation,
    SecuritySourceRecord,
    SecurityVulnerability,
)
from app.services.security_import import (
    SecurityImportConfigError,
    get_import_run,
    import_scanner_file,
    list_import_runs,
)

CANARY = "SECRET-CANARY-9F2"
NOW = "2026-11-02T00:00:00Z"
HEADER = [
    "asset_key", "asset_name", "asset_ip", "finding_id", "cve_id", "title", "severity",
    "first_seen", "last_seen", "evidence",
]
NO_LAST_SEEN_HEADER = [
    "asset_key", "asset_name", "asset_ip", "finding_id", "cve_id", "title", "severity", "evidence",
]


@pytest.fixture()
def import_db(monkeypatch):
    monkeypatch.setenv("CYBERSHADOW_STORAGE_ENCRYPTION_ENABLED", "1")
    monkeypatch.setenv("CYBERSHADOW_STORAGE_ENCRYPTION_SECRET", "security-import-test-key-" + "s" * 40)
    get_settings.cache_clear()
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    apply_migrations(engine)
    session_local = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    try:
        with session_local() as db:
            yield db
    finally:
        engine.dispose()
        get_settings.cache_clear()


def row(**overrides):
    data = {
        "asset_key": "srv-001",
        "asset_name": "Prod API 01",
        "asset_ip": "10.0.0.5",
        "finding_id": "F-1001",
        "cve_id": "CVE-2026-1234",
        "title": "Deserialization flaw",
        "severity": "High",
        "last_seen": "2026-11-01T12:00:00Z",
        "evidence": "Evidence A",
    }
    data.update(overrides)
    return data


def csv_bytes(rows, header=HEADER):
    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer)
    writer.writerow(header)
    for values in rows:
        writer.writerow([values.get(name, "") for name in header])
    return buffer.getvalue().encode("utf-8")


def json_bytes(records):
    return json.dumps(records, ensure_ascii=False).encode("utf-8")


def import_csv(db, rows, *, header=HEADER, **kwargs):
    kwargs.setdefault("connector_name", "scanner-a")
    kwargs.setdefault("file_name", "scan.csv")
    kwargs.setdefault("actor", "admin")
    kwargs.setdefault("now", NOW)
    return import_scanner_file(db, data=csv_bytes(rows, header=header), **kwargs)


def import_json(db, records, **kwargs):
    kwargs.setdefault("connector_name", "scanner-json")
    kwargs.setdefault("file_name", "scan.json")
    kwargs.setdefault("actor", "admin")
    kwargs.setdefault("now", NOW)
    return import_scanner_file(db, data=json_bytes(records), **kwargs)


def test_csv_import_creates_normalized_domain_rows(import_db):
    db = import_db
    result = import_csv(db, [row(evidence=CANARY)], request_id="req-import-1")

    assert result.status == "completed"
    assert result.records_seen == 1
    assert result.records_created == 1
    assert result.records_updated == 0
    assert result.records_failed == 0
    assert result.findings_closed == 0

    connector = db.query(SecurityConnector).one()
    assert connector.name == "scanner-a"
    assert connector.kind == "scanner_csv"
    assert connector.enabled is False
    assert connector.status == "idle"
    assert connector.last_run_at is not None
    assert connector.last_success_at is not None

    asset = db.query(SecurityAsset).one()
    assert asset.asset_key == "srv-001"
    assert asset.name == "Prod API 01"
    assert asset.kind == "unknown"
    assert asset.folder_id is None
    assert asset.first_seen == datetime(2026, 11, 1, 12)
    assert asset.last_seen == datetime(2026, 11, 1, 12)

    identifier = db.query(SecurityAssetIdentifier).one()
    assert (identifier.kind, identifier.value, identifier.normalized_value) == ("ip", "10.0.0.5", "10.0.0.5")

    finding = db.query(SecurityFinding).one()
    assert finding.external_id == "F-1001"
    assert finding.scanner_severity == "high"
    assert finding.status == "open"
    assert finding.last_seen == datetime(2026, 11, 1, 12)
    assert finding.last_seen_estimated is False
    assert finding.evidence == CANARY
    assert CANARY not in finding.evidence_encrypted
    assert finding.evidence_encrypted.startswith("enc:")

    vulnerability = db.get(SecurityVulnerability, finding.vulnerability_id)
    assert vulnerability is not None
    assert vulnerability.canonical_id == "CVE-2026-1234"
    assert vulnerability.severity == "unknown"

    source = db.query(SecuritySourceRecord).one()
    assert source.connector_id == connector.id
    assert source.record_type == "finding"
    assert source.external_id == "F-1001"
    assert source.raw_payload_encrypted.startswith("enc:")
    assert CANARY not in source.raw_payload_encrypted
    assert json.loads(source.raw_payload)["asset_key"] == "srv-001"

    observation = db.query(SecurityFindingObservation).one()
    assert observation.finding_id == finding.id
    assert observation.connector_run_id == result.run_id
    assert observation.status_at_observation == "open"
    assert observation.scanner_severity == "high"
    assert observation.evidence_hash == sha256(CANARY.encode("utf-8")).hexdigest()

    events = db.query(AuditEvent).order_by(AuditEvent.id).all()
    assert [event.action for event in events] == [
        "security_connector_created", "security_import_started", "security_import_completed",
    ]
    assert [event.outcome for event in events] == ["success", "success", "success"]
    assert {event.request_id for event in events} == {"req-import-1"}
    assert CANARY not in events[1].target
    assert CANARY not in events[2].target


def test_description_is_encrypted_at_rest(import_db):
    db = import_db
    result = import_csv(db, [row(description=CANARY, evidence="")], header=HEADER + ["description"])

    assert result.status == "completed"
    finding = db.query(SecurityFinding).one()
    assert finding.description == CANARY
    assert finding.description_encrypted.startswith("enc:")
    assert CANARY not in finding.description_encrypted
    source = db.query(SecuritySourceRecord).one()
    assert source.raw_payload_encrypted.startswith("enc:")
    assert CANARY not in source.raw_payload_encrypted


def test_existing_connector_audits_only_run_lifecycle(import_db):
    db = import_db
    import_csv(db, [row(finding_id="A-1")])
    db.query(AuditEvent).delete()
    db.commit()

    import_csv(db, [row(finding_id="A-2")], now="2026-11-03T00:00:00Z")

    events = db.query(AuditEvent).order_by(AuditEvent.id).all()
    assert [event.action for event in events] == ["security_import_started", "security_import_completed"]
    assert [event.outcome for event in events] == ["success", "success"]


def test_non_default_batch_size_commits_every_record(import_db):
    db = import_db
    result = import_csv(
        db, [row(finding_id=f"B-{index}") for index in range(1, 6)], batch_size=2,
    )

    assert result.status == "completed"
    assert (result.records_seen, result.records_created, result.records_failed) == (5, 5, 0)
    assert db.query(SecurityFinding).count() == 5
    assert db.query(SecurityFindingObservation).count() == 5
    run = db.query(SecurityConnectorRun).one()
    assert run.records_created == 5


def test_run_finish_time_never_precedes_start_time(import_db):
    db = import_db
    result = import_csv(db, [row()], now="2099-01-01T00:00:00Z")

    assert result.status == "completed"
    assert result.finished_at >= result.started_at
    run = db.query(SecurityConnectorRun).one()
    assert run.finished_at >= run.started_at


def test_connector_config_maps_documented_scanner_columns(import_db):
    db = import_db
    mapping = {
        "asset_key": "asset_id",
        "asset_name": "hostname",
        "asset_ip": "ip_address",
        "finding_id": "finding_id",
        "cve_id": "cve",
        "title": "title",
        "severity": "severity",
        "last_seen": "last_seen",
        "evidence": "evidence",
    }
    db.add(SecurityConnector(
        name="pilot-scanner", kind="scanner_csv", config_json=json.dumps({"columns": mapping}),
    ))
    db.commit()
    header = ["asset_id", "hostname", "ip_address", "finding_id", "cve", "title", "severity", "last_seen", "evidence"]
    values = {
        "asset_id": "pilot-1", "hostname": "pilot.example.com", "ip_address": "192.0.2.10",
        "finding_id": "P-1", "cve": "cve-2026-9999", "title": "Pilot finding",
        "severity": "critical", "last_seen": "2026-11-01T00:00:00Z", "evidence": "pilot evidence",
    }

    result = import_scanner_file(
        db, connector_name="pilot-scanner", file_name="pilot.csv", data=csv_bytes([values], header=header),
        actor="admin", now=NOW,
    )

    assert result.status == "completed"
    assert db.query(SecurityConnector).one().enabled is False
    asset = db.query(SecurityAsset).one()
    assert asset.asset_key == "pilot-1"
    assert asset.name == "pilot.example.com"
    identifier = db.query(SecurityAssetIdentifier).one()
    assert (identifier.kind, identifier.normalized_value) == ("ip", "192.0.2.10")
    finding = db.query(SecurityFinding).one()
    assert finding.external_id == "P-1"
    assert finding.scanner_severity == "critical"
    assert db.get(SecurityVulnerability, finding.vulnerability_id).canonical_id == "CVE-2026-9999"


def test_source_to_canonical_mapping_is_accepted_as_an_upload_override(import_db):
    db = import_db
    mapping = {
        "Asset ID": "asset_key",
        "Host Name": "asset_name",
        "Finding": "finding_id",
        "Risk": "severity",
        "Observed": "last_seen",
        "Summary": "title",
        "Proof": "evidence",
    }
    header = ["Asset ID", "Host Name", "Finding", "Risk", "Observed", "Summary", "Proof"]
    values = {
        "Asset ID": "override-1", "Host Name": "override.example.com", "Finding": "O-1",
        "Risk": "medium", "Observed": "2026-11-01T01:00:00Z", "Summary": "Override finding",
        "Proof": "override evidence",
    }

    result = import_scanner_file(
        db, connector_name="override-scanner", file_name="override.csv",
        data=csv_bytes([values], header=header), actor="admin", mapping=mapping, now=NOW,
    )

    assert result.status == "completed"
    assert db.query(SecurityAsset).one().asset_key == "override-1"
    assert db.query(SecurityFinding).one().external_id == "O-1"


def test_json_import_and_scan_time_fallback(import_db):
    db = import_db
    records = [
        {
            "asset_key": "json-1", "asset_name": "JSON Host", "asset_ip": "198.51.100.7",
            "finding_id": "J-1", "title": "JSON finding", "severity": "high",
            "identifiers": [{"kind": "hostname", "value": "JSON-HOST.EXAMPLE.COM."}],
        }
    ]

    result = import_scanner_file(
        db, connector_name="json-scanner", file_name="scan.json", data=json_bytes(records),
        actor="admin", scan_time="2026-11-02T03:04:05Z", now=NOW,
    )

    assert result.status == "completed"
    connector = db.query(SecurityConnector).one()
    assert connector.kind == "scanner_json"
    finding = db.query(SecurityFinding).one()
    assert finding.last_seen == datetime(2026, 11, 2, 3, 4, 5)
    assert finding.last_seen_estimated is True
    kinds = {(item.kind, item.normalized_value) for item in db.query(SecurityAssetIdentifier)}
    assert kinds == {("ip", "198.51.100.7"), ("hostname", "json-host.example.com")}


def test_json_wrapper_and_non_object_record_are_handled_per_row(import_db):
    db = import_db
    records = [
        row(finding_id="W-1", evidence="wrapper evidence"),
        "not-an-object",
    ]

    result = import_scanner_file(
        db, connector_name="wrapper-scanner", file_name="scan.json",
        data=json.dumps({"records": records}).encode("utf-8"), actor="admin", now=NOW,
    )

    assert result.status == "partial"
    assert result.records_seen == 2
    assert result.records_created == 1
    assert result.records_failed == 1
    assert "row 2: must be an object" in result.errors


def test_missing_required_column_records_a_failed_run(import_db):
    db = import_db
    header = [name for name in HEADER if name != "severity"]

    result = import_csv(db, [row()], header=header)

    assert result.status == "failed"
    assert result.records_seen == 0
    assert result.records_failed == 0
    assert "severity" in result.error
    assert db.query(SecurityAsset).count() == 0
    assert db.query(SecurityFinding).count() == 0
    run = db.query(SecurityConnectorRun).one()
    assert run.status == "failed"
    assert "severity" in run.error
    assert db.query(SecurityConnector).one().status == "failed"
    assert db.query(AuditEvent).filter(AuditEvent.action == "security_import_started").one().outcome == "success"
    assert db.query(AuditEvent).filter(AuditEvent.action == "security_import_failed").one().outcome == "failure"


def test_malformed_row_is_partial_and_complete_snapshot_does_not_close(import_db):
    db = import_db
    assert import_csv(
        db, [row(finding_id="F-1"), row(finding_id="F-2")], complete_snapshot=True,
    ).status == "completed"

    data = csv_bytes([row(finding_id="F-1", last_seen="2026-11-03T00:00:00Z")]) + b"bad,row\n"
    result = import_scanner_file(
        db, connector_name="scanner-a", file_name="scan.csv", data=data, actor="admin",
        complete_snapshot=True, now="2026-11-04T00:00:00Z",
    )

    assert result.status == "partial"
    assert result.records_seen == 2
    assert result.records_updated == 1
    assert result.records_failed == 1
    assert result.findings_closed == 0
    assert "row 2" in result.error
    absent = db.query(SecurityFinding).filter(SecurityFinding.external_id == "F-2").one()
    assert absent.status == "open"
    assert absent.resolved_at is None
    assert db.query(SecurityFindingEvent).count() == 0
    completed = (
        db.query(AuditEvent)
        .filter(AuditEvent.action == "security_import_completed")
        .order_by(AuditEvent.id)
        .all()
    )
    assert [event.outcome for event in completed] == ["success", "partial"]


def test_failed_import_never_closes_findings(import_db):
    db = import_db
    assert import_csv(db, [row(finding_id="F-1"), row(finding_id="F-2")], complete_snapshot=True).status == "completed"

    result = import_scanner_file(
        db, connector_name="scanner-a", file_name="scan.csv", data=b"bad,row\n", actor="admin",
        complete_snapshot=True, now="2026-11-04T00:00:00Z",
    )

    assert result.status == "failed"
    assert result.findings_closed == 0
    assert {finding.status for finding in db.query(SecurityFinding)} == {"open"}


def test_row_cap_rejects_the_whole_file(import_db):
    db = import_db
    result = import_csv(
        db,
        [row(finding_id="F-1"), row(finding_id="F-2"), row(finding_id="F-3")],
        max_rows=2,
    )

    assert result.status == "failed"
    assert "at most 2 records" in result.error
    assert db.query(SecurityAsset).count() == 0
    assert db.query(SecurityFinding).count() == 0


@pytest.mark.parametrize(
    ("data", "kwargs"),
    [
        (b"x" * 64, {"max_bytes": 16}),
        (b"\xff\xfe\x00\x00", {}),
        (b"asset_key,asset_name\n\x00", {}),
        (b"", {}),
    ],
)
def test_size_encoding_and_control_character_failures_are_recorded(import_db, data, kwargs):
    db = import_db
    result = import_scanner_file(
        db, connector_name="bad-file", file_name="scan.csv", data=data, actor="admin", now=NOW, **kwargs,
    )

    assert result.status == "failed"
    assert result.records_seen == 0
    assert db.query(SecurityAsset).count() == 0
    assert db.query(SecurityConnectorRun).one().status == "failed"


def test_dry_run_previews_without_writing_domain_rows(import_db):
    db = import_db
    result = import_csv(db, [row(finding_id="F-1"), row(finding_id="F-2")], dry_run=True)

    assert result.status == "completed"
    assert result.dry_run is True
    assert result.records_created == 2
    assert result.records_updated == 0
    assert db.query(SecurityAsset).count() == 0
    assert db.query(SecurityAssetIdentifier).count() == 0
    assert db.query(SecurityFinding).count() == 0
    assert db.query(SecuritySourceRecord).count() == 0
    assert db.query(SecurityFindingObservation).count() == 0
    assert db.query(SecurityVulnerability).count() == 0
    assert db.query(SecurityFindingEvent).count() == 0
    connector = db.query(SecurityConnector).one()
    assert connector.last_success_at is None
    run = db.query(SecurityConnectorRun).one()
    assert run.dry_run is True
    assert run.status == "completed"
    assert run.records_created == 2

    real = import_csv(db, [row(finding_id="F-1"), row(finding_id="F-2")])
    assert real.records_created == 2
    assert db.query(SecurityFinding).count() == 2


def test_dry_run_previews_closures_without_closing(import_db):
    db = import_db
    assert import_csv(db, [row(finding_id="F-1"), row(finding_id="F-2")], complete_snapshot=True).status == "completed"
    observations_before = db.query(SecurityFindingObservation).count()

    result = import_csv(
        db, [row(finding_id="F-1", last_seen="2026-11-03T00:00:00Z")],
        complete_snapshot=True, dry_run=True, now="2026-11-04T00:00:00Z",
    )

    assert result.status == "completed"
    assert result.records_updated == 2  # one observed finding plus one would-be closure
    assert result.findings_closed == 1
    absent = db.query(SecurityFinding).filter(SecurityFinding.external_id == "F-2").one()
    assert absent.status == "open"
    assert absent.resolved_at is None
    assert db.query(SecurityFindingObservation).count() == observations_before
    assert db.query(SecurityFindingEvent).count() == 0
    summary = get_import_run(db, result.run_id)
    assert summary is not None
    assert summary.dry_run is True


def test_reimport_same_payload_is_idempotent(import_db):
    db = import_db
    first = import_csv(db, [row(finding_id="F-1"), row(finding_id="F-2", cve_id="CVE-2026-1234")])
    second = import_csv(
        db, [row(finding_id="F-1"), row(finding_id="F-2", cve_id="CVE-2026-1234")],
        now="2026-11-03T00:00:00Z",
    )

    assert first.records_created == 2
    assert second.records_created == 0
    assert second.records_updated == 2
    assert second.records_skipped == 0
    assert second.records_failed == 0
    assert db.query(SecurityAsset).count() == 1
    assert db.query(SecurityFinding).count() == 2
    assert db.query(SecuritySourceRecord).count() == 2
    assert db.query(SecurityVulnerability).count() == 1
    assert db.query(SecurityFindingObservation).count() == 4
    history = list_import_runs(db)
    assert [summary.run_id for summary in history.runs] == [second.run_id, first.run_id]
    assert history.has_more is False


def test_changed_payload_adds_source_record_and_updates_finding(import_db):
    db = import_db
    first = import_csv(db, [row(evidence="Evidence A")])
    second = import_csv(db, [row(evidence="Evidence B")], now="2026-11-03T00:00:00Z")

    assert first.records_created == 1
    assert second.records_updated == 1
    assert db.query(SecuritySourceRecord).count() == 2
    finding = db.query(SecurityFinding).one()
    assert finding.evidence == "Evidence B"
    assert db.query(SecurityFindingObservation).count() == 2


def test_older_snapshot_does_not_regress_last_seen(import_db):
    db = import_db
    import_csv(db, [row(
        first_seen="2026-10-01T00:00:00Z", last_seen="2026-11-01T00:00:00Z", evidence="newer",
    )])
    second = import_csv(db, [row(
        first_seen="2026-09-01T00:00:00Z", last_seen="2026-10-15T00:00:00Z", evidence="older",
    )], now="2026-11-04T00:00:00Z")

    assert second.records_updated == 1
    finding = db.query(SecurityFinding).one()
    assert finding.first_seen == datetime(2026, 9, 1)
    assert finding.last_seen == datetime(2026, 11, 1)
    asset = db.query(SecurityAsset).one()
    assert asset.first_seen == datetime(2026, 9, 1)
    assert asset.last_seen == datetime(2026, 11, 1)
    identifier = db.query(SecurityAssetIdentifier).one()
    assert identifier.first_seen == datetime(2026, 9, 1)
    assert identifier.last_seen == datetime(2026, 11, 1)
    observation = (
        db.query(SecurityFindingObservation)
        .filter(SecurityFindingObservation.connector_run_id == second.run_id)
        .one()
    )
    assert observation.observed_at == datetime(2026, 11, 4)


def test_equal_timestamp_clears_the_estimated_flag(import_db):
    db = import_db
    first = import_scanner_file(
        db, connector_name="scanner-a", file_name="scan.csv",
        data=csv_bytes([row(last_seen="")], header=NO_LAST_SEEN_HEADER), actor="admin",
        scan_time="2026-11-02T00:00:00Z", now=NOW,
    )
    assert first.status == "completed"
    assert db.query(SecurityFinding).one().last_seen_estimated is True

    second = import_csv(db, [row(last_seen="2026-11-02T00:00:00Z")], now="2026-11-03T00:00:00Z")

    assert second.status == "completed"
    assert db.query(SecurityFinding).one().last_seen_estimated is False


def test_scan_time_is_required_when_the_last_seen_column_is_missing(import_db):
    db = import_db
    missing = import_csv(db, [row(last_seen="")], header=NO_LAST_SEEN_HEADER)
    assert missing.status == "failed"
    assert "last_seen" in missing.error

    present = csv_bytes([row(last_seen="")], header=NO_LAST_SEEN_HEADER)
    fallback = import_scanner_file(
        db, connector_name="scanner-a", file_name="scan.csv", data=present, actor="admin",
        scan_time="2026-11-02T00:00:00Z", now=NOW,
    )
    assert fallback.status == "completed"
    assert db.query(SecurityFinding).one().last_seen_estimated is True


def test_complete_snapshot_closes_only_absent_open_or_triaged(import_db):
    db = import_db
    assert import_csv(
        db,
        [row(finding_id=f"F-{index}") for index in range(1, 7)],
        complete_snapshot=True,
    ).status == "completed"
    for external_id, status in (
        ("F-2", "triaged"), ("F-3", "remediated"), ("F-4", "accepted_risk"),
        ("F-5", "false_positive"), ("F-6", "closed"),
    ):
        finding = db.query(SecurityFinding).filter(SecurityFinding.external_id == external_id).one()
        finding.status = status
        if status in {"remediated", "closed"}:
            finding.resolved_at = datetime(2026, 11, 2)
    db.commit()
    protected_resolved = {
        finding.external_id: finding.resolved_at
        for finding in db.query(SecurityFinding).filter(SecurityFinding.external_id.in_(("F-3", "F-6")))
    }

    result = import_csv(
        db,
        [row(finding_id="F-1", last_seen="2026-11-03T00:00:00Z"), row(finding_id="G-1")],
        complete_snapshot=True, now="2026-11-04T00:00:00Z",
    )

    assert result.status == "completed"
    assert result.records_created == 1
    assert result.records_updated == 2  # F-1 refreshed plus one closure
    assert result.findings_closed == 1
    triaged = db.query(SecurityFinding).filter(SecurityFinding.external_id == "F-2").one()
    assert triaged.status == "closed"
    assert triaged.resolved_at == datetime(2026, 11, 4)
    for external_id in ("F-3", "F-4", "F-5", "F-6"):
        finding = db.query(SecurityFinding).filter(SecurityFinding.external_id == external_id).one()
        assert finding.status != "closed" or external_id == "F-6"
    for external_id, resolved_at in protected_resolved.items():
        finding = db.query(SecurityFinding).filter(SecurityFinding.external_id == external_id).one()
        assert finding.resolved_at == resolved_at
    event = db.query(SecurityFindingEvent).one()
    assert (event.from_status, event.to_status, event.actor_id) == ("triaged", "closed", None)


def test_complete_snapshot_does_not_close_another_connectors_findings(import_db):
    db = import_db
    assert import_csv(db, [row(finding_id="A-1")], complete_snapshot=True).status == "completed"
    assert import_json(
        db,
        [{
            "asset_key": "srv-001", "asset_name": "Prod API 01", "finding_id": "B-1",
            "title": "Other scanner finding", "severity": "medium", "last_seen": "2026-11-01T12:00:00Z",
        }],
        connector_name="scanner-b", complete_snapshot=True,
    ).status == "completed"

    result = import_csv(
        db, [row(finding_id="A-2")], complete_snapshot=True, now="2026-11-04T00:00:00Z",
    )

    assert result.status == "completed"
    assert result.findings_closed == 1
    assert db.query(SecurityFinding).filter(SecurityFinding.external_id == "A-1").one().status == "closed"
    other = db.query(SecurityFinding).filter(SecurityFinding.external_id == "B-1").one()
    assert other.status == "open"
    assert other.resolved_at is None


def test_incomplete_snapshot_never_closes_absent_findings(import_db):
    db = import_db
    assert import_csv(db, [row(finding_id="F-1"), row(finding_id="F-2")], complete_snapshot=True).status == "completed"

    result = import_csv(
        db, [row(finding_id="F-1", last_seen="2026-11-03T00:00:00Z")],
        complete_snapshot=False, now="2026-11-04T00:00:00Z",
    )

    assert result.status == "completed"
    assert result.findings_closed == 0
    assert db.query(SecurityFinding).filter(SecurityFinding.external_id == "F-2").one().status == "open"


def test_duplicate_identifier_conflict_fails_only_the_conflicting_row(import_db):
    db = import_db
    records = [
        {
            "asset_key": "asset-a", "asset_name": "Asset A", "finding_id": "D-1", "title": "First",
            "severity": "high", "last_seen": "2026-11-01T00:00:00Z",
            "identifiers": [{"kind": "hostname", "value": "shared.example.com"}],
        },
        {
            "asset_key": "asset-b", "asset_name": "Asset B", "finding_id": "D-2", "title": "Second",
            "severity": "high", "last_seen": "2026-11-01T00:00:00Z",
            "identifiers": [{"kind": "hostname", "value": "SHARED.EXAMPLE.COM."}],
        },
    ]

    result = import_json(db, records)

    assert result.status == "partial"
    assert result.records_created == 1
    assert result.records_failed == 1
    assert "row 2" in result.errors[0]
    assert "identifiers" in result.errors[0]
    assert "SHARED.EXAMPLE.COM" not in result.error
    assert db.query(SecurityAsset).one().asset_key == "asset-a"
    assert db.query(SecurityFinding).one().external_id == "D-1"
    assert db.query(SecuritySourceRecord).count() == 1


def test_existing_identifier_conflict_is_a_row_failure(import_db):
    db = import_db
    assert import_json(db, [{
        "asset_key": "asset-a", "asset_name": "Asset A", "finding_id": "D-1", "title": "First",
        "severity": "high", "last_seen": "2026-11-01T00:00:00Z",
        "identifiers": [{"kind": "hostname", "value": "shared.example.com"}],
    }]).status == "completed"

    result = import_json(db, [{
        "asset_key": "asset-c", "asset_name": "Asset C", "finding_id": "D-3", "title": "Third",
        "severity": "high", "last_seen": "2026-11-01T00:00:00Z",
        "identifiers": [{"kind": "hostname", "value": "SHARED.EXAMPLE.COM"}],
    }], now="2026-11-03T00:00:00Z")

    assert result.status == "failed"
    assert result.records_failed == 1
    assert db.query(SecurityAsset).count() == 1
    assert db.query(SecurityFinding).count() == 1


def test_duplicate_rows_within_one_file_are_skipped(import_db):
    db = import_db
    duplicate = row(finding_id="DUP-1")

    result = import_csv(db, [duplicate, duplicate])

    assert result.status == "completed"
    assert result.records_seen == 2
    assert result.records_created == 1
    assert result.records_skipped == 1
    assert db.query(SecurityFinding).count() == 1
    assert db.query(SecuritySourceRecord).count() == 1
    assert db.query(SecurityFindingObservation).count() == 1


def test_reimport_preserves_folder_and_analyst_status(import_db):
    db = import_db
    import_csv(db, [row()])
    folder = Folder(name="Security")
    db.add(folder)
    db.flush()
    asset = db.query(SecurityAsset).one()
    asset.folder_id = folder.id
    finding = db.query(SecurityFinding).one()
    finding.status = "triaged"
    db.commit()

    result = import_csv(db, [row(evidence="Evidence B")], now="2026-11-03T00:00:00Z")

    assert result.status == "completed"
    assert db.query(SecurityAsset).one().folder_id == folder.id
    assert db.query(SecurityFinding).one().status == "triaged"


def test_value_free_errors_do_not_copy_scanner_evidence(import_db):
    db = import_db
    result = import_csv(db, [row(title="", evidence=CANARY)])

    assert result.status == "failed"
    assert CANARY not in result.error
    assert all(CANARY not in message for message in result.errors)
    run = db.query(SecurityConnectorRun).one()
    assert CANARY not in run.error
    assert db.query(SecuritySourceRecord).count() == 0


def test_non_bytes_upload_fails_before_a_run(import_db):
    db = import_db
    with pytest.raises(SecurityImportConfigError):
        import_scanner_file(
            db, connector_name="scanner-a", file_name="scan.csv", data="not-bytes", actor="admin", now=NOW,
        )
    assert db.query(SecurityConnector).count() == 0
    assert db.query(SecurityConnectorRun).count() == 0
    assert db.query(AuditEvent).count() == 0


def test_invalid_mapping_and_connector_kind_fail_before_a_run(import_db):
    db = import_db
    with pytest.raises(SecurityImportConfigError):
        import_csv(db, [row()], mapping={"not_a_field": "column"})
    assert db.query(SecurityConnector).count() == 0
    assert db.query(SecurityConnectorRun).count() == 0

    db.add(SecurityConnector(name="broken-config", kind="scanner_csv", config_json="{"))
    db.add(SecurityConnector(name="cve-source", kind="cve_json"))
    db.commit()
    with pytest.raises(SecurityImportConfigError):
        import_scanner_file(
            db, connector_name="broken-config", file_name="scan.csv",
            data=csv_bytes([row()]), actor="admin", now=NOW,
        )
    with pytest.raises(SecurityImportConfigError):
        import_scanner_file(
            db, connector_name="cve-source", file_name="scan.csv",
            data=csv_bytes([row()]), actor="admin", now=NOW,
        )
    assert db.query(SecurityConnectorRun).count() == 0


def test_run_history_is_newest_first_bounded_and_filterable(import_db):
    db = import_db
    runs = [
        import_csv(db, [row(finding_id="H-1")], now="2026-11-01T00:00:00Z"),
        import_csv(db, [row(finding_id="H-2")], now="2026-11-02T00:00:00Z"),
        import_csv(db, [row(finding_id="H-3")], now="2026-11-03T00:00:00Z"),
    ]
    other = import_csv(
        db, [row(finding_id="H-4", asset_key="other-1")],
        connector_name="scanner-b", now="2026-11-01T12:00:00Z",
    )

    page = list_import_runs(db, limit=2)
    assert [summary.run_id for summary in page.runs] == [runs[2].run_id, runs[1].run_id]
    assert page.has_more is True

    tail = list_import_runs(db, limit=2, offset=2)
    assert [summary.run_id for summary in tail.runs] == [other.run_id, runs[0].run_id]
    assert tail.has_more is False

    filtered = list_import_runs(db, connector_name="scanner-a")
    assert len(filtered.runs) == 3
    assert all(summary.connector_name == "scanner-a" for summary in filtered.runs)
    assert get_import_run(db, runs[1].run_id).connector_name == "scanner-a"

    with pytest.raises(SecurityImportConfigError):
        list_import_runs(db, limit=0)
    with pytest.raises(SecurityImportConfigError):
        list_import_runs(db, limit=201)
    with pytest.raises(SecurityImportConfigError):
        list_import_runs(db, offset=-1)
