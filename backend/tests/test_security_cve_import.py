"""SA1-4: CVE/advisory JSON import, patch linking and vulnerability provenance.

These integration tests pin the adapter contract: a bounded snapshot (an array of CVE objects or an object with
`vulnerabilities`/`patches`/`advisories`), enrichment of scanner-created CVE stubs, idempotent source history,
join-table linking, dry-run rollback, per-row savepoints, and the same run-history/audit lifecycle as scanner imports.
"""
import json
import os
from datetime import date, datetime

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
    SecurityAdvisory,
    SecurityConnector,
    SecurityConnectorRun,
    SecurityFinding,
    SecurityPatch,
    SecuritySourceRecord,
    SecurityVulnerability,
    SecurityVulnerabilityAdvisory,
    SecurityVulnerabilityPatch,
    SecurityVulnerabilitySource,
)
from app.services.security_import import (
    SecurityImportConfigError,
    SecurityValidationError,
    get_import_run,
    import_cve_file,
    import_scanner_file,
    list_import_runs,
    normalize_advisory,
    normalize_cve_record,
    normalize_patch,
)

CANARY = "SECRET-CVE-CANARY-41D"
NOW = "2026-11-02T00:00:00Z"


@pytest.fixture()
def cve_db(monkeypatch):
    monkeypatch.setenv("CYBERSHADOW_STORAGE_ENCRYPTION_ENABLED", "1")
    monkeypatch.setenv("CYBERSHADOW_STORAGE_ENCRYPTION_SECRET", "security-cve-test-key-" + "c" * 40)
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


def cve(**overrides):
    data = {
        "canonical_id": "CVE-2026-1234",
        "title": "Deserialization flaw",
        "description": "A parser flaw in the request body.",
        "severity": "critical",
        "cvss_version": "3.1",
        "cvss_score": 9.8,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "epss_score": 0.42,
        "kev": True,
        "published_at": "2026-02-10",
        "modified_at": "2026-03-01T00:00:00Z",
        "source_url": "https://example.invalid/CVE-2026-1234",
        "status": "active",
    }
    data.update(overrides)
    return data


def patch(**overrides):
    data = {
        "vendor": "Orbit",
        "patch_id": "KB-2026-045",
        "title": "Orbit API Framework 4.2.1",
        "version": "4.2.1",
        "release_date": "2026-03-01",
        "url": "https://example.invalid/KB-2026-045",
    }
    data.update(overrides)
    return data


def advisory(**overrides):
    data = {
        "vendor": "Orbit",
        "advisory_id": "SA-2026-001",
        "title": "Orbit API Framework security advisory",
        "url": "https://example.invalid/SA-2026-001",
        "published_at": "2026-03-01",
        "severity": "high",
    }
    data.update(overrides)
    return data


def cve_bytes(records) -> bytes:
    return json.dumps(records, ensure_ascii=False).encode("utf-8")


def import_cve(db, records, **kwargs):
    kwargs.setdefault("connector_name", "cve-source")
    kwargs.setdefault("file_name", "cves.json")
    kwargs.setdefault("actor", "admin")
    kwargs.setdefault("now", NOW)
    data = records if isinstance(records, (bytes, bytearray)) else cve_bytes(records)
    return import_cve_file(db, data=data, **kwargs)


def scanner_row(**overrides):
    data = {
        "asset_key": "srv-001",
        "asset_name": "Prod API 01",
        "finding_id": "F-1001",
        "cve_id": "CVE-2026-1234",
        "title": "Deserialization flaw",
        "severity": "high",
        "last_seen": "2026-11-01T12:00:00Z",
    }
    data.update(overrides)
    return data


def test_cve_import_enriches_scanner_stub_and_links_nested_metadata(cve_db):
    db = cve_db
    scanner = import_scanner_file(
        db,
        connector_name="scanner-a",
        file_name="scan.json",
        data=cve_bytes([scanner_row()]),
        actor="admin",
        now=NOW,
    )
    assert scanner.status == "completed"
    stub = db.query(SecurityVulnerability).one()
    stub_id = stub.id
    assert stub.severity == "unknown"

    result = import_cve(
        db,
        [cve(patches=[patch()], advisories=[advisory()])],
        request_id="req-cve-1",
    )

    assert result.status == "completed"
    assert result.records_seen == 1
    assert result.records_created == 0
    assert result.records_updated == 1
    assert result.records_failed == 0

    vulnerability = db.get(SecurityVulnerability, stub_id)
    assert db.query(SecurityVulnerability).count() == 1
    assert vulnerability.severity == "critical"
    assert vulnerability.title == "Deserialization flaw"
    assert vulnerability.cvss_score == 9.8
    assert vulnerability.cvss_version == "3.1"
    assert vulnerability.epss_score == 0.42
    assert vulnerability.kev is True
    assert vulnerability.published_at == datetime(2026, 2, 10)
    assert vulnerability.modified_at == datetime(2026, 3, 1)
    assert vulnerability.source_url == "https://example.invalid/CVE-2026-1234"
    assert vulnerability.status == "active"

    row = db.query(SecurityPatch).one()
    assert (row.vendor, row.patch_id, row.version) == ("Orbit", "KB-2026-045", "4.2.1")
    assert row.vulnerability_id == stub_id
    assert row.release_date == date(2026, 3, 1)
    assert row.source_record_id is not None

    advisory_row = db.query(SecurityAdvisory).one()
    assert (advisory_row.vendor, advisory_row.advisory_id) == ("Orbit", "SA-2026-001")
    assert advisory_row.severity == "high"
    assert advisory_row.source_record_id == row.source_record_id

    assert db.query(SecurityVulnerabilityPatch).one().vulnerability_id == stub_id
    assert db.query(SecurityVulnerabilityAdvisory).one().vulnerability_id == stub_id
    source = db.query(SecuritySourceRecord).filter(SecuritySourceRecord.record_type == "vulnerability").one()
    assert source.external_id == "CVE-2026-1234"
    assert CANARY not in (source.raw_payload or "")
    provenance = db.query(SecurityVulnerabilitySource).one()
    assert provenance.connector_id == result.connector_id
    assert provenance.vulnerability_id == stub_id
    assert provenance.source_record_id == source.id

    assert db.query(SecurityFinding).one().vulnerability_id == stub_id


def test_cve_reimport_is_idempotent_and_keeps_changed_payload_history(cve_db):
    db = cve_db
    first = import_cve(db, [cve()])
    second = import_cve(db, [cve()], now="2026-11-03T00:00:00Z")

    assert first.status == "completed"
    assert (first.records_created, first.records_updated) == (1, 0)
    assert second.status == "completed"
    assert (second.records_created, second.records_updated) == (0, 1)
    assert db.query(SecurityVulnerability).count() == 1
    assert db.query(SecurityVulnerabilitySource).count() == 1
    assert db.query(SecuritySourceRecord).count() == 1

    changed = import_cve(
        db,
        [cve(title="Updated title", modified_at="2026-04-01T00:00:00Z")],
        now="2026-11-04T00:00:00Z",
    )

    assert changed.status == "completed"
    assert changed.records_updated == 1
    assert db.query(SecurityVulnerability).one().title == "Updated title"
    assert db.query(SecurityVulnerabilitySource).count() == 2
    assert db.query(SecuritySourceRecord).count() == 2


def test_cve_dry_run_reports_counts_without_writing_domain_rows(cve_db):
    db = cve_db
    result = import_cve(
        db,
        [cve(patches=[patch()], advisories=[advisory()])],
        dry_run=True,
        complete_snapshot=True,
        request_id="req-cve-dry",
    )

    assert result.status == "completed"
    assert result.dry_run is True
    assert result.complete_snapshot is True
    assert result.records_seen == 1
    assert result.records_created == 1
    assert db.query(SecurityVulnerability).count() == 0
    assert db.query(SecurityPatch).count() == 0
    assert db.query(SecurityAdvisory).count() == 0
    assert db.query(SecuritySourceRecord).count() == 0
    assert db.query(SecurityVulnerabilitySource).count() == 0
    assert db.query(SecurityVulnerabilityPatch).count() == 0
    assert db.query(SecurityVulnerabilityAdvisory).count() == 0
    connector = db.query(SecurityConnector).one()
    assert connector.last_success_at is None
    run = db.query(SecurityConnectorRun).one()
    assert run.dry_run is True
    assert run.status == "completed"
    assert run.records_created == 1
    events = db.query(AuditEvent).order_by(AuditEvent.id).all()
    assert [event.action for event in events] == [
        "security_connector_created", "security_import_started", "security_import_completed",
    ]
    assert "dry-run" in events[-1].target


def test_cve_invalid_json_records_a_failed_run(cve_db):
    db = cve_db
    result = import_cve_file(
        db,
        connector_name="cve-source",
        file_name="cves.json",
        data=b"{not json",
        actor="admin",
        now=NOW,
    )

    assert result.status == "failed"
    assert result.records_seen == 0
    assert "not valid JSON" in result.error
    assert db.query(SecurityVulnerability).count() == 0
    assert db.query(SecurityConnectorRun).one().status == "failed"
    assert db.query(SecurityConnector).one().status == "failed"
    assert db.query(AuditEvent).filter(AuditEvent.action == "security_import_failed").one().outcome == "failure"


def test_cve_duplicate_json_keys_are_rejected(cve_db):
    db = cve_db
    payload = b'[{"canonical_id": "CVE-2026-1234", "canonical_id": "CVE-2026-9999"}]'

    result = import_cve(db, payload)

    assert result.status == "failed"
    assert "not valid JSON" in result.error
    assert db.query(SecurityVulnerability).count() == 0


def test_cve_row_failure_is_partial_and_value_free(cve_db):
    db = cve_db
    bad = cve(canonical_id="CVE-2026-9999", cvss_score=11.0, title=CANARY)
    good = cve(canonical_id="CVE-2026-1234")

    result = import_cve(db, [bad, good])

    assert result.status == "partial"
    assert result.records_seen == 2
    assert result.records_created == 1
    assert result.records_failed == 1
    assert "vulnerability 1: cvss_score" in result.errors[0]
    assert CANARY not in result.error
    assert db.query(SecurityVulnerability).count() == 1
    assert db.query(SecurityVulnerability).one().canonical_id == "CVE-2026-1234"


def test_invalid_nested_metadata_fails_only_its_cve_row(cve_db):
    db = cve_db
    bad = cve(canonical_id="CVE-2026-9999", patches=[{"patch_id": ""}])
    good = cve(canonical_id="CVE-2026-1234")

    result = import_cve(db, [bad, good])

    assert result.status == "partial"
    assert result.records_created == 1
    assert result.records_failed == 1
    assert "vulnerability 1: patches[1].patch_id" in result.errors[0]
    assert db.query(SecurityPatch).count() == 0
    assert db.query(SecurityVulnerability).one().canonical_id == "CVE-2026-1234"


def test_cve_snapshot_object_links_top_level_metadata_by_reference(cve_db):
    db = cve_db
    snapshot = {
        "vulnerabilities": [
            cve(canonical_id="CVE-2026-1234", patch_ids=["KB-2026-045"], advisory_ids=["SA-2026-001"]),
        ],
        "patches": [patch()],
        "advisories": [advisory()],
    }

    result = import_cve(db, snapshot, request_id="req-cve-object")

    assert result.status == "completed"
    assert result.records_seen == 3
    assert result.records_created == 3
    assert result.records_failed == 0
    vulnerability = db.query(SecurityVulnerability).one()
    patch_row = db.query(SecurityPatch).one()
    advisory_row = db.query(SecurityAdvisory).one()
    assert patch_row.vulnerability_id == vulnerability.id
    assert db.query(SecurityVulnerabilityPatch).one().patch_id == patch_row.id
    assert db.query(SecurityVulnerabilityAdvisory).one().advisory_id == advisory_row.id
    source_types = {source.record_type for source in db.query(SecuritySourceRecord)}
    assert source_types == {"vulnerability", "patch", "advisory"}
    assert db.query(SecurityVulnerabilitySource).count() == 1


def test_patch_reference_creates_stub_that_a_later_snapshot_enriches(cve_db):
    db = cve_db
    first = import_cve(db, [cve(patch_id="KB-2026-045", modified_at=None)])

    assert first.status == "completed"
    stub = db.query(SecurityPatch).one()
    assert (stub.vendor, stub.patch_id, stub.version) == ("", "KB-2026-045", "")
    assert db.query(SecurityVulnerabilityPatch).count() == 1

    second = import_cve(
        db,
        {
            "vulnerabilities": [cve(patch_id="KB-2026-045", modified_at=None)],
            "patches": [patch()],
        },
        now="2026-11-03T00:00:00Z",
    )

    assert second.status == "completed"
    assert db.query(SecurityPatch).count() == 1
    enriched = db.query(SecurityPatch).one()
    assert (enriched.vendor, enriched.patch_id, enriched.version) == ("Orbit", "KB-2026-045", "4.2.1")
    assert db.query(SecurityVulnerabilityPatch).count() == 1


def test_patch_array_enriches_existing_stubs(cve_db):
    db = cve_db
    import_cve(db, [cve(patch_id="KB-2026-045", modified_at=None)])
    assert db.query(SecurityPatch).one().vendor == ""

    result = import_cve(db, [patch()], now="2026-11-03T00:00:00Z")

    assert result.status == "completed"
    assert result.records_seen == 1
    assert result.records_created == 0
    assert result.records_updated == 1
    enriched = db.query(SecurityPatch).one()
    assert (enriched.vendor, enriched.patch_id, enriched.version) == ("Orbit", "KB-2026-045", "4.2.1")
    assert enriched.title == "Orbit API Framework 4.2.1"
    assert db.query(SecurityVulnerabilityPatch).count() == 1


def test_advisory_array_imports_metadata_without_a_vulnerability(cve_db):
    db = cve_db
    result = import_cve(db, [advisory()])

    assert result.status == "completed"
    assert result.records_seen == 1
    assert result.records_created == 1
    assert db.query(SecurityVulnerability).count() == 0
    assert db.query(SecurityAdvisory).one().advisory_id == "SA-2026-001"


def test_older_cve_snapshot_does_not_overwrite_newer_metadata(cve_db):
    db = cve_db
    import_cve(db, [cve(title="Newer title", modified_at="2026-06-01T00:00:00Z")])

    result = import_cve(
        db,
        [cve(title="Older title", modified_at="2026-05-01T00:00:00Z")],
        now="2026-11-03T00:00:00Z",
    )

    assert result.status == "completed"
    assert result.records_updated == 1
    assert db.query(SecurityVulnerability).one().title == "Newer title"
    assert db.query(SecurityVulnerabilitySource).count() == 2
    assert db.query(SecuritySourceRecord).count() == 2


def test_cve_import_run_history_and_audit(cve_db):
    db = cve_db
    result = import_cve(db, [cve()], request_id="req-cve-history")

    history = list_import_runs(db, connector_name="cve-source")
    assert len(history.runs) == 1
    summary = history.runs[0]
    assert summary.run_id == result.run_id
    assert summary.connector_name == "cve-source"
    assert summary.status == "completed"
    assert summary.records_seen == 1
    assert get_import_run(db, result.run_id) == summary
    assert get_import_run(db, result.run_id + 999) is None

    events = db.query(AuditEvent).order_by(AuditEvent.id).all()
    assert [event.action for event in events] == [
        "security_connector_created", "security_import_started", "security_import_completed",
    ]
    assert [event.outcome for event in events] == ["success", "success", "success"]
    assert {event.request_id for event in events} == {"req-cve-history"}


def test_cve_import_rejects_a_scanner_connector_before_creating_a_run(cve_db):
    db = cve_db
    db.add(SecurityConnector(name="scanner-a", kind="scanner_csv"))
    db.commit()

    with pytest.raises(SecurityImportConfigError):
        import_cve(db, [cve()], connector_name="scanner-a")

    assert db.query(SecurityConnectorRun).count() == 0
    assert db.query(SecurityVulnerability).count() == 0


def test_cve_metadata_normalization_canonicalizes_ids_and_dates():
    parsed_advisory = normalize_advisory({
        "advisory_id": "sa-2026-001",
        "vendor": "Orbit",
        "url": "HTTPS://Example.INVALID:443/path#fragment",
    })
    assert parsed_advisory.advisory_id == "SA-2026-001"
    assert parsed_advisory.url == "https://example.invalid/path"

    parsed_patch = normalize_patch({
        "patch_id": "kb-2026-045",
        "version": "4.2.1",
        "release_date": "2026-03-01",
    })
    assert parsed_patch.patch_id == "KB-2026-045"
    assert parsed_patch.release_date == date(2026, 3, 1)

    record = normalize_cve_record(cve(patch_id="kb-2026-045", advisory_ids=["sa-2026-001"]))
    assert record.patch_refs == ("KB-2026-045",)
    assert record.advisory_refs == ("SA-2026-001",)

    with pytest.raises(SecurityValidationError):
        normalize_patch({"patch_id": "bad id"})
    with pytest.raises(SecurityValidationError):
        normalize_advisory({"advisory_id": ""})
