"""SA1-9: HTTP security endpoints, ask integration, error model and advisory document links.

The API is an interface over the already-tested query layer, so these tests pin the contract edges:

  * readable-only lists and counts, with hidden records indistinguishable from absent ones;
  * the documented status codes (401, 403, 404, 409, 422) and bounded detail messages;
  * ask mode/limit routing, withheld reasons and audit targets that never contain question or answer text;
  * advisory link/unlink validation and administrator-only access.
"""
import csv
import io
import json
import os
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

os.environ["CYBERSHADOW_DATABASE_URL"] = "sqlite:///:memory:"
os.environ["CYBERSHADOW_EMBEDDING_PROVIDER"] = "deterministic"

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app import db as db_module
from app import main as main_module
from app.config import get_settings
from app.db import get_db
from app.embeddings import DeterministicEmbeddingProvider
from app.ingestion import index_upload
from app.migrations import apply_migrations
from app.models import (
    AuditEvent,
    Folder,
    FolderACL,
    SecurityAdvisory,
    SecurityAnswerTrace,
    SecurityAsset,
    SecurityAssetIdentifier,
    SecurityConnector,
    SecurityConnectorRun,
    SecurityFeedback,
    SecurityFinding,
    SecurityFindingEvent,
    SecurityFindingObservation,
    SecurityPatch,
    SecurityRemediationTask,
    SecurityRiskScore,
    SecurityVulnerability,
    SecurityVulnerabilityPatch,
    User,
)
from app.security import hash_password, token_for
from app.services import security_queries as queries
from app.services.security_feedback import ACTION_FEEDBACK, ACTION_FEEDBACK_REVIEW
from app.services.security_triage import ACTION_REOPEN, ACTION_TRIAGE

NOW = datetime.now(timezone.utc).replace(tzinfo=None)
FRESH = NOW - timedelta(days=2)
STALE = NOW - timedelta(days=42)
CANARY_FINDING = "CANARY-FINDING-EVIDENCE"
CANARY_REMEDIATION = "CANARY-REMEDIATION-RECOMMENDATION"
CANARY_COMMENT = "CANARY-FINDING-EVENT-COMMENT"


class FakeProvider:
    name = "fake"
    model = "security-test"

    def __init__(self, answer: str):
        self.answer = answer
        self.calls: list[list[dict[str, str]]] = []

    def generate(self, messages):
        self.calls.append(messages)
        return self.answer


@pytest.fixture()
def env(monkeypatch):
    get_settings.cache_clear()
    engine = create_engine(
        "sqlite:///:memory:", connect_args={"check_same_thread": False}, poolclass=StaticPool,
    )
    apply_migrations(engine)
    db = sessionmaker(bind=engine, autoflush=False, autocommit=False)()
    provider = DeterministicEmbeddingProvider()

    def user(name: str, role: str = "employee") -> User:
        row = User(username=name, password_hash=hash_password("password-123456"), role=role)
        db.add(row)
        db.flush()
        return row

    def folder(name: str, parent: Folder | None = None) -> Folder:
        row = Folder(name=name, parent_id=parent.id if parent else None)
        db.add(row)
        db.flush()
        return row

    root = folder("Security")
    payments = folder("Payments", root)
    restricted = folder("Restricted", root)
    admin = user("root", "admin")
    manager = user("manager", "manager")
    employee = user("employee")
    outsider = user("outsider")
    db.add_all([
        FolderACL(folder_id=payments.id, user_id=employee.id, access_level="viewer", effect="allow"),
        FolderACL(folder_id=payments.id, user_id=manager.id, access_level="manager", effect="allow"),
    ])
    db.commit()

    connector = SecurityConnector(name="scanner-a", kind="scanner_csv")
    db.add(connector)
    db.flush()
    run = SecurityConnectorRun(
        connector_id=connector.id,
        started_at=NOW - timedelta(minutes=5),
        finished_at=NOW,
        status="completed",
        complete_snapshot=True,
        records_seen=5,
        records_created=5,
    )
    db.add(run)
    db.flush()

    assets: dict[str, SecurityAsset] = {}
    for name, parent, environment, criticality, kind in (
        ("pay1", payments, "prod", "high", "server"),
        ("pay2", payments, "staging", "critical", "server"),
        ("res1", restricted, "prod", "critical", "server"),
        ("orphan", None, "unknown", "low", "unknown"),
    ):
        row = SecurityAsset(
            asset_key=name, name=name, kind=kind, folder_id=parent.id if parent else None,
            environment=environment, criticality=criticality, first_seen=NOW, last_seen=NOW,
        )
        db.add(row)
        db.flush()
        db.add(SecurityAssetIdentifier(
            asset_id=row.id, kind="hostname", value=f"{name}.example.invalid",
            normalized_value=f"{name}.example.invalid", first_seen=NOW, last_seen=NOW,
        ))
        assets[name] = row

    vuln_a = SecurityVulnerability(
        canonical_id="CVE-2026-91001", title="Deserialization flaw", description="Public CVE text.",
        severity="critical", cvss_score=9.8, epss_score=0.31, kev=True,
        published_at=datetime(2026, 2, 10), status="active",
    )
    vuln_b = SecurityVulnerability(
        canonical_id="CVE-2026-91002", title="Path traversal", severity="high",
        cvss_score=7.5, published_at=datetime(2026, 3, 4), status="active",
    )
    db.add_all([vuln_a, vuln_b])
    db.flush()
    patch_row = SecurityPatch(
        vulnerability_id=vuln_a.id, vendor="Orbit", patch_id="ORB-KB-2026-101",
        title="Orbit API Framework 4.2.1", version="4.2.1", release_date=datetime(2026, 2, 12).date(),
    )
    db.add(patch_row)
    db.flush()
    db.add(SecurityVulnerabilityPatch(vulnerability_id=vuln_a.id, patch_id=patch_row.id))
    db.flush()

    advisory_doc = index_upload(
        db, "orbit-advisory.md", "text/markdown",
        b"Orbit advisory ORB-SA-2026-101: apply vendor patch ORB-KB-2026-101.",
        "Security", ["employee", "manager", "admin"], provider,
        security_kind="advisory", actor=admin,
    )[0]
    playbook_doc = index_upload(
        db, "patch-playbook.md", "text/markdown",
        b"Patch playbook: stage the vendor update, verify the service, then close the finding.",
        "Security", ["employee", "manager", "admin"], provider,
        security_kind="playbook", actor=admin,
    )[0]
    general_doc = index_upload(
        db, "general-policy.md", "text/markdown", b"General company patch policy.",
        "Security", ["employee", "manager", "admin"], provider, actor=admin,
    )[0]
    restricted_doc = index_upload(
        db, "hsm-playbook.md", "text/markdown", b"Restricted HSM rotation playbook.",
        "Security", ["admin"], provider, security_kind="runbook", actor=admin,
    )[0]
    free_advisory_doc = index_upload(
        db, "orbit-advisory-102.md", "text/markdown",
        b"Orbit advisory ORB-SA-2026-102: a second advisory document.",
        "Security", ["employee", "manager", "admin"], provider,
        security_kind="advisory", actor=admin,
    )[0]

    advisory = SecurityAdvisory(
        document_id=advisory_doc.id, vendor="Orbit", advisory_id="ORB-SA-2026-101",
        title="Orbit advisory", severity="critical", published_at=datetime(2026, 2, 11),
    )
    unlinked_advisory = SecurityAdvisory(
        vendor="Orbit", advisory_id="ORB-SA-2026-102", title="Unlinked advisory", severity="high",
    )
    db.add_all([advisory, unlinked_advisory])
    db.flush()

    findings: dict[str, SecurityFinding] = {}
    for external_id, asset_name, vulnerability, status, last_seen, severity in (
        ("F-2001", "pay1", vuln_a, "open", FRESH, "critical"),
        ("F-2002", "res1", vuln_a, "open", FRESH, "critical"),
        ("F-2003", "pay2", vuln_b, "closed", FRESH, "medium"),
        ("F-2004", "orphan", vuln_b, "open", FRESH, "low"),
        ("F-2005", "pay1", vuln_b, "open", STALE, "high"),
    ):
        finding = SecurityFinding(
            asset_id=assets[asset_name].id, vulnerability_id=vulnerability.id,
            connector_id=connector.id, external_id=external_id, title=f"Finding {external_id}",
            scanner_severity=severity, status=status, first_seen=NOW - timedelta(days=60),
            last_seen=last_seen,
        )
        db.add(finding)
        db.flush()
        findings[external_id] = finding
        db.add(SecurityFindingObservation(
            finding_id=finding.id,
            connector_run_id=run.id,
            observed_at=NOW - timedelta(minutes=1),
            scanner_severity=severity,
            status_at_observation=status,
        ))
    db.flush()

    findings["F-2001"].description = f"{CANARY_FINDING} description"
    findings["F-2001"].evidence = f"{CANARY_FINDING} evidence"
    db.add(SecurityRiskScore(
        finding_id=findings["F-2001"].id, score=77.7, band="high",
        factors_json='{"cvss": 9.8, "kev": true}', algorithm_version="risk-v1",
    ))
    task = SecurityRemediationTask(
        finding_id=findings["F-2001"].id, status="proposed", recommendation_hash="abc",
    )
    db.add(task)
    db.flush()
    task.recommendation = CANARY_REMEDIATION
    event = SecurityFindingEvent(
        finding_id=findings["F-2001"].id, event="created", to_status="open", actor_id=None,
    )
    db.add(event)
    db.flush()
    event.comment = CANARY_COMMENT
    db.commit()

    tokens = {
        "admin": token_for(admin),
        "manager": token_for(manager),
        "employee": token_for(employee),
        "outsider": token_for(outsider),
    }
    ids = SimpleNamespace(
        assets={name: row.id for name, row in assets.items()},
        findings={name: row.id for name, row in findings.items()},
        users={"admin": admin.id, "manager": manager.id, "employee": employee.id, "outsider": outsider.id},
        vulnerabilities={"a": vuln_a.id, "b": vuln_b.id},
        runs={"scanner": run.id},
        advisory=advisory.id,
        unlinked_advisory=unlinked_advisory.id,
        documents={
            "advisory": advisory_doc.id,
            "playbook": playbook_doc.id,
            "general": general_doc.id,
            "restricted": restricted_doc.id,
            "free_advisory": free_advisory_doc.id,
        },
    )
    db.close()

    def override_db():
        session = sessionmaker(bind=engine, autoflush=False, autocommit=False)()
        try:
            yield session
        finally:
            session.close()

    monkeypatch.setattr(main_module, "engine", engine)
    monkeypatch.setattr(db_module, "SessionLocal", sessionmaker(bind=engine, autoflush=False, autocommit=False))
    main_module.app.dependency_overrides[get_db] = override_db
    main_module.rate_windows.clear()
    try:
        with TestClient(main_module.app) as client:
            yield SimpleNamespace(client=client, tokens=tokens, ids=ids, engine=engine)
    finally:
        main_module.app.dependency_overrides.clear()
        main_module.rate_windows.clear()
        engine.dispose()


def _headers(env, who: str = "employee") -> dict[str, str]:
    return {"Authorization": f"Bearer {env.tokens[who]}"}


def _get(env, path: str, who: str = "employee", **params):
    return env.client.get(f"/api/v1/security{path}", headers=_headers(env, who), params=params)


# --- read endpoints and authorization --------------------------------------------------------------------------

def test_assets_are_paged_readable_only_and_never_name_restricted_rows(env):
    response = _get(env, "/assets")
    assert response.status_code == 200
    body = response.json()
    assert {row["name"] for row in body["assets"]} == {"pay1", "pay2"}
    assert body["total_visible"] == 2 and body["next_offset"] is None and body["scope"] == "readable"

    first = _get(env, "/assets", limit=1).json()
    assert first["total_visible"] == 2 and len(first["assets"]) == 1 and first["next_offset"] == 1
    second = _get(env, "/assets", limit=1, offset=first["next_offset"]).json()
    assert {first["assets"][0]["id"], second["assets"][0]["id"]} == set(env.ids.assets.values()) - {
        env.ids.assets["res1"], env.ids.assets["orphan"],
    }

    assert _get(env, "/assets", who="outsider").json()["total_visible"] == 0
    assert _get(env, "/assets", who="admin").json()["total_visible"] == 4
    assert _get(env, "/assets", query="pay").json()["total_visible"] == 2
    assert _get(env, "/assets", environment="prod").json()["total_visible"] == 1
    assert _get(env, "/assets", criticality="critical").json()["total_visible"] == 1
    rendered = response.text
    assert "res1" not in rendered and "orphan" not in rendered

    assert _get(env, "/assets", limit=101).status_code == 422
    assert _get(env, "/assets", kind="not-a-kind").status_code == 422


def test_asset_detail_hides_restricted_and_absent_identically(env):
    hidden = _get(env, f"/assets/{env.ids.assets['res1']}")
    absent = _get(env, "/assets/999999")
    assert hidden.status_code == absent.status_code == 404
    assert hidden.json()["detail"] == absent.json()["detail"] == "Asset not found or not readable"
    assert "res1" not in hidden.text

    detail = _get(env, f"/assets/{env.ids.assets['pay1']}", who="admin")
    assert detail.status_code == 200
    body = detail.json()
    assert body["asset"]["name"] == "pay1"
    assert body["identifiers"][0]["value"] == "pay1.example.invalid"
    assert {row["external_id"] for row in body["recent_findings"]} == {"F-2001", "F-2005"}
    assert body["readable_findings_count"] == 2 and body["active_findings_count"] == 2
    assert body["active_risk_bands"] == {
        "critical": 0, "high": 1, "medium": 0, "low": 0, "unscored": 1,
    }
    assert body["highest_active_risk"] == {"score": 77.7, "band": "high"}
    assert CANARY_FINDING not in detail.text

    closed = _get(env, f"/assets/{env.ids.assets['pay2']}", who="admin").json()
    assert closed["active_findings_count"] == 0 and closed["highest_active_risk"] is None
    assert closed["active_risk_bands"] == {
        "critical": 0, "high": 0, "medium": 0, "low": 0, "unscored": 0,
    }


def test_findings_list_filters_by_readable_asset_cve_status_and_severity(env):
    body = _get(env, "/findings", limit=100).json()
    assert {row["external_id"] for row in body["findings"]} == {"F-2001", "F-2003", "F-2005"}
    assert body["total_visible"] == 3

    assert {row["external_id"] for row in _get(env, "/findings", severity="critical").json()["findings"]} == {"F-2001"}
    assert {row["external_id"] for row in _get(env, "/findings", status="closed").json()["findings"]} == {"F-2003"}
    assert {row["external_id"] for row in _get(
        env, "/findings", vulnerability_id=env.ids.vulnerabilities["b"],
    ).json()["findings"]} == {"F-2003", "F-2005"}
    assert _get(env, "/findings", asset_id=env.ids.assets["res1"]).json()["findings"] == []
    assert _get(env, "/findings", vulnerability_id=999999).json()["findings"] == []
    assert _get(env, "/findings", status="deleted").status_code == 422
    assert _get(env, "/findings", severity="urgent").status_code == 422
    assert "res1" not in _get(env, "/findings").text


def test_finding_detail_returns_risk_and_history_but_never_encrypted_text(env):
    response = _get(env, "/findings/F-2001")
    assert response.status_code == 200
    body = response.json()
    assert body["found"] is True and body["external_id"] == "F-2001"
    assert body["risk"]["score"] == 77.7 and body["risk"]["band"] == "high"
    assert body["asset"]["name"] == "pay1"
    assert body["vulnerability"]["canonical_id"] == "CVE-2026-91001"
    assert body["remediation_tasks"][0]["status"] == "proposed"
    assert body["history"][0]["from_status"] is None and body["history"][0]["to_status"] == "open"
    assert CANARY_FINDING not in response.text
    assert CANARY_REMEDIATION not in response.text
    assert CANARY_COMMENT not in response.text

    by_pk = _get(env, f"/findings/{env.ids.findings['F-2001']}")
    assert by_pk.status_code == 200 and by_pk.json()["external_id"] == "F-2001"

    hidden = _get(env, "/findings/F-2002")
    absent = _get(env, "/findings/F-9999")
    assert hidden.status_code == absent.status_code == 404
    assert hidden.json()["detail"] == absent.json()["detail"] == "Finding not found or not readable"


def test_vulnerabilities_are_public_but_affected_counts_are_readable_only(env):
    listed = _get(env, "/vulnerabilities", who="outsider").json()
    assert {row["canonical_id"] for row in listed["vulnerabilities"]} == {"CVE-2026-91001", "CVE-2026-91002"}
    assert listed["total_visible"] == 2
    assert {row["canonical_id"] for row in _get(env, "/vulnerabilities", kev="true").json()["vulnerabilities"]} == {
        "CVE-2026-91001",
    }
    assert {row["canonical_id"] for row in _get(env, "/vulnerabilities", severity="high").json()["vulnerabilities"]} == {
        "CVE-2026-91002",
    }
    assert _get(env, "/vulnerabilities", severity="urgent").status_code == 422
    assert _get(env, "/vulnerabilities", kev="maybe").status_code == 422

    detail = _get(env, f"/vulnerabilities/{env.ids.vulnerabilities['a']}").json()
    assert detail["found"] is True
    assert detail["affected_asset_count"] == 1 and detail["affected_assets_complete"] is False
    assert [row["name"] for row in detail["affected_assets"]] == ["pay1"]
    assert detail["affected_assets"][0]["active_findings"] == 1
    assert detail["affected_assets"][0]["highest_risk"] == {"score": 77.7, "band": "high"}
    assert detail["affected_assets_truncated"] is False
    assert {row["patch_id"] for row in detail["patches"]} == {"ORB-KB-2026-101"}
    hidden_only = _get(env, f"/vulnerabilities/{env.ids.vulnerabilities['b']}").json()
    assert hidden_only["affected_asset_count"] == 0 and hidden_only["affected_assets"] == []
    assert hidden_only["affected_assets_complete"] is False
    admin = _get(env, f"/vulnerabilities/CVE-2026-91001", who="admin").json()
    assert admin["affected_asset_count"] == 2 and admin["affected_assets_complete"] is True
    assert [row["name"] for row in admin["affected_assets"]] == ["pay1", "res1"]
    assert admin["affected_assets"][1]["highest_risk"] is None
    admin_unscored = _get(env, f"/vulnerabilities/{env.ids.vulnerabilities['b']}", who="admin").json()
    assert [row["name"] for row in admin_unscored["affected_assets"]] == ["orphan"]
    assert _get(env, "/vulnerabilities/CVE-2026-99999").status_code == 404
    assert _get(env, "/vulnerabilities/999999").status_code == 404


def test_related_lists_are_capped_and_cve_assets_stay_score_ordered(env, monkeypatch):
    pay1 = env.ids.assets["pay1"]
    assert [row["name"] for row in _get(
        env, "/vulnerabilities/CVE-2026-91001", who="admin",
    ).json()["affected_assets"]] == ["pay1", "res1"]

    monkeypatch.setattr(queries, "MAX_RELATED", 1)
    asset = _get(env, f"/assets/{pay1}", who="admin").json()
    assert asset["readable_findings_count"] == 2
    assert [row["external_id"] for row in asset["recent_findings"]] == ["F-2001"]

    cve = _get(env, "/vulnerabilities/CVE-2026-91001", who="admin").json()
    assert cve["affected_asset_count"] == 2
    assert [row["name"] for row in cve["affected_assets"]] == ["pay1"]
    assert cve["affected_assets_truncated"] is True


def test_scans_count_only_readable_observations_and_summarize(env):
    listing = _get(env, "/scans")
    assert listing.status_code == 200
    body = listing.json()
    assert body["total_visible"] == 1 and body["scope"] == "readable"
    scan = body["scans"][0]
    assert scan["id"] == env.ids.runs["scanner"]
    assert scan["status"] == "completed" and scan["scan_complete"] is True
    assert scan["observed_findings"] == 3 and scan["observed_assets"] == 2
    assert scan["observations_available"] is True and scan["restricted_findings_excluded"] is True
    assert "records_seen" not in scan and "error" not in scan
    assert "res1" not in listing.text and "orphan" not in listing.text

    admin_scan = _get(env, "/scans", who="admin").json()["scans"][0]
    assert admin_scan["observed_findings"] == 5 and admin_scan["observed_assets"] == 4
    assert admin_scan["restricted_findings_excluded"] is False

    summary = _get(env, f"/scans/{scan['id']}/summary")
    assert summary.status_code == 200
    payload = summary.json()
    assert payload["scan"]["id"] == scan["id"]
    assert payload["counts"]["findings"] == 3
    assert payload["counts"]["assets"] == 2
    assert payload["counts"]["active_findings"] == 2
    assert payload["counts"]["stale_active_findings"] == 1
    assert payload["counts"]["by_status"] == {"open": 2, "closed": 1}
    assert payload["risk"]["band_counts"] == {
        "critical": 0, "high": 1, "medium": 0, "low": 0, "unscored": 1,
    }
    assert payload["risk"]["scored"] == 1 and payload["risk"]["unscored"] == 1
    assert [row["external_id"] for row in payload["top_findings"]] == ["F-2001", "F-2005"]
    assert [row["name"] for row in payload["top_assets"]] == ["pay1"]
    assert payload["completeness"]["complete"] is False
    assert payload["completeness"]["scan_complete"] is True
    assert payload["next_steps"]
    assert "res1" not in summary.text and "orphan" not in summary.text
    assert _get(env, "/scans/999999/summary").status_code == 404

    admin_summary = _get(env, f"/scans/{scan['id']}/summary", who="admin").json()
    assert admin_summary["counts"]["findings"] == 5
    assert admin_summary["counts"]["active_findings"] == 4
    assert admin_summary["completeness"]["complete"] is True
    assert {row["name"] for row in admin_summary["top_assets"]} == {"pay1", "res1", "orphan"}


def test_scans_flag_partial_runs_and_exclude_dry_runs(env):
    session = sessionmaker(bind=env.engine, autoflush=False, autocommit=False)()
    try:
        connector_id = session.query(SecurityConnector.id).scalar()
        session.add(SecurityConnectorRun(
            connector_id=connector_id,
            started_at=NOW + timedelta(minutes=1),
            finished_at=NOW + timedelta(minutes=2),
            status="partial",
            complete_snapshot=False,
        ))
        session.add(SecurityConnectorRun(
            connector_id=connector_id,
            started_at=NOW + timedelta(minutes=3),
            finished_at=NOW + timedelta(minutes=4),
            status="completed",
            dry_run=True,
        ))
        session.commit()
    finally:
        session.close()

    first = _get(env, "/scans", limit=1).json()
    assert first["total_visible"] == 2 and len(first["scans"]) == 1 and first["next_offset"] == 1
    second = _get(env, "/scans", limit=1, offset=first["next_offset"]).json()
    rows = first["scans"] + second["scans"]
    assert {row["status"] for row in rows} == {"completed", "partial"}
    partial = next(row for row in rows if row["status"] == "partial")
    assert partial["scan_complete"] is False and partial["observations_available"] is False

    summary = _get(env, f"/scans/{partial['id']}/summary").json()
    assert summary["counts"]["findings"] == 0
    assert summary["completeness"]["scan_complete"] is False
    assert summary["completeness"]["observations_available"] is False
    assert "no stored observations" in summary["next_steps"][0]


def test_status_is_readable_and_admin_status_is_admin_only(env):
    status = _get(env, "/status").json()
    assert status["scope"] == "readable"
    assert status["assets"] == 2
    assert status["documents"] == 3
    assert status["findings"] == {"open": 2, "closed": 1}
    assert status["findings_total"] == 3 and status["stale_active_findings"] == 1
    assert status["latest_import_at"] is not None

    outsider = _get(env, "/status", who="outsider").json()
    assert outsider["assets"] == 0 and outsider["findings_total"] == 0
    # The shared security documents are readable by the employee role; the admin-only runbook is not.
    assert outsider["documents"] == 3
    assert _get(env, "/status", who="admin").json()["documents"] == 4

    denied = _get(env, "/admin/status", who="manager")
    assert denied.status_code == 403
    assert _get(env, "/admin/status", who="employee").status_code == 403

    admin = _get(env, "/admin/status", who="admin")
    assert admin.status_code == 200
    body = admin.json()
    assert body["scope"] == "global" and body["assets"] == 4 and body["connectors"][0]["name"] == "scanner-a"
    assert body["recent_runs"][0]["status"] == "completed"
    assert "config_json" not in admin.text and "secret_ref" not in admin.text


def test_every_security_endpoint_requires_authentication(env):
    for path in ("/assets", "/findings", "/vulnerabilities", "/scans", "/status", "/admin/status"):
        assert env.client.get(f"/api/v1/security{path}").status_code == 401
    assert env.client.get("/api/v1/security/scans/1/summary").status_code == 401
    assert env.client.post("/api/v1/security/ask", json={"question": "hello"}).status_code == 401


# --- ask -------------------------------------------------------------------------------------------------------

def test_ask_rejects_summary_and_invalid_modes_limits_questions(env, monkeypatch):
    monkeypatch.setattr("app.security_api.llm_for", lambda db, user: FakeProvider("unused"))
    headers = _headers(env)
    assert env.client.post(
        "/api/v1/security/ask", headers=headers,
        json={"question": "Summarize the latest scan", "mode": "summary"},
    ).status_code == 422
    assert env.client.post(
        "/api/v1/security/ask", headers=headers, json={"question": " ", "mode": "auto"},
    ).status_code == 422
    assert env.client.post(
        "/api/v1/security/ask", headers=headers, json={"question": "x", "mode": "other"},
    ).status_code == 422
    assert env.client.post(
        "/api/v1/security/ask", headers=headers, json={"question": "x", "limit": 0},
    ).status_code == 422
    assert env.client.post(
        "/api/v1/security/ask", headers=headers, json={"question": "x", "limit": 26},
    ).status_code == 422


def test_ask_summarizes_a_scan_with_a_server_citation(env, monkeypatch):
    provider = FakeProvider("The scan observed readable findings on two assets, with one finding in the high band.")
    monkeypatch.setattr("app.security_api.llm_for", lambda db, user: provider)
    response = env.client.post(
        "/api/v1/security/ask", headers=_headers(env),
        json={
            "question": "Summarize this scan",
            "mode": "summary",
            "scan_id": env.ids.runs["scanner"],
        },
    )
    assert response.status_code == 200
    body = response.json()
    assert body["withheld_reason"] is None and body["intent"] == "summary"
    assert [row["kind"] for row in body["citations"]].count("scan") == 1
    assert body["structured"]["scans"][0]["id"] == env.ids.runs["scanner"]
    assert body["structured"]["scans"][0]["counts"]["findings"] == 3
    assert body["tool_calls"] == [
        {"tool": "get_scan_summary", "ok": True, "summary": "3 readable finding(s), 2 readable asset(s)"}
    ]
    assert "res1" not in response.text
    assert provider.calls == []  # the summary is composed from the card, not drafted by a model

    missing = env.client.post(
        "/api/v1/security/ask", headers=_headers(env),
        json={"question": "Summarize this scan", "mode": "summary", "scan_id": 999999},
    )
    assert missing.status_code == 200
    assert missing.json()["withheld_reason"] == "no_evidence"
    assert provider.calls == []  # the model is not asked to explain an absent scan


def test_ask_returns_server_citations_and_audits_without_question_or_answer_text(env, monkeypatch):
    provider = FakeProvider("CVE-2026-91001 affects readable production assets. Patch ORB-KB-2026-101 fixes it.")
    monkeypatch.setattr("app.security_api.llm_for", lambda db, user: provider)
    question = "Which production assets are affected by CVE-2026-91001, and what patch fixes it?"
    response = env.client.post(
        "/api/v1/security/ask", headers=_headers(env), json={"question": question, "mode": "auto", "limit": 10},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["withheld_reason"] is None and body["intent"] == "affected_assets"
    assert {row["kind"] for row in body["citations"]} >= {"vulnerability", "patch", "asset"}
    assert "res1" not in response.text and CANARY_FINDING not in response.text
    assert body["tool_calls"] and all(call["ok"] for call in body["tool_calls"])
    assert provider.calls, "the model must be asked only after authorized evidence was collected"

    with env.engine.connect() as connection:
        from sqlalchemy import text
        rows = connection.execute(text(
            "SELECT action, target, outcome FROM audit_events WHERE action LIKE 'security_%'"
        )).all()
    actions = {(action, outcome) for action, _target, outcome in rows}
    assert ("security_ask", "success") in actions
    assert ("security_tool_call", "success") in actions
    rendered = "\n".join(f"{action}|{target}|{outcome}" for action, target, outcome in rows)
    assert question not in rendered and body["answer"] not in rendered


def test_ask_withholds_an_unsupported_patch_and_records_the_reason(env, monkeypatch):
    provider = FakeProvider("Apply patch ORB-KB-9999-999 immediately.")
    monkeypatch.setattr("app.security_api.llm_for", lambda db, user: provider)
    response = env.client.post(
        "/api/v1/security/ask", headers=_headers(env),
        json={"question": "What findings are open on pay1?", "mode": "auto"},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["withheld_reason"] == "unsupported_fact"
    assert "ORB-KB-9999-999" not in body["answer"]
    assert body["citations"]
    with env.engine.connect() as connection:
        from sqlalchemy import text
        target = connection.execute(text(
            "SELECT target FROM audit_events WHERE action = 'security_answer_withheld' ORDER BY id DESC LIMIT 1"
        )).scalar_one()
    assert target == "unsupported_fact"


def test_ask_narrative_mode_searches_only_security_documents(env, monkeypatch):
    provider = FakeProvider("Stage the vendor update, verify the service, then close the finding.")
    monkeypatch.setattr("app.security_api.llm_for", lambda db, user: provider)
    response = env.client.post(
        "/api/v1/security/ask", headers=_headers(env),
        json={"question": "What does the patch playbook say?", "mode": "narrative", "limit": 4},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["intent"] == "narrative"
    assert [call["tool"] for call in body["tool_calls"]] == ["search_security_documents"]
    assert {row["kind"] for row in body["citations"]} == {"document"}
    assert all(row.get("document_id") in {
        env.ids.documents["advisory"], env.ids.documents["playbook"],
        env.ids.documents["free_advisory"],
    } for row in body["citations"])
    assert CANARY_FINDING not in response.text


def test_ask_lookup_mode_never_falls_back_to_narrative(env, monkeypatch):
    provider = FakeProvider("This should not be called.")
    monkeypatch.setattr("app.security_api.llm_for", lambda db, user: provider)
    response = env.client.post(
        "/api/v1/security/ask", headers=_headers(env),
        json={"question": "What does the patch playbook say?", "mode": "lookup"},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["withheld_reason"] == "no_evidence"
    assert body["tool_calls"] == [] and body["citations"] == []
    assert provider.calls == []


# --- feedback and answer traces (SA3-4/SA3-5) -----------------------------------------------------------------

FEEDBACK_QUESTION = "Which production assets are affected by CVE-2026-91001, and what patch fixes it?"
FEEDBACK_ANSWER = "CVE-2026-91001 affects readable production assets. Patch ORB-KB-2026-101 fixes it."
TRACE_CITATION_KEYS = {
    "kind", "id", "canonical_id", "patch_id", "advisory_id", "external_id", "document_id", "chunk_id",
}


def _ask_answer_id(env, monkeypatch) -> tuple[str, dict]:
    provider = FakeProvider(FEEDBACK_ANSWER)
    monkeypatch.setattr("app.security_api.llm_for", lambda db, user: provider)
    response = env.client.post(
        "/api/v1/security/ask", headers=_headers(env),
        json={"question": FEEDBACK_QUESTION, "mode": "auto", "limit": 10},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["answer_id"] and body["withheld_reason"] is None
    return body["answer_id"], body


def _feedback(env, answer_id: str, *, who: str = "employee", **fields):
    payload = {"answer_id": answer_id, "rating": "useful", **fields}
    return env.client.post("/api/v1/security/feedback", headers=_headers(env, who), json=payload)


def _audit_text(env, actions: tuple[str, ...] = (ACTION_FEEDBACK, ACTION_FEEDBACK_REVIEW)) -> str:
    session = sessionmaker(bind=env.engine, autoflush=False, autocommit=False)()
    try:
        rows = (
            session.query(AuditEvent.actor, AuditEvent.action, AuditEvent.target, AuditEvent.outcome)
            .filter(AuditEvent.action.in_(actions))
            .all()
        )
    finally:
        session.close()
    return "\n".join("|".join(str(value) for value in row) for row in rows)


def test_ask_persists_an_encrypted_trace_with_typed_identities_only(env, monkeypatch):
    answer_id, body = _ask_answer_id(env, monkeypatch)
    session = sessionmaker(bind=env.engine, autoflush=False, autocommit=False)()
    try:
        trace = session.get(SecurityAnswerTrace, answer_id)
        assert trace is not None
        assert trace.user_id == env.ids.users["employee"]
        assert trace.question == FEEDBACK_QUESTION
        assert trace.answer == body["answer"]
        assert timedelta(days=29) <= trace.expires_at - trace.created_at <= timedelta(days=31)

        citations = json.loads(trace.citations_json)
        assert citations and all(set(row) <= TRACE_CITATION_KEYS for row in citations)
        rendered = trace.citations_json
        assert "pay1" not in rendered and "Orbit" not in rendered and "ORB-SA" not in rendered
        tool_calls = json.loads(trace.tool_calls_json)
        assert tool_calls and all(set(row) <= {"tool", "ok", "summary"} for row in tool_calls)
        assert trace.model == "fake:security-test"
        assert trace.prompt_version == body["prompt_version"]
    finally:
        session.close()

    audit_text = _audit_text(env, ("security_ask", "security_tool_call", "security_answer_withheld"))
    assert answer_id in audit_text  # the ask audit row names the trace, not its content
    assert FEEDBACK_QUESTION not in audit_text and FEEDBACK_ANSWER not in audit_text


def test_feedback_requires_ownership_and_never_writes_content_to_audit(env, monkeypatch):
    answer_id, _ = _ask_answer_id(env, monkeypatch)
    for who, candidate in (
        ("outsider", answer_id),
        ("employee", "00000000-0000-0000-0000-000000000000"),
        ("employee", "z" * 36),
        ("employee", "not-a-uuid"),
    ):
        response = _feedback(env, candidate, who=who)
        assert response.status_code == 404, (who, candidate, response.text)

    canary = "CANARY-FEEDBACK-COMMENT"
    created = _feedback(env, answer_id, rating="incorrect", reason="wrong_fact", comment=canary)
    assert created.status_code == 200
    body = created.json()
    assert body["rating"] == "incorrect" and body["reason"] == "wrong_fact" and body["status"] == "new"
    assert "comment" not in body and canary not in created.text

    updated = _feedback(env, answer_id, rating="not_useful", reason="missing_source", comment="Updated comment")
    assert updated.status_code == 200
    assert updated.json()["id"] == body["id"], "a repeat before review updates the same row"

    session = sessionmaker(bind=env.engine, autoflush=False, autocommit=False)()
    try:
        row = session.get(SecurityFeedback, body["id"])
        assert row.rating == "not_useful" and row.reason == "missing_source"
        assert row.comment == "Updated comment"
    finally:
        session.close()

    for payload in (
        {"rating": "excellent"},
        {"rating": "useful", "reason": "unknown_reason"},
        {"rating": "useful", "comment": "x" * 2_001},
        {"rating": "useful", "comment": "bad\x00control"},
    ):
        assert _feedback(env, answer_id, **payload).status_code == 422, payload

    audit_text = _audit_text(env)
    assert answer_id not in audit_text
    assert canary not in audit_text and "Updated comment" not in audit_text


def test_feedback_summary_and_review_are_admin_only_and_review_is_terminal(env, monkeypatch):
    answer_id, _ = _ask_answer_id(env, monkeypatch)
    canary = "CANARY-REVIEW-COMMENT"
    created = _feedback(env, answer_id, rating="unsafe", reason="access_issue", comment=canary)
    assert created.status_code == 200
    feedback_id = created.json()["id"]

    assert _get(env, "/feedback/summary").status_code == 403
    assert _get(env, "/feedback/review").status_code == 403
    assert env.client.post(
        f"/api/v1/security/feedback/{feedback_id}/review", headers=_headers(env),
        json={"status": "resolved"},
    ).status_code == 403

    summary = _get(env, "/feedback/summary", who="admin")
    assert summary.status_code == 200
    body = summary.json()
    assert body["total"] == 1 and body["open"] == 1 and body["reviewed"] == 0
    assert body["by_rating"]["unsafe"] == 1 and body["by_reason"]["access_issue"] == 1
    assert body["by_status"]["new"] == 1
    assert canary not in summary.text

    queue = _get(env, "/feedback/review", who="admin")
    assert queue.status_code == 200
    page = queue.json()
    assert page["total_visible"] == 1 and page["has_more"] is False
    item = page["feedback"][0]
    assert item["id"] == feedback_id and item["comment"] == canary
    assert item["submitted_by"] == "employee" and item["review_note"] is None

    reviewing = env.client.post(
        f"/api/v1/security/feedback/{feedback_id}/review", headers=_headers(env, "admin"),
        json={"status": "reviewing", "note": "Looking into the access path."},
    )
    assert reviewing.status_code == 200 and reviewing.json()["status"] == "reviewing"
    resolved = env.client.post(
        f"/api/v1/security/feedback/{feedback_id}/review", headers=_headers(env, "admin"),
        json={"status": "resolved", "note": "Folder ACL confirmed; answer was correct."},
    )
    assert resolved.status_code == 200
    assert resolved.json()["reviewed_by"] == "root"
    assert _get(env, "/feedback/review", who="admin").json()["total_visible"] == 0

    reviewed_page = _get(env, "/feedback/review", who="admin", status="resolved")
    assert reviewed_page.json()["total_visible"] == 1
    assert reviewed_page.json()["feedback"][0]["review_note"] == "Folder ACL confirmed; answer was correct."

    assert env.client.post(
        f"/api/v1/security/feedback/{feedback_id}/review", headers=_headers(env, "admin"),
        json={"status": "resolved"},
    ).status_code == 409
    assert _feedback(env, answer_id, rating="useful").status_code == 409
    summary = _get(env, "/feedback/summary", who="admin").json()
    assert summary["open"] == 0 and summary["reviewed"] == 1 and summary["by_status"]["resolved"] == 1

    session = sessionmaker(bind=env.engine, autoflush=False, autocommit=False)()
    try:
        row = session.get(SecurityFeedback, feedback_id)
        assert row.reviewed_by == env.ids.users["admin"] and row.reviewed_at is not None
        assert row.review_note == "Folder ACL confirmed; answer was correct."
    finally:
        session.close()

    audit_text = _audit_text(env)
    assert "Looking into the access path." not in audit_text
    assert "Folder ACL confirmed; answer was correct." not in audit_text
    assert canary not in audit_text and f"feedback {feedback_id} resolved" in audit_text


def test_feedback_review_omitted_note_keeps_the_saved_note(env, monkeypatch):
    answer_id, _ = _ask_answer_id(env, monkeypatch)
    created = _feedback(env, answer_id, rating="incorrect", reason="wrong_fact")
    assert created.status_code == 200
    feedback_id = created.json()["id"]

    saved_note = "Patch id verified against the vendor bulletin."
    reviewing = env.client.post(
        f"/api/v1/security/feedback/{feedback_id}/review",
        headers=_headers(env, "admin"),
        json={"status": "reviewing", "note": saved_note},
    )
    assert reviewing.status_code == 200
    # Omitting `note` preserves the saved review note; only an explicit note/null changes it.
    resolved = env.client.post(
        f"/api/v1/security/feedback/{feedback_id}/review",
        headers=_headers(env, "admin"),
        json={"status": "resolved"},
    )
    assert resolved.status_code == 200 and resolved.json()["status"] == "resolved"
    row = _get(env, "/feedback/review", who="admin", status="resolved").json()["feedback"][0]
    assert row["id"] == feedback_id and row["review_note"] == saved_note

    cleared_answer, _ = _ask_answer_id(env, monkeypatch)
    second = _feedback(env, cleared_answer, rating="incorrect", reason="wrong_fact").json()["id"]
    assert env.client.post(
        f"/api/v1/security/feedback/{second}/review",
        headers=_headers(env, "admin"),
        json={"status": "reviewing", "note": saved_note},
    ).status_code == 200
    assert env.client.post(
        f"/api/v1/security/feedback/{second}/review",
        headers=_headers(env, "admin"),
        json={"status": "resolved", "note": None},
    ).status_code == 200
    rows = {item["id"]: item for item in _get(env, "/feedback/review", who="admin", status="resolved").json()["feedback"]}
    assert rows[second]["review_note"] is None


# --- advisory document links -----------------------------------------------------------------------------------

def test_advisory_document_link_is_admin_only_and_validates_the_document(env):
    link = {"document_id": env.ids.documents["free_advisory"]}
    assert env.client.post(
        f"/api/v1/security/advisories/{env.ids.unlinked_advisory}/document",
        headers=_headers(env), json=link,
    ).status_code == 403
    assert env.client.post(
        f"/api/v1/security/advisories/{env.ids.unlinked_advisory}/document",
        headers=_headers(env, "admin"), json={"document_id": env.ids.documents["general"]},
    ).status_code == 422
    assert env.client.post(
        f"/api/v1/security/advisories/{env.ids.unlinked_advisory}/document",
        headers=_headers(env, "admin"), json={"document_id": 999999},
    ).status_code == 404
    assert env.client.post(
        "/api/v1/security/advisories/999999/document",
        headers=_headers(env, "admin"), json=link,
    ).status_code == 404

    linked = env.client.post(
        f"/api/v1/security/advisories/{env.ids.unlinked_advisory}/document",
        headers=_headers(env, "admin"), json=link,
    )
    assert linked.status_code == 200
    assert linked.json()["document_id"] == env.ids.documents["free_advisory"]

    unlinked = env.client.delete(
        f"/api/v1/security/advisories/{env.ids.unlinked_advisory}/document",
        headers=_headers(env, "admin"),
    )
    assert unlinked.status_code == 200 and unlinked.json()["document_id"] is None
    assert env.client.delete(
        f"/api/v1/security/advisories/{env.ids.unlinked_advisory}/document",
        headers=_headers(env, "admin"),
    ).status_code == 409


def test_advisory_document_conflict_when_already_linked_elsewhere(env):
    # The seeded advisory already points at the advisory document; another advisory cannot steal it.
    response = env.client.post(
        f"/api/v1/security/advisories/{env.ids.unlinked_advisory}/document",
        headers=_headers(env, "admin"), json={"document_id": env.ids.documents["advisory"]},
    )
    # The seeded advisory owns this document, so this is a real conflict, not a duplicate link.
    assert response.status_code == 409


def test_query_layer_page_maximum_is_one_hundred():
    assert queries.MAX_PAGE == 100


# --- import endpoints -------------------------------------------------------------------------------------------

def _scanner_csv(**overrides) -> bytes:
    values = {
        "asset_key": "upload-1",
        "asset_name": "Uploaded Host",
        "asset_ip": "10.9.0.5",
        "finding_id": "F-9001",
        "cve_id": "CVE-2026-99001",
        "title": "Uploaded finding",
        "severity": "High",
        "last_seen": "2026-11-01T12:00:00Z",
        "evidence": "Imported evidence",
    }
    values.update(overrides)
    buffer = io.StringIO(newline="")
    writer = csv.DictWriter(buffer, fieldnames=list(values))
    writer.writeheader()
    writer.writerow(values)
    return buffer.getvalue().encode("utf-8")


def _post_import(env, path: str, payload: bytes, *, filename: str, content_type: str, who: str = "admin", **fields):
    return env.client.post(
        f"/api/v1/security{path}",
        headers=_headers(env, who),
        data={"connector_name": "scanner-upload", **fields},
        files={"file": (filename, payload, content_type)},
    )


def test_admin_scanner_import_reports_counts_and_history(env):
    response = _post_import(
        env, "/imports/scanner", _scanner_csv(), filename="scan.csv", content_type="text/csv",
        complete_snapshot="false", dry_run="false",
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["status"] == "completed" and body["dry_run"] is False
    assert body["records_seen"] == 1 and body["records_created"] == 1
    assert body["records_failed"] == 0 and body["errors"] == []
    run_id = body["run_id"]

    history = _get(env, "/imports", who="admin").json()
    assert history["runs"][0]["run_id"] == run_id
    assert history["runs"][0]["connector_name"] == "scanner-upload"
    detail = _get(env, f"/imports/{run_id}", who="admin")
    assert detail.status_code == 200 and detail.json()["run_id"] == run_id
    filtered = _get(env, "/imports", who="admin", connector_name="scanner-upload").json()
    assert [run["run_id"] for run in filtered["runs"]] == [run_id]

    assets = _get(env, "/assets", who="admin", limit=100).json()
    assert "Uploaded Host" in {row["name"] for row in assets["assets"]}


def test_admin_scanner_dry_run_leaves_domain_rows_unchanged(env):
    session = sessionmaker(bind=env.engine)()
    try:
        before = (session.query(SecurityAsset).count(), session.query(SecurityFinding).count())
    finally:
        session.close()

    response = _post_import(
        env, "/imports/scanner", _scanner_csv(), filename="scan.csv", content_type="text/csv",
        complete_snapshot="false", dry_run="true",
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["status"] == "completed" and body["dry_run"] is True
    assert body["records_created"] == 1

    session = sessionmaker(bind=env.engine)()
    try:
        assert (session.query(SecurityAsset).count(), session.query(SecurityFinding).count()) == before
        run = session.get(SecurityConnectorRun, body["run_id"])
        assert run is not None and run.dry_run is True
    finally:
        session.close()


def test_import_routes_are_admin_only_and_validate_fields(env, monkeypatch):
    payload = _scanner_csv()
    assert _post_import(
        env, "/imports/scanner", payload, filename="scan.csv", content_type="text/csv", who="employee",
        dry_run="true",
    ).status_code == 403
    assert _get(env, "/imports").status_code == 403
    assert _get(env, "/imports/1").status_code == 403

    bad_mapping = _post_import(
        env, "/imports/scanner", payload, filename="scan.csv", content_type="text/csv",
        connector_name="scanner-bad", mapping_json="[]", dry_run="true",
    )
    assert bad_mapping.status_code == 422 and "mapping_json" in bad_mapping.json()["detail"]
    unknown_mapping = _post_import(
        env, "/imports/scanner", payload, filename="scan.csv", content_type="text/csv",
        connector_name="scanner-bad", mapping_json='{"unknown": "column"}', dry_run="true",
    )
    assert unknown_mapping.status_code == 422 and "mapping" in unknown_mapping.json()["detail"]
    assert env.client.post(
        "/api/v1/security/imports/scanner",
        headers=_headers(env, "admin"),
        data={"dry_run": "true"},
        files={"file": ("scan.csv", payload, "text/csv")},
    ).status_code == 422

    monkeypatch.setenv("CYBERSHADOW_MAX_UPLOAD_BYTES", "1024")
    get_settings.cache_clear()
    try:
        too_large = _post_import(
            env, "/imports/scanner", b"x" * 2048, filename="scan.csv", content_type="text/csv",
            connector_name="scanner-large", dry_run="true",
        )
        assert too_large.status_code == 413
    finally:
        get_settings.cache_clear()


def test_admin_cve_import_dry_run_and_history(env):
    payload = json.dumps([{
        "canonical_id": "CVE-2026-99002",
        "title": "Uploaded CVE",
        "description": "Imported CVE description.",
        "severity": "high",
        "cvss_score": 7.5,
        "published_at": "2026-03-01",
        "status": "active",
    }]).encode("utf-8")
    response = _post_import(
        env, "/imports/cve", payload, filename="cves.json", content_type="application/json",
        connector_name="cve-upload", dry_run="true",
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["file_format"] == "cve_json" and body["dry_run"] is True
    assert body["records_seen"] == 1 and body["records_created"] == 1

    history = _get(env, "/imports", who="admin", connector_name="cve-upload").json()
    assert len(history["runs"]) == 1 and history["runs"][0]["dry_run"] is True
    tail = _get(env, "/imports", who="admin", connector_name="cve-upload", limit=1, offset=1).json()
    assert tail["runs"] == [] and tail["has_more"] is False


# --- triage -----------------------------------------------------------------------------------------------------

def _post_triage(env, finding_id: int, payload: dict, *, who: str = "manager"):
    return env.client.post(
        f"/api/v1/security/findings/{finding_id}/triage",
        headers=_headers(env, who),
        json=payload,
    )


def test_finding_workup_exposes_triage_options_only_to_managers(env):
    finding_id = env.ids.findings["F-2001"]
    workup = _get(env, f"/findings/{finding_id}/risk", who="manager")
    assert workup.status_code == 200
    triage = workup.json()["triage"]
    assert triage["can_triage"] is True
    assert triage["status"] == "open" and triage["assigned_to"] is None
    assert triage["allowed_transitions"] == [
        "triaged", "remediated", "accepted_risk", "false_positive", "closed",
    ]
    names = {row["username"] for row in triage["assignees"]}
    assert {"root", "manager", "employee"} <= names and "outsider" not in names
    assert triage["assignees_truncated"] is False

    employee = _get(env, f"/findings/{finding_id}/risk", who="employee").json()["triage"]
    assert employee["can_triage"] is False
    assert employee["allowed_transitions"] == [] and employee["assignees"] == []

    assert _get(env, f"/findings/{env.ids.findings['F-2002']}/risk", who="manager").status_code == 404


def test_triage_records_status_assignment_and_comment_without_echoing_it(env):
    finding_id = env.ids.findings["F-2001"]
    manager_id = env.ids.users["manager"]
    comment = "Owner notified; patch window booked."
    response = _post_triage(
        env, finding_id, {"status": "triaged", "assigned_to": manager_id, "comment": comment},
    )
    assert response.status_code == 200, response.text
    assert response.json() == {
        "finding_id": finding_id,
        "status": "triaged",
        "assigned_to": manager_id,
        "changed": True,
        "events": ["triaged", "assigned"],
        "reopened": False,
    }

    detail = _get(env, f"/findings/{finding_id}", who="manager").json()
    assert detail["status"] == "triaged"
    assert any(row["event"] == "triaged" for row in detail["history"])
    assert comment not in response.text and comment not in json.dumps(detail)

    options = _get(env, f"/findings/{finding_id}/risk", who="manager").json()["triage"]
    assert options["status"] == "triaged"
    assert options["assigned_to"]["id"] == manager_id
    assert options["assigned_to"]["username"] == "manager"

    session = sessionmaker(bind=env.engine)()
    try:
        event = (
            session.query(SecurityFindingEvent)
            .filter(SecurityFindingEvent.finding_id == finding_id, SecurityFindingEvent.event == "triaged")
            .one()
        )
        assert event.comment == comment
    finally:
        session.close()
    with env.engine.connect() as connection:
        from sqlalchemy import text

        rows = connection.execute(
            text("SELECT action, target FROM audit_events WHERE action IN (:triage, :reopen)"),
            {"triage": ACTION_TRIAGE, "reopen": ACTION_REOPEN},
        ).all()
    assert (ACTION_TRIAGE, f"finding:{finding_id}") in rows
    assert all(comment not in (target or "") for _action, target in rows)


def test_triage_rejects_forbidden_conflicts_and_unusable_assignments(env):
    finding_id = env.ids.findings["F-2001"]
    assert _post_triage(env, finding_id, {"status": "triaged"}, who="employee").status_code == 403
    assert _post_triage(env, finding_id, {"status": "triaged"}, who="outsider").status_code == 404
    assert _post_triage(env, 999_999, {"status": "triaged"}).status_code == 404

    empty = _post_triage(env, finding_id, {})
    assert empty.status_code == 422 and "status, an assignee or a comment" in empty.json()["detail"]
    assert _post_triage(env, finding_id, {"status": "bogus"}).status_code == 422
    assert _post_triage(env, finding_id, {"assigned_to": 0}).status_code == 422
    unusable = _post_triage(env, finding_id, {"assigned_to": env.ids.users["outsider"]})
    assert unusable.status_code == 422 and "can read this asset" in unusable.json()["detail"]
    too_long = _post_triage(env, finding_id, {"comment": "x" * 2_001})
    assert too_long.status_code == 422 and "too long" in too_long.json()["detail"]

    conflict = _post_triage(env, env.ids.findings["F-2003"], {"status": "triaged"})
    assert conflict.status_code == 409 and "cannot move from closed" in conflict.json()["detail"]

    assert _post_triage(env, finding_id, {"assigned_to": env.ids.users["manager"]}).status_code == 200
    unassigned = _post_triage(env, finding_id, {"assigned_to": None})
    assert unassigned.status_code == 200
    assert unassigned.json()["assigned_to"] is None and unassigned.json()["events"] == ["assigned"]


def test_reopening_a_resolved_finding_needs_a_newer_observation(env):
    finding_id = env.ids.findings["F-2003"]
    before = _get(env, f"/findings/{finding_id}/risk", who="manager").json()["triage"]
    assert before["status"] == "closed" and before["reopen_allowed"] is False

    conflict = _post_triage(env, finding_id, {"status": "open"})
    assert conflict.status_code == 409 and "new scanner observation" in conflict.json()["detail"]

    session = sessionmaker(bind=env.engine)()
    try:
        finding = session.get(SecurityFinding, finding_id)
        finding.resolved_at = NOW - timedelta(days=1)
        session.commit()
    finally:
        session.close()

    after = _get(env, f"/findings/{finding_id}/risk", who="manager").json()["triage"]
    assert after["reopen_allowed"] is True
    reopened = _post_triage(env, finding_id, {"status": "open"})
    assert reopened.status_code == 200, reopened.text
    assert reopened.json()["reopened"] is True and reopened.json()["events"] == ["reopened"]
    with env.engine.connect() as connection:
        from sqlalchemy import text

        action = connection.execute(
            text("SELECT action FROM audit_events WHERE action = :action ORDER BY id DESC LIMIT 1"),
            {"action": ACTION_REOPEN},
        ).scalar_one()
    assert action == ACTION_REOPEN
