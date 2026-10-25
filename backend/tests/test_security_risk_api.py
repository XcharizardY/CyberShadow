"""SA2-3/SA2-8: the risk queue, its CSV export and the finding risk workup over HTTP.

The API is a thin interface over the already-tested query layer, so these tests pin what a caller can see and how the
queue is shaped:

  * readable-only rows, active statuses by default, score order with unscored rows last;
  * filters, pagination and band counts over the whole readable active set rather than the filtered page;
  * a factor-by-factor explanation read from the stored score, including estimated CVSS and missing asset inputs;
  * hidden and absent findings indistinguishable, no encrypted evidence in a payload, and the admin-only backfill;
  * an audited CSV attachment with queue parity, formula-prefix escaping, a reported row cap and no ambiguous export.
"""
import csv
import io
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
from app.migrations import apply_migrations
from app.models import (
    Folder,
    FolderACL,
    SecurityAsset,
    SecurityConnector,
    SecurityFinding,
    SecurityPatch,
    SecurityVulnerability,
    SecurityVulnerabilityPatch,
    User,
)
from app.security import hash_password, token_for
from app.services import security_export
from app.services.security_risk import recompute_risk_scores

NOW = datetime.now(timezone.utc).replace(tzinfo=None)
FRESH = NOW - timedelta(days=2)
CANARY = "CANARY-RISK-EVIDENCE"


@pytest.fixture()
def env(monkeypatch):
    get_settings.cache_clear()
    engine = create_engine(
        "sqlite:///:memory:", connect_args={"check_same_thread": False}, poolclass=StaticPool,
    )
    apply_migrations(engine)
    db = sessionmaker(bind=engine, autoflush=False, autocommit=False)()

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

    assets: dict[str, SecurityAsset] = {}
    for name, parent, criticality, exposure, data in (
        ("pay1", payments, "high", "internal", "confidential"),
        ("pay2", payments, "critical", "public", "restricted"),
        ("mystery", payments, "unknown", "unknown", "unknown"),
        ("res1", restricted, "critical", "internal", "confidential"),
        ("orphan", None, "low", "internal", "public"),
    ):
        row = SecurityAsset(
            asset_key=name, name=name, kind="server", folder_id=parent.id if parent else None,
            environment="prod", criticality=criticality, exposure=exposure, data_classification=data,
            first_seen=NOW, last_seen=NOW,
        )
        db.add(row)
        db.flush()
        assets[name] = row

    vuln_a = SecurityVulnerability(
        canonical_id="CVE-2026-93001", title="Deserialization flaw", severity="critical",
        cvss_score=9.8, epss_score=0.31, kev=True, status="active",
    )
    vuln_b = SecurityVulnerability(
        canonical_id="CVE-2026-93002", title="Path traversal", severity="high",
        cvss_score=7.5, status="active",
    )
    vuln_c = SecurityVulnerability(
        canonical_id="CVE-2026-93003", title="Unscored by the CVE feed", severity="high", status="active",
    )
    db.add_all([vuln_a, vuln_b, vuln_c])
    db.flush()
    patch_row = SecurityPatch(
        vulnerability_id=vuln_a.id, vendor="Orbit", patch_id="KB-93001", title="Orbit patch", version="4.2.1",
    )
    db.add(patch_row)
    db.flush()
    db.add(SecurityVulnerabilityPatch(vulnerability_id=vuln_a.id, patch_id=patch_row.id))
    db.flush()

    findings: dict[str, SecurityFinding] = {}
    for external_id, asset_name, vulnerability, status, severity in (
        ("F-3001", "pay1", vuln_b, "open", "high"),
        ("F-3002", "pay2", vuln_a, "open", "critical"),
        ("F-3003", "pay2", vuln_c, "open", "high"),
        ("F-3004", "pay1", vuln_a, "closed", "critical"),
        ("F-3005", "res1", vuln_a, "open", "critical"),
        ("F-3006", "pay1", vuln_b, "open", "high"),
        ("F-3007", "mystery", vuln_b, "accepted_risk", "high"),
    ):
        finding = SecurityFinding(
            asset_id=assets[asset_name].id, vulnerability_id=vulnerability.id, connector_id=connector.id,
            external_id=external_id,
            title=f"Finding {external_id}", scanner_severity=severity, status=status,
            first_seen=NOW - timedelta(days=30), last_seen=FRESH,
        )
        db.add(finding)
        db.flush()
        findings[external_id] = finding

    # The workup must never return encrypted description or evidence text.
    findings["F-3002"].description = f"{CANARY} description"
    findings["F-3002"].evidence = f"{CANARY} evidence"
    recompute_risk_scores(
        db,
        [findings[name].id for name in ("F-3001", "F-3002", "F-3003", "F-3004", "F-3005", "F-3007")],
        now=NOW,
    )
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


def _queue(env, who: str = "employee", **params) -> dict:
    response = _get(env, "/risk-queue", who=who, **params)
    assert response.status_code == 200, response.text
    return response.json()


def _ids(body: dict) -> list[str]:
    return [row["external_id"] for row in body["findings"]]


# --- the queue ------------------------------------------------------------------------------------------------------

def test_queue_is_readable_only_active_and_ordered_by_score_with_unscored_last(env):
    body = _queue(env, limit=100)
    assert body["risk_algorithm"] == "risk-v1"
    assert body["total_visible"] == 4
    assert _ids(body) == ["F-3002", "F-3003", "F-3001", "F-3006"]
    assert [row["risk"]["score"] for row in body["findings"][:3]] == [94.2, 68.0, 56.3]
    assert [row["risk"]["band"] for row in body["findings"][:3]] == ["critical", "high", "medium"]
    assert body["findings"][3]["risk"] is None and body["findings"][3]["risk_flags"] is None
    assert body["findings"][0]["risk_flags"] == {
        "missing_inputs": [], "cvss_estimated": False, "top_driver": "CVSS base score",
    }
    assert body["findings"][1]["risk_flags"]["cvss_estimated"] is True
    assert "F-3005" not in _ids(body)
    assert "res1" not in _get(env, "/risk-queue", limit=100).text

    admin = _queue(env, who="admin", limit=100)
    assert "F-3005" in _ids(admin)  # the restricted asset is readable to an administrator
    assert _queue(env, who="outsider")["findings"] == []


def test_band_counts_cover_the_readable_active_set_not_the_page(env):
    body = _queue(env, limit=1, band="critical")
    assert _ids(body) == ["F-3002"] and body["total_visible"] == 1 and body["next_offset"] is None
    assert body["band_counts"] == {"critical": 1, "high": 1, "medium": 1, "low": 0, "unscored": 1}

    admin = _queue(env, who="admin", limit=100)
    assert admin["band_counts"] == {"critical": 1, "high": 2, "medium": 1, "low": 0, "unscored": 1}

    outsider = _queue(env, who="outsider")
    assert outsider["band_counts"] == {"critical": 0, "high": 0, "medium": 0, "low": 0, "unscored": 0}


def test_status_cve_asset_and_pagination_filters(env):
    closed = _queue(env, status="closed")
    assert _ids(closed) == ["F-3004"]
    assert closed["findings"][0]["risk"]["band"] == "high"

    assert _ids(_queue(env, cve_id="CVE-2026-93002")) == ["F-3001", "F-3006"]
    assert _ids(_queue(env, asset_id=env.ids.assets["pay1"])) == ["F-3001", "F-3006"]
    assert _ids(_queue(env, asset_identifier="pay1")) == ["F-3001", "F-3006"]
    assert _ids(_queue(env, asset_id=env.ids.assets["pay1"], status="closed")) == ["F-3004"]
    ambiguous = _queue(env, asset_identifier="pay")
    assert ambiguous["ambiguous"] is True and ambiguous["findings"] == []
    assert {row["name"] for row in ambiguous["candidates"]} == {"pay1", "pay2"}
    assert _get(env, "/risk-queue", asset_id=env.ids.assets["pay1"], asset_identifier="pay1").status_code == 422
    assert _queue(env, cve_id="CVE-2026-99999")["findings"] == []
    assert _queue(env, asset_id=999999)["findings"] == []

    first = _queue(env, limit=2)
    assert first["next_offset"] == 2
    second = _queue(env, limit=2, offset=first["next_offset"])
    assert second["next_offset"] is None
    assert _ids(first) + _ids(second) == ["F-3002", "F-3003", "F-3001", "F-3006"]


def test_invalid_filters_are_refused(env):
    for params in (
        {"limit": 0}, {"limit": 101}, {"offset": -1}, {"band": "urgent"},
        {"status": "deleted"}, {"asset_id": 0}, {"cve_id": "C" * 81},
    ):
        assert _get(env, "/risk-queue", **params).status_code == 422, params


# --- CSV export (SA2-8) ---------------------------------------------------------------------------------------------

def _export(env, who: str = "employee", **params):
    return env.client.get(
        "/api/v1/security/risk-queue/export", headers=_headers(env, who), params=params,
    )


def _csv_rows(response) -> tuple[list[dict[str, str]], list[str]]:
    reader = csv.DictReader(io.StringIO(response.text))
    return list(reader), list(reader.fieldnames or [])


def test_csv_export_matches_the_readable_queue_and_is_audited(env):
    response = _export(env)
    assert response.status_code == 200, response.text
    assert response.headers["content-type"].startswith("text/csv")
    assert response.headers["content-disposition"].startswith(
        'attachment; filename="cybershadow-risk-queue-'
    )
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-export-rows"] == "4"
    assert response.headers["x-export-total"] == "4"
    assert response.headers["x-export-truncated"] == "false"
    assert response.headers["x-export-row-limit"] == str(security_export.ROW_LIMIT)

    rows, fields = _csv_rows(response)
    assert fields == list(security_export.COLUMNS)
    assert [row["finding_id"] for row in rows] == _ids(_queue(env, limit=100))
    assert all(row["asset"] != "res1" for row in rows)

    first = rows[0]
    assert (first["finding_id"], first["asset"], first["cve_id"]) == ("F-3002", "pay2", "CVE-2026-93001")
    assert (first["risk_score"], first["risk_band"], first["top_driver"]) == ("94.2", "critical", "CVSS base score")
    unscored = rows[-1]
    assert (unscored["finding_id"], unscored["risk_score"], unscored["risk_band"]) == ("F-3006", "", "")
    assert unscored["title"] and unscored["stale"] == "false"

    filtered = _export(env, band="critical")
    assert filtered.headers["x-export-rows"] == "1"
    assert [row["finding_id"] for row in _csv_rows(filtered)[0]] == ["F-3002"]
    assert _export(env, status="closed").headers["x-export-rows"] == "1"
    outsider = _export(env, who="outsider")
    assert outsider.status_code == 200
    assert outsider.headers["x-export-rows"] == "0" and outsider.headers["x-export-total"] == "0"
    assert _csv_rows(outsider)[0] == []

    with env.engine.connect() as connection:
        from sqlalchemy import text

        audit_rows = connection.execute(text(
            "SELECT action, target, outcome FROM audit_events WHERE action = 'security_export'"
        )).all()
    assert audit_rows
    assert all(row == ("security_export", "risk_queue", "success") for row in audit_rows)


def test_csv_export_prefixes_formula_cells_and_quotes_them(env):
    session = sessionmaker(bind=env.engine)()
    try:
        finding = session.get(SecurityFinding, env.ids.findings["F-3001"])
        finding.external_id = "-F-3001"
        finding.title = '=HYPERLINK("http://example.invalid","open")'
        other = session.get(SecurityFinding, env.ids.findings["F-3006"])
        other.title = "@SUM(1+1)"
        asset = session.get(SecurityAsset, env.ids.assets["pay1"])
        asset.name = "+pay1"
        session.commit()
    finally:
        session.close()

    response = _export(env)
    assert response.status_code == 200, response.text
    rows, _fields = _csv_rows(response)
    formula = next(row for row in rows if row["finding_id"] == "'-F-3001")
    assert formula["asset"] == "'+pay1"
    assert formula["title"] == '\'=HYPERLINK("http://example.invalid","open")'
    assert next(row for row in rows if row["finding_id"] == "F-3006")["title"] == "'@SUM(1+1)"


def test_csv_export_reports_when_the_row_cap_hides_readable_rows(env, monkeypatch):
    monkeypatch.setattr(security_export, "ROW_LIMIT", 2)
    response = _export(env)
    assert response.status_code == 200
    assert response.headers["x-export-rows"] == "2"
    assert response.headers["x-export-total"] == "4"
    assert response.headers["x-export-truncated"] == "true"
    assert response.headers["x-export-row-limit"] == "2"
    assert len(_csv_rows(response)[0]) == 2


def test_csv_export_refuses_invalid_or_ambiguous_filters(env):
    ambiguous = _export(env, asset_identifier="pay")
    assert ambiguous.status_code == 422
    assert "narrow the export filters" in ambiguous.json()["detail"]
    for params in (
        {"band": "urgent"}, {"status": "deleted"}, {"asset_id": 0}, {"cve_id": "C" * 81},
    ):
        assert _export(env, **params).status_code == 422, params
    assert env.client.get("/api/v1/security/risk-queue/export").status_code == 401


# --- the workup -----------------------------------------------------------------------------------------------------

def test_workup_explains_every_factor_without_recomputing_or_leaking_evidence(env):
    response = _get(env, "/findings/F-3002/risk")
    assert response.status_code == 200
    body = response.json()
    assert body["found"] is True and body["finding"]["external_id"] == "F-3002"

    risk = body["risk"]
    assert (risk["algorithm"], risk["score"], risk["band"]) == ("risk-v1", 94.2, "critical")
    rows = {row["key"]: row for row in risk["contributions"]}
    assert list(rows) == ["cvss", "exploit", "criticality", "exposure", "data", "remediation_gap"]
    assert {key: row["points"] for key, row in rows.items()} == {
        "cvss": 39.2, "exploit": 20.0, "criticality": 15.0,
        "exposure": 10.0, "data": 10.0, "remediation_gap": 0.0,
    }
    assert sum(row["max_points"] for row in rows.values()) == 100.0
    assert risk["missing_inputs"] == [] and risk["cvss_estimated"] is False and risk["complete"] is True
    assert rows["cvss"]["note"] == "From the imported CVSS base score"
    assert rows["exploit"]["note"] == "Known exploited: yes; EPSS counted as 0.31"
    assert rows["remediation_gap"]["note"] == "A patch is linked, so there is no gap"
    assert body["evidence"]["patch_available"] is True
    assert [row["patch_id"] for row in body["evidence"]["patches"]] == ["KB-93001"]
    assert body["evidence"]["observations"]["count"] == 0
    assert CANARY not in response.text


def test_estimated_cvss_and_missing_inputs_are_named_in_the_explanation(env):
    estimated = _get(env, "/findings/F-3003/risk").json()["risk"]
    assert estimated["cvss_estimated"] is True and estimated["complete"] is False
    rows = {row["key"]: row for row in estimated["contributions"]}
    assert (rows["cvss"]["input"], rows["cvss"]["points"], rows["cvss"]["estimated"]) == (7.0, 28.0, True)
    assert rows["cvss"]["note"] == "Estimated from the scanner severity: no CVSS score was imported"

    missing = _get(env, "/findings/F-3007/risk").json()["risk"]
    assert missing["missing_inputs"] == ["criticality", "exposure", "data_classification"]
    assert missing["complete"] is False and missing["cvss_estimated"] is False
    rows = {row["key"]: row for row in missing["contributions"]}
    assert [key for key in ("criticality", "exposure", "data") if rows[key]["missing"]] == [
        "criticality", "exposure", "data",
    ]
    assert rows["criticality"]["note"] == "Not provided for this asset; the unknown default was used"


def test_an_unscored_finding_still_has_a_detail_view(env):
    body = _get(env, "/findings/F-3006/risk").json()
    assert body["found"] is True and body["risk"] is None
    assert _get(env, f"/findings/{env.ids.findings['F-3006']}/risk").json()["finding"]["id"] == env.ids.findings["F-3006"]


def test_hidden_and_absent_findings_are_the_same_not_found(env):
    hidden = _get(env, "/findings/F-3005/risk")
    absent = _get(env, "/findings/F-9999/risk")
    assert hidden.status_code == absent.status_code == 404
    assert hidden.json()["detail"] == absent.json()["detail"] == "Finding not found or not readable"
    assert "res1" not in hidden.text
    assert _get(env, "/findings/F-3001/risk", who="outsider").status_code == 404
    assert _get(env, "/findings/F-3005/risk", who="admin").status_code == 200


@pytest.mark.parametrize("path", ["/risk-queue", "/findings/F-3001/risk"])
def test_risk_endpoints_require_authentication(env, path):
    assert env.client.get(f"/api/v1/security{path}").status_code == 401


def test_admin_recompute_backfills_and_then_rewrites_nothing(env):
    path = "/api/v1/security/admin/risk/recompute"
    assert env.client.post(path, headers=_headers(env, "employee")).status_code == 403

    first = env.client.post(path, headers=_headers(env, "admin"))
    assert first.status_code == 200
    assert first.json() == {
        "algorithm": "risk-v1", "created": 1, "updated": 0, "unchanged": 6, "skipped": 0, "scored": 7,
    }
    assert _queue(env)["band_counts"]["unscored"] == 0

    second = env.client.post(path, headers=_headers(env, "admin"))
    assert second.status_code == 200
    assert second.json()["created"] == 0 and second.json()["updated"] == 0
    assert second.json()["unchanged"] == 7
