"""SA1-9: MCP read-only parity for the security tools.

The MCP wrappers are a second interface over `execute_security_tool`, so they must not grow a second authorization
model. These tests pin that parity:

  * all eight `cybershadow_*` security tools are registered with read-only annotations and valid schemas;
  * readable-only counts and restricted-record hiding match the query layer, including for the admin identity;
  * tool argument errors surface as `ValueError` and are still audited as denied;
  * every call records `security_tool_call` with the tool name and outcome only, never arguments, asset names or
    finding evidence;
  * a normal login token and a missing token are refused.
"""
import asyncio
import json
import os
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

os.environ["CYBERSHADOW_DATABASE_URL"] = "sqlite:///:memory:"
os.environ["CYBERSHADOW_EMBEDDING_PROVIDER"] = "deterministic"

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import get_settings
from app.embeddings import DeterministicEmbeddingProvider
from app.ingestion import index_upload
from app.migrations import apply_migrations
from app.models import (
    Folder,
    FolderACL,
    SecurityAdvisory,
    SecurityAsset,
    SecurityAssetIdentifier,
    SecurityConnector,
    SecurityConnectorRun,
    SecurityFinding,
    SecurityFindingObservation,
    SecurityPatch,
    SecurityRiskScore,
    SecurityVulnerability,
    SecurityVulnerabilityPatch,
    User,
)
from app.security import issue_mcp_token, hash_password, token_for

NOW = datetime.now(timezone.utc).replace(tzinfo=None)
FRESH = NOW - timedelta(days=2)
CANARY_EVIDENCE = "CANARY-MCP-FINDING-EVIDENCE"
CANARY_DESCRIPTION = "CANARY-MCP-FINDING-DESCRIPTION"
SECURITY_TOOLS = (
    "cybershadow_lookup_cve",
    "cybershadow_get_asset",
    "cybershadow_list_findings",
    "cybershadow_list_affected_assets",
    "cybershadow_find_patch",
    "cybershadow_get_risk_queue",
    "cybershadow_search_security_documents",
    "cybershadow_get_scan_summary",
)


@pytest.fixture()
def env(monkeypatch):
    get_settings.cache_clear()
    engine = create_engine(
        "sqlite:///:memory:", connect_args={"check_same_thread": False}, poolclass=StaticPool,
    )
    apply_migrations(engine)
    session_local = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    db = session_local()
    provider = DeterministicEmbeddingProvider()

    def user(name: str, role: str = "employee") -> User:
        row = User(username=name, password_hash=hash_password("password-123456"), role=role)
        db.add(row)
        db.flush()
        return row

    root = Folder(name="Security")
    db.add(root)
    db.flush()
    payments = Folder(name="Payments", parent_id=root.id)
    restricted = Folder(name="Restricted", parent_id=root.id)
    db.add_all([payments, restricted])
    db.flush()
    employee = user("employee")
    admin = user("root", "admin")
    db.add(FolderACL(folder_id=payments.id, user_id=employee.id, access_level="viewer", effect="allow"))
    db.commit()

    assets: dict[str, SecurityAsset] = {}
    for name, parent, environment in (
        ("pay1", payments, "prod"),
        ("res1", restricted, "prod"),
        ("orphan", None, "unknown"),
    ):
        row = SecurityAsset(
            asset_key=name, name=name, kind="server", folder_id=parent.id if parent else None,
            environment=environment, criticality="high", first_seen=NOW, last_seen=NOW,
        )
        db.add(row)
        db.flush()
        db.add(SecurityAssetIdentifier(
            asset_id=row.id, kind="hostname", value=f"{name}.example.invalid",
            normalized_value=f"{name}.example.invalid", first_seen=NOW, last_seen=NOW,
        ))
        assets[name] = row

    vulnerability = SecurityVulnerability(
        canonical_id="CVE-2026-92001", title="MCP parity flaw", description="Public CVE text.",
        severity="critical", cvss_score=9.8, epss_score=0.3, kev=True,
        published_at=datetime(2026, 2, 10), status="active",
    )
    db.add(vulnerability)
    db.flush()
    patch = SecurityPatch(
        vulnerability_id=vulnerability.id, vendor="Orbit", patch_id="ORB-KB-2026-201",
        title="Orbit API Framework 4.2.2", version="4.2.2",
    )
    db.add(patch)
    db.flush()
    db.add(SecurityVulnerabilityPatch(vulnerability_id=vulnerability.id, patch_id=patch.id))

    advisory_doc = index_upload(
        db, "mcp-advisory.md", "text/markdown",
        b"MCP advisory ORB-SA-2026-201: apply vendor patch ORB-KB-2026-201.",
        "Security", ["employee", "admin"], provider, security_kind="advisory", actor=admin,
    )[0]
    restricted_doc = index_upload(
        db, "mcp-restricted.md", "text/markdown",
        b"MCP restricted runbook: rotate the HSM master key.",
        "Security", ["admin"], provider, security_kind="runbook", actor=admin,
    )[0]
    advisory = SecurityAdvisory(
        document_id=advisory_doc.id, vendor="Orbit", advisory_id="ORB-SA-2026-201",
        title="MCP advisory", severity="critical", published_at=datetime(2026, 2, 11),
    )
    db.add(advisory)
    db.flush()
    connector = SecurityConnector(name="scanner-mcp", kind="scanner_csv")
    db.add(connector)
    db.flush()
    run = SecurityConnectorRun(
        connector_id=connector.id,
        started_at=NOW - timedelta(minutes=5),
        finished_at=NOW,
        status="completed",
        complete_snapshot=True,
    )
    db.add(run)
    db.flush()

    findings: dict[str, SecurityFinding] = {}
    for external_id, asset_name, status, last_seen, severity in (
        ("F-3001", "pay1", "open", FRESH, "critical"),
        ("F-3002", "res1", "open", FRESH, "critical"),
        ("F-3003", "pay1", "closed", FRESH, "medium"),
    ):
        finding = SecurityFinding(
            asset_id=assets[asset_name].id, vulnerability_id=vulnerability.id,
            connector_id=connector.id, external_id=external_id,
            title=f"Finding {external_id}", scanner_severity=severity, status=status,
            first_seen=NOW - timedelta(days=60), last_seen=last_seen,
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
    findings["F-3001"].description = CANARY_DESCRIPTION
    findings["F-3001"].evidence = CANARY_EVIDENCE
    db.add(SecurityRiskScore(
        finding_id=findings["F-3001"].id, score=88.1, band="critical",
        factors_json='{"cvss": 9.8, "kev": true}', algorithm_version="risk-v1",
    ))
    db.commit()

    employee_mcp, _ = issue_mcp_token(employee, db)
    admin_mcp, _ = issue_mcp_token(admin, db)
    login_token = token_for(employee)
    ids = SimpleNamespace(
        assets={name: row.id for name, row in assets.items()},
        findings={name: row.id for name, row in findings.items()},
        vulnerability=vulnerability.id,
        advisory=advisory.id,
        run=run.id,
        documents={"advisory": advisory_doc.id, "restricted": restricted_doc.id},
    )
    db.close()

    import app.mcp_server as mcp_module
    original_session_local = mcp_module.SessionLocal
    mcp_module.SessionLocal = session_local
    monkeypatch.setenv("CYBERSHADOW_MCP_TOKEN", employee_mcp)
    try:
        yield SimpleNamespace(
            engine=engine, session=session_local, mcp=mcp_module, ids=ids,
            employee_token=employee_mcp, admin_token=admin_mcp, login_token=login_token,
        )
    finally:
        mcp_module.SessionLocal = original_session_local
        engine.dispose()


def _audit_rows(env, action: str = "security_tool_call"):
    with env.engine.connect() as connection:
        return connection.execute(
            text("SELECT actor, action, target, outcome FROM audit_events WHERE action = :action ORDER BY id"),
            {"action": action},
        ).all()


def test_mcp_registers_the_eight_security_tools_as_read_only(env):
    tools = {tool.name: tool for tool in asyncio.run(env.mcp.mcp.list_tools())}
    for name in SECURITY_TOOLS:
        assert name in tools, f"{name} is not registered"
        annotations = tools[name].annotations
        assert annotations.readOnlyHint is True
        assert annotations.destructiveHint is False
        assert annotations.openWorldHint is False
    asset_schema = tools["cybershadow_get_asset"].inputSchema["properties"]
    assert asset_schema["asset_id"]["anyOf"][0]["type"] == "integer"
    assert asset_schema["identifier"]["anyOf"][0]["type"] == "string"
    findings_schema = tools["cybershadow_list_findings"].inputSchema["properties"]
    assert {"severity", "status", "cve_id", "finding_id"} <= set(findings_schema)
    assert "scan_id" in tools["cybershadow_get_scan_summary"].inputSchema["properties"]


def test_mcp_fastmcp_schema_invokes_the_security_wrapper(env):
    result = asyncio.run(env.mcp.mcp._tool_manager.call_tool(
        "cybershadow_get_asset", {"identifier": "pay1"}, convert_result=False,
    ))
    assert result["found"] is True and result["asset"]["name"] == "pay1"


def test_mcp_cve_lookup_and_affected_assets_match_readable_scope(env, monkeypatch):
    employee = env.mcp.lookup_cve("CVE-2026-92001")
    assert employee["found"] is True
    assert {row["patch_id"] for row in employee["patches"]} == {"ORB-KB-2026-201"}
    assert employee["affected_asset_count"] == 1
    assert employee["affected_assets_complete"] is False

    affected = env.mcp.list_affected_assets("CVE-2026-92001")
    assert [row["name"] for row in affected["assets"]] == ["pay1"]
    assert affected["readable_count"] == 1 and affected["affected_assets_complete"] is False
    rendered = json.dumps(employee) + json.dumps(affected)
    assert "res1" not in rendered and "orphan" not in rendered

    monkeypatch.setenv("CYBERSHADOW_MCP_TOKEN", env.admin_token)
    admin = env.mcp.lookup_cve("CVE-2026-92001")
    assert admin["affected_asset_count"] == 2 and admin["affected_assets_complete"] is True
    admin_affected = env.mcp.list_affected_assets("CVE-2026-92001", environment="prod")
    assert {row["name"] for row in admin_affected["assets"]} == {"pay1", "res1"}


def test_mcp_asset_and_finding_tools_hide_restricted_records(env, monkeypatch):
    hidden = env.mcp.get_asset(identifier="res1")
    absent = env.mcp.get_asset(identifier="no-such-asset-99")
    assert hidden["found"] is False and absent["found"] is False
    assert hidden == absent

    readable = env.mcp.get_asset(identifier="pay1")
    assert readable["found"] is True and readable["asset"]["name"] == "pay1"

    listed = env.mcp.list_findings(limit=10)
    assert {row["external_id"] for row in listed["findings"]} == {"F-3001", "F-3003"}
    assert listed["total_visible"] == 2
    assert env.mcp.list_findings(asset_id=env.ids.assets["res1"])["findings"] == []
    assert env.mcp.list_findings(finding_id="F-3002")["findings"] == []

    queue = env.mcp.get_risk_queue(limit=10)
    assert [row["external_id"] for row in queue["findings"]] == ["F-3001"]
    assert queue["findings"][0]["risk"]["score"] == 88.1
    assert env.mcp.get_risk_queue(finding_id="F-3002")["findings"] == []

    patches = env.mcp.find_patch(finding_id="F-3002")
    assert patches["found"] is False and patches["patches"] == []

    rendered = json.dumps({"listed": listed, "queue": queue, "readable": readable})
    assert "res1" not in rendered and CANARY_EVIDENCE not in rendered and CANARY_DESCRIPTION not in rendered

    monkeypatch.setenv("CYBERSHADOW_MCP_TOKEN", env.admin_token)
    assert env.mcp.get_asset(identifier="res1")["found"] is True
    assert {row["external_id"] for row in env.mcp.list_findings(limit=10)["findings"]} == {
        "F-3001", "F-3002", "F-3003",
    }


def test_mcp_search_security_documents_is_scoped_and_quarantined(env, monkeypatch):
    found = env.mcp.search_security_documents("vendor patch advisory", limit=5)
    assert found["results"]
    assert {row["security_kind"] for row in found["results"]} == {"advisory"}
    assert all(row["document_id"] == env.ids.documents["advisory"] for row in found["results"])
    assert all("quarantined" in row for row in found["results"])
    assert env.ids.documents["restricted"] not in {row["document_id"] for row in found["results"]}

    monkeypatch.setenv("CYBERSHADOW_MCP_TOKEN", env.admin_token)
    admin = env.mcp.search_security_documents("HSM master key", limit=5)
    assert env.ids.documents["restricted"] in {row["document_id"] for row in admin["results"]}


def test_mcp_scan_summary_matches_readable_scope(env, monkeypatch):
    employee = env.mcp.get_scan_summary(env.ids.run)
    assert employee["found"] is True
    assert employee["counts"]["findings"] == 2 and employee["counts"]["assets"] == 1
    assert employee["completeness"]["complete"] is False
    assert [row["external_id"] for row in employee["top_findings"]] == ["F-3001"]
    rendered = json.dumps(employee)
    assert "res1" not in rendered and CANARY_EVIDENCE not in rendered

    monkeypatch.setenv("CYBERSHADOW_MCP_TOKEN", env.admin_token)
    admin = env.mcp.get_scan_summary(env.ids.run)
    assert admin["counts"]["findings"] == 3 and admin["counts"]["assets"] == 2
    assert admin["completeness"]["complete"] is True


def test_mcp_argument_errors_are_value_errors_and_audited_as_denied(env):
    with pytest.raises(ValueError, match="exactly one of asset_id or identifier"):
        env.mcp.get_asset()
    with pytest.raises(ValueError, match="band must be one of"):
        env.mcp.get_risk_queue(band="urgent")
    with pytest.raises(ValueError, match="exactly one of cve_id, finding_id or patch_id"):
        env.mcp.find_patch()

    rows = _audit_rows(env)
    denied = [row for row in rows if row.outcome == "denied"]
    assert {row.target for row in denied} == {"get_asset", "get_risk_queue", "find_patch"}
    rendered = "\n".join(f"{actor}|{action}|{target}|{outcome}" for actor, action, target, outcome in rows)
    assert "urgent" not in rendered and "res1" not in rendered and "F-3002" not in rendered
    assert all(actor == "employee" for actor, _action, _target, _outcome in rows)


def test_mcp_security_calls_record_name_and_outcome_only(env):
    env.mcp.lookup_cve("CVE-2026-92001")
    env.mcp.get_asset(identifier="res1")
    env.mcp.list_findings(asset_identifier="pay1", status="open")

    rows = _audit_rows(env)
    assert [(row.target, row.outcome) for row in rows] == [
        ("lookup_cve", "success"),
        ("get_asset", "success"),  # a hidden record is still a successful, authorized query
        ("list_findings", "success"),
    ]
    rendered = "\n".join(str(row) for row in rows)
    assert "CVE-2026-92001" not in rendered and "res1" not in rendered
    assert CANARY_EVIDENCE not in rendered and CANARY_DESCRIPTION not in rendered


def test_mcp_security_tools_require_the_scoped_mcp_token(env, monkeypatch):
    monkeypatch.delenv("CYBERSHADOW_MCP_TOKEN", raising=False)
    with pytest.raises(PermissionError, match="CYBERSHADOW_MCP_TOKEN is not set"):
        env.mcp.lookup_cve("CVE-2026-92001")

    monkeypatch.setenv("CYBERSHADOW_MCP_TOKEN", env.login_token)
    with pytest.raises(PermissionError, match="normal login token"):
        env.mcp.list_findings()
