"""Firewall API: administrator gating, bounded import, deduplication, lookback detection and filters."""
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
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
from app.models import AuditEvent, FirewallAlert, FirewallEvent as FirewallEventRow, FirewallImportRun, User
from app.security import hash_password, token_for

SAMPLE_LOG = Path(__file__).parent / "fixtures" / "sample_firewall.log"


@pytest.fixture()
def env(monkeypatch):
    get_settings.cache_clear()
    engine = create_engine(
        "sqlite:///:memory:", connect_args={"check_same_thread": False}, poolclass=StaticPool,
    )
    apply_migrations(engine)
    db = sessionmaker(bind=engine, autoflush=False, autocommit=False)()
    admin = User(username="root", password_hash=hash_password("password-123456"), role="admin")
    manager = User(username="manager", password_hash=hash_password("password-123456"), role="manager")
    employee = User(username="employee", password_hash=hash_password("password-123456"), role="employee")
    db.add_all([admin, manager, employee])
    db.commit()
    tokens = {
        "admin": token_for(admin),
        "manager": token_for(manager),
        "employee": token_for(employee),
    }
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
            yield SimpleNamespace(client=client, tokens=tokens, engine=engine)
    finally:
        main_module.app.dependency_overrides.clear()
        main_module.rate_windows.clear()
        engine.dispose()


def _headers(env, who: str = "admin") -> dict[str, str]:
    return {"Authorization": f"Bearer {env.tokens[who]}"}


def _get(env, path: str, who: str = "admin", **params):
    return env.client.get(f"/api/v1/firewall{path}", headers=_headers(env, who), params=params)


def _import(env, data: bytes, *, who: str = "admin", dry_run: bool = False, name: str = "firewall.log"):
    return env.client.post(
        "/api/v1/firewall/imports",
        headers=_headers(env, who),
        files={"file": (name, data, "text/plain")},
        data={"dry_run": str(dry_run).lower()},
    )


def _rows(data: bytes) -> list[list[str]]:
    return [line.split(",") for line in data.decode().splitlines() if line.strip() and not line.startswith("#")]


def _csv(lines: list[str]) -> bytes:
    return ("\n".join(lines) + "\n").encode()


def _count(env, model) -> int:
    with sessionmaker(bind=env.engine)() as db:
        return db.query(model).count()


def test_every_firewall_route_requires_an_administrator(env):
    for path in ("/status", "/events", "/alerts", "/imports"):
        assert _get(env, path, who="manager").status_code == 403
        assert _get(env, path, who="employee").status_code == 403
        assert _get(env, path, who="admin").status_code == 200

    response = _import(env, SAMPLE_LOG.read_bytes(), who="manager")
    assert response.status_code == 403
    assert _count(env, FirewallEventRow) == 0


def test_dry_run_reports_counts_and_keeps_no_events_or_alerts(env):
    response = _import(env, SAMPLE_LOG.read_bytes(), dry_run=True)
    assert response.status_code == 200
    body = response.json()
    assert body["dry_run"] is True
    assert body["status"] == "partial"
    assert body["events_parsed"] == 195
    assert body["events_inserted"] == 195
    assert body["events_duplicate"] == 0
    assert body["alerts_generated"] == 7
    assert body["alerts_inserted"] == 7
    assert body["skipped"] == 5
    assert len(body["errors"]) == 5

    assert _count(env, FirewallEventRow) == 0
    assert _count(env, FirewallAlert) == 0
    with sessionmaker(bind=env.engine)() as db:
        run = db.query(FirewallImportRun).one()
        assert run.dry_run and run.status == "partial" and run.events_inserted == 195
        actions = {(row.action, row.outcome) for row in db.query(AuditEvent).all()}
        assert ("firewall_import_started", "success") in actions
        assert ("firewall_import_partial", "partial") in actions


def test_real_import_deduplicates_and_exposes_global_counts(env):
    first = _import(env, SAMPLE_LOG.read_bytes())
    assert first.status_code == 200
    body = first.json()
    assert body["status"] == "partial" and body["events_inserted"] == 195 and body["alerts_inserted"] == 7
    assert _count(env, FirewallEventRow) == 195
    assert _count(env, FirewallAlert) == 7

    status = _get(env, "/status").json()
    assert status["scope"] == "global"
    assert status["events_total"] == 195
    assert status["events_blocked"] == 80
    assert status["events_allowed"] == 115
    assert status["blocked_sources"] == 5
    assert status["alerts_total"] == 7
    assert status["alerts_high"] == 4
    assert status["severity_counts"] == {"low": 0, "medium": 3, "high": 4}
    assert {row["rule"]: row["count"] for row in status["rule_counts"]} == {
        "blocked_burst": 3, "port_scan": 1, "unusual_outbound": 3,
    }
    assert status["top_blocked_sources"][0]["blocked"] > 0
    assert status["timeline"] and status["latest_event_at"] and status["latest_alert_at"]

    second = _import(env, SAMPLE_LOG.read_bytes()).json()
    assert second["events_inserted"] == 0
    assert second["events_duplicate"] == 195
    assert second["alerts_generated"] == 7
    assert second["alerts_inserted"] == 0
    assert _count(env, FirewallEventRow) == 195
    assert _count(env, FirewallAlert) == 7


def test_events_and_alerts_are_paged_and_filtered(env):
    _import(env, SAMPLE_LOG.read_bytes())

    page = _get(env, "/events", limit=10).json()
    assert page["total"] == 195 and len(page["events"]) == 10
    assert page["has_more"] is True and page["next_offset"] == 10
    assert [row["timestamp"] for row in page["events"]] == sorted(
        (row["timestamp"] for row in page["events"]), reverse=True
    )
    older = _get(env, "/events", limit=10, offset=page["next_offset"]).json()
    assert set(row["id"] for row in older["events"]).isdisjoint(row["id"] for row in page["events"])

    outbound = _get(env, "/events", direction="OUTBOUND", limit=200).json()
    assert outbound["total"] == 83 and all(row["direction"] == "OUTBOUND" for row in outbound["events"])
    blocked_udp = _get(env, "/events", action="BLOCK", protocol="UDP", limit=200).json()
    assert all(row["action"] == "BLOCK" and row["protocol"] == "UDP" for row in blocked_udp["events"])

    source = _get(env, "/events", src_ip="198.51.100.77", limit=200).json()
    assert source["total"] > 0 and all("198.51.100.77" in row["src_ip"] for row in source["events"])

    window = _get(env, "/events", since="2026-11-06T14:00:00Z", until="2026-11-06T14:05:00Z", limit=200).json()
    assert window["total"] > 0
    assert all("2026-11-06T14:0" in row["timestamp"] for row in window["events"])

    assert _get(env, "/events", direction="SIDEWAYS").status_code == 422
    assert _get(env, "/events", since="yesterday").status_code == 422
    assert _get(env, "/events", since="2026-11-06T15:00:00Z", until="2026-11-06T14:00:00Z").status_code == 422
    assert _get(env, "/events", limit=201).status_code == 422

    high = _get(env, "/alerts", severity="high", limit=200).json()
    assert high["total"] == 4 and all(row["severity"] == "high" for row in high["alerts"])
    bursts = _get(env, "/alerts", rule="blocked_burst", limit=200).json()
    assert bursts["total"] == 3 and all(row["rule"] == "blocked_burst" for row in bursts["alerts"])
    assert all(row["rule_label"] for row in bursts["alerts"])
    source_alerts = _get(env, "/alerts", src_ip="198.51.100.77", limit=200).json()
    assert source_alerts["total"] > 0 and all("198.51.100.77" in row["src_ip"] for row in source_alerts["alerts"])
    assert _get(env, "/alerts", severity="critical").status_code == 422
    assert _get(env, "/alerts", rule="not-a-rule").status_code == 422


def test_detection_uses_the_lookback_across_imports(env):
    first = [
        f"2026-11-06T10:00:{second:02d}Z,INBOUND,BLOCK,TCP,198.51.100.240,50000,10.0.0.80,22"
        for second in range(6)
    ]
    second = [
        f"2026-11-06T10:00:{second:02d}Z,INBOUND,BLOCK,TCP,198.51.100.240,50000,10.0.0.80,22"
        for second in range(56, 60)
    ]
    before = _import(env, _csv(first)).json()
    assert before["status"] == "completed" and before["alerts_generated"] == 0
    after = _import(env, _csv(second)).json()
    assert after["status"] == "completed"
    assert after["events_inserted"] == 4
    assert after["alerts_generated"] == 1 and after["alerts_inserted"] == 1

    alerts = _get(env, "/alerts").json()["alerts"]
    assert len(alerts) == 1
    assert alerts[0]["rule"] == "blocked_burst"
    assert alerts[0]["src_ip"] == "198.51.100.240"
    assert "10 blocked attempts" in alerts[0]["details"]


def test_import_history_is_newest_first_and_bounded(env):
    _import(env, SAMPLE_LOG.read_bytes(), dry_run=True)
    _import(env, SAMPLE_LOG.read_bytes())
    history = _get(env, "/imports", limit=1).json()
    assert len(history["runs"]) == 1 and history["has_more"] is True and history["next_offset"] == 1
    second = _get(env, "/imports", limit=1, offset=1).json()
    assert len(second["runs"]) == 1
    newest, oldest = history["runs"][0], second["runs"][0]
    assert newest["dry_run"] is False and oldest["dry_run"] is True
    assert newest["events_inserted"] == 195 and oldest["events_inserted"] == 195
    assert _get(env, "/imports", limit=101).status_code == 422


def test_import_errors_and_audit_never_echo_log_values(env):
    canary = "CANARY-198.51.100.240"
    valid = "2026-11-06T14:00:00Z,INBOUND,BLOCK,TCP,203.0.113.9,50000,10.0.0.80,22"
    response = _import(env, _csv([valid, f"2026-11-06T14:00:01Z,INBOUND,BLOCK,TCP,{canary},50000,10.0.0.80,22"]))
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "partial"
    assert body["events_inserted"] == 1
    assert body["errors"] == ["line 2: invalid source IP address"]
    assert canary not in response.text

    with sessionmaker(bind=env.engine)() as db:
        run = db.query(FirewallImportRun).one()
        assert canary not in (run.errors_json or "")
        assert all(canary not in str((row.action, row.target, row.outcome)) for row in db.query(AuditEvent).all())


def test_oversized_upload_is_rejected_before_parsing(env, monkeypatch):
    monkeypatch.setenv("CYBERSHADOW_MAX_UPLOAD_BYTES", "200")
    get_settings.cache_clear()
    try:
        response = _import(env, SAMPLE_LOG.read_bytes())
        assert response.status_code == 413
        assert _count(env, FirewallImportRun) == 0
    finally:
        get_settings.cache_clear()


def _alert_status(env, alert_id: int, status: str, *, who: str = "admin"):
    return env.client.post(
        f"/api/v1/firewall/alerts/{alert_id}/status",
        headers=_headers(env, who),
        json={"status": status},
    )


def test_alerts_can_be_acknowledged_filtered_and_reopened(env):
    _import(env, SAMPLE_LOG.read_bytes())
    page = _get(env, "/alerts", limit=200).json()
    assert page["total"] == 7
    assert all(row["status"] == "open" for row in page["alerts"])
    assert all(row["acknowledged_at"] is None and row["acknowledged_by"] == "" for row in page["alerts"])
    target = page["alerts"][0]

    response = _alert_status(env, target["id"], "acknowledged")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "acknowledged"
    assert body["acknowledged_by"] == "root"
    assert body["acknowledged_at"]
    assert body["src_ip"] == target["src_ip"] and body["details"] == target["details"]

    acked = _get(env, "/alerts", status="acknowledged", limit=200).json()
    assert acked["total"] == 1 and acked["alerts"][0]["id"] == target["id"]
    open_page = _get(env, "/alerts", status="open", limit=200).json()
    assert open_page["total"] == 6 and all(row["status"] == "open" for row in open_page["alerts"])
    status = _get(env, "/status").json()
    assert status["alerts_total"] == 7
    assert status["alerts_open"] == 6
    assert status["alerts_acknowledged"] == 1

    with sessionmaker(bind=env.engine)() as db:
        audit = db.query(AuditEvent).filter_by(action="firewall_alert_acknowledged").one()
        assert audit.target == f"alert:{target['id']}" and audit.actor == "root"
        assert target["src_ip"] not in (audit.target + audit.action + audit.outcome)

    reopened = _alert_status(env, target["id"], "open")
    assert reopened.status_code == 200
    reopened_body = reopened.json()
    assert reopened_body["status"] == "open"
    assert reopened_body["acknowledged_at"] is None
    assert reopened_body["acknowledged_by"] == ""
    assert _get(env, "/alerts", status="open", limit=200).json()["total"] == 7
    with sessionmaker(bind=env.engine)() as db:
        assert db.query(AuditEvent).filter_by(action="firewall_alert_reopened").count() == 1


def test_alert_status_is_admin_only_and_validated(env):
    _import(env, SAMPLE_LOG.read_bytes())
    alert_id = _get(env, "/alerts", limit=1).json()["alerts"][0]["id"]

    for who in ("manager", "employee"):
        assert _alert_status(env, alert_id, "acknowledged", who=who).status_code == 403
        with sessionmaker(bind=env.engine)() as db:
            assert db.get(FirewallAlert, alert_id).status == "open"

    assert _alert_status(env, alert_id, "sideways").status_code == 422
    assert _alert_status(env, alert_id, "closed").status_code == 422
    assert _alert_status(env, 999_999, "acknowledged").status_code == 404
    assert _get(env, "/alerts", status="closed").status_code == 422
    assert env.client.post(
        f"/api/v1/firewall/alerts/{alert_id}/status", headers=_headers(env), json={},
    ).status_code == 422
    assert _alert_status(env, alert_id, "open").status_code == 200
    with sessionmaker(bind=env.engine)() as db:
        assert db.query(AuditEvent).filter_by(action="firewall_alert_acknowledged").count() == 0
        assert db.query(AuditEvent).filter_by(action="firewall_alert_reopened").count() == 0
