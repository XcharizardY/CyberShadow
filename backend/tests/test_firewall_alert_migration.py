"""Migration 021: legacy firewall alerts gain an open acknowledgement state in place."""
from sqlalchemy import create_engine, inspect, text

from app.migrations import _add_firewall_alert_status, apply_migrations


def test_legacy_alert_table_is_upgraded_and_repaired_idempotently():
    engine = create_engine("sqlite:///:memory:")
    with engine.begin() as connection:
        connection.execute(text("CREATE TABLE users (id INTEGER PRIMARY KEY)"))
        connection.execute(text(
            "CREATE TABLE firewall_alerts ("
            "id INTEGER PRIMARY KEY, occurred_at DATETIME NOT NULL, rule VARCHAR(40) NOT NULL, "
            "severity VARCHAR(10) NOT NULL, src_ip VARCHAR(45) NOT NULL, details VARCHAR(500) NOT NULL)"
        ))
        connection.execute(text(
            "INSERT INTO firewall_alerts (occurred_at, rule, severity, src_ip, details) "
            "VALUES ('2026-11-01 10:00:00', 'blocked_burst', 'high', '198.51.100.77', 'evidence')"
        ))

        _add_firewall_alert_status(connection)
        _add_firewall_alert_status(connection)

        columns = {column["name"] for column in inspect(connection).get_columns("firewall_alerts")}
        assert {"status", "acknowledged_at", "acknowledged_by", "acknowledged_by_id"} <= columns
        row = connection.execute(text(
            "SELECT status, acknowledged_at, acknowledged_by, acknowledged_by_id FROM firewall_alerts"
        )).one()
        assert tuple(row) == ("open", None, "", None)
        indexes = {item[1] for item in connection.execute(text("PRAGMA index_list('firewall_alerts')"))}
        assert {"ix_firewall_alerts_status", "ix_firewall_alerts_status_time"} <= indexes


def test_fresh_schema_includes_the_alert_status_columns():
    engine = create_engine("sqlite:///:memory:")
    apply_migrations(engine)
    with engine.connect() as connection:
        columns = {column["name"] for column in inspect(connection).get_columns("firewall_alerts")}
    assert {"status", "acknowledged_at", "acknowledged_by", "acknowledged_by_id"} <= columns
