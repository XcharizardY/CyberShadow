"""Migration 017: audit-log and MCP-token lookups are indexed, on fresh and on upgraded databases."""
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.pool import StaticPool

from app.migrations import apply_migrations

MIGRATION = "017_audit_and_token_indexes"
EXPECTED = {
    "audit_events": {"ix_audit_events_created_at": ["created_at"]},
    "mcp_tokens": {"ix_mcp_tokens_user_id": ["user_id"], "ix_mcp_tokens_expires_at": ["expires_at"]},
}


def _engine():
    return create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False}, poolclass=StaticPool)


def _indexes(engine, table: str) -> dict[str, list[str]]:
    return {index["name"]: index["column_names"] for index in inspect(engine).get_indexes(table)}


def _assert_expected_indexes(engine) -> None:
    for table, expected in EXPECTED.items():
        present = _indexes(engine, table)
        for name, columns in expected.items():
            assert present.get(name) == columns, f"{table}.{name} missing or on the wrong columns: {present}"


def test_fresh_database_has_the_indexes_and_records_the_migration():
    engine = _engine()
    apply_migrations(engine)
    _assert_expected_indexes(engine)
    with engine.connect() as connection:
        applied = {row[0] for row in connection.execute(text("SELECT version FROM schema_migrations"))}
    assert MIGRATION in applied
    engine.dispose()


def test_upgrading_a_database_that_lacks_the_indexes_adds_them():
    engine = _engine()
    apply_migrations(engine)
    with engine.begin() as connection:
        for names in EXPECTED.values():
            for name in names:
                connection.execute(text(f"DROP INDEX {name}"))
        connection.execute(text("DELETE FROM schema_migrations WHERE version = :version"), {"version": MIGRATION})
    for table, expected in EXPECTED.items():
        assert not set(expected) & set(_indexes(engine, table))
    apply_migrations(engine)
    _assert_expected_indexes(engine)
    engine.dispose()


def test_migrations_are_idempotent():
    engine = _engine()
    apply_migrations(engine)
    apply_migrations(engine)
    _assert_expected_indexes(engine)
    engine.dispose()
