"""Tests that schema migrations are repeatable and preserve existing database records."""

from sqlalchemy import create_engine, inspect, text
from app.migrations import apply_migrations


def test_migrations_create_and_record_current_schema():
    engine = create_engine("sqlite:///:memory:")
    apply_migrations(engine)
    names = set(inspect(engine).get_table_names())
    assert {"schema_migrations", "indexing_jobs", "document_acls", "documents", "document_change_requests", "group_chats", "direct_chats", "direct_chat_messages"} <= names
    apply_migrations(engine)  # idempotent


def test_migration_003_upgrades_a_legacy_chunks_table():
    engine = create_engine("sqlite:///:memory:")
    apply_migrations(engine)
    with engine.begin() as connection:  # simulate a database created before embedding_model existed
        connection.execute(text("ALTER TABLE chunks DROP COLUMN embedding_model"))
        connection.execute(text("DELETE FROM schema_migrations WHERE version = '003_chunk_embedding_model'"))
    assert "embedding_model" not in {column["name"] for column in inspect(engine).get_columns("chunks")}
    apply_migrations(engine)
    assert "embedding_model" in {column["name"] for column in inspect(engine).get_columns("chunks")}


def test_migration_009_upgrades_legacy_users_with_session_versions():
    engine = create_engine("sqlite:///:memory:")
    apply_migrations(engine)
    with engine.begin() as connection:
        connection.execute(text("ALTER TABLE users DROP COLUMN session_version"))
        connection.execute(text("DELETE FROM schema_migrations WHERE version = '009_user_session_version'"))
    assert "session_version" not in {column["name"] for column in inspect(engine).get_columns("users")}
    apply_migrations(engine)
    assert "session_version" in {column["name"] for column in inspect(engine).get_columns("users")}


def test_migration_023_upgrades_legacy_users_with_temporary_access():
    engine = create_engine("sqlite:///:memory:")
    apply_migrations(engine)
    with engine.begin() as connection:
        connection.execute(text("DROP INDEX IF EXISTS ix_users_expires_at"))
        connection.execute(text("ALTER TABLE users DROP COLUMN expires_at"))
        connection.execute(text("ALTER TABLE users DROP COLUMN temporary_role"))
        connection.execute(text("DELETE FROM schema_migrations WHERE version = '023_user_temporary_access'"))
    assert not {"temporary_role", "expires_at"} & {column["name"] for column in inspect(engine).get_columns("users")}
    apply_migrations(engine)
    columns = {column["name"] for column in inspect(engine).get_columns("users")}
    assert {"temporary_role", "expires_at"} <= columns
    assert "ix_users_expires_at" in {index["name"] for index in inspect(engine).get_indexes("users")}


def test_migration_025_upgrades_legacy_users_for_external_sign_in():
    engine = create_engine("sqlite:///:memory:")
    apply_migrations(engine)
    with engine.begin() as connection:
        connection.execute(text("DROP TABLE user_identities"))
        connection.execute(text("DROP INDEX IF EXISTS ix_users_email"))
        connection.execute(text("ALTER TABLE users DROP COLUMN email"))
        connection.execute(text("DELETE FROM schema_migrations WHERE version = '025_external_sign_in'"))
    apply_migrations(engine)
    assert "email" in {column["name"] for column in inspect(engine).get_columns("users")}
    assert "user_identities" in set(inspect(engine).get_table_names())
    assert "ix_users_email" in {index["name"] for index in inspect(engine).get_indexes("users")}


def test_migration_012_backfills_private_rooms_for_existing_groups():
    engine = create_engine("sqlite:///:memory:")
    apply_migrations(engine)
    with engine.begin() as connection:
        connection.execute(text("INSERT INTO groups (name) VALUES ('legacy-finance')"))
        connection.execute(text("DELETE FROM schema_migrations WHERE version = '012_group_chat'"))
    apply_migrations(engine)
    with engine.connect() as connection:
        group_id = connection.execute(text("SELECT id FROM groups WHERE name = 'legacy-finance'")).scalar_one()
        chat_group_id = connection.execute(text("SELECT group_id FROM group_chats WHERE group_id = :id"), {"id": group_id}).scalar_one()
        assert chat_group_id == group_id
        assert connection.execute(text("SELECT version FROM schema_migrations WHERE version = '012_group_chat'")).scalar_one()
