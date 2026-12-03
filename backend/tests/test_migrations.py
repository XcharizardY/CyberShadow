"""Tests that schema migrations are repeatable and preserve existing database records."""

from sqlalchemy import create_engine, inspect, text
from app.migrations import apply_migrations


def test_migrations_create_and_record_current_schema():
    engine = create_engine("sqlite:///:memory:")
    apply_migrations(engine)
    names = set(inspect(engine).get_table_names())
    assert {"schema_migrations", "indexing_jobs", "document_acls", "documents", "document_change_requests", "group_chats", "direct_chats", "direct_chat_messages", "group_chat_read_states", "direct_chat_read_states", "company_invitations", "company_invitation_groups"} <= names
    apply_migrations(engine)  # idempotent


def test_migration_028_adds_edit_and_delete_metadata_to_existing_chat_tables():
    engine = create_engine("sqlite:///:memory:")
    apply_migrations(engine)
    with engine.begin() as connection:
        connection.execute(text("ALTER TABLE chat_messages DROP COLUMN edited_at"))
        connection.execute(text("ALTER TABLE chat_messages DROP COLUMN deleted_at"))
        connection.execute(text("ALTER TABLE direct_chat_messages DROP COLUMN edited_at"))
        connection.execute(text("ALTER TABLE direct_chat_messages DROP COLUMN deleted_at"))
        connection.execute(text("DELETE FROM schema_migrations WHERE version = '028_chat_message_mutations'"))
    apply_migrations(engine)
    for table in ("chat_messages", "direct_chat_messages"):
        columns = {column["name"] for column in inspect(engine).get_columns(table)}
        assert {"edited_at", "deleted_at"} <= columns
    apply_migrations(engine)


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


def test_migration_029_backfills_legacy_chat_document_links_and_skips_orphans():
    engine = create_engine("sqlite:///:memory:")
    apply_migrations(engine)
    with engine.begin() as connection:
        connection.execute(text(
            "INSERT INTO users (username, password_hash, role, active, session_version) "
            "VALUES ('legacy-one', 'x', 'employee', 1, 0), ('legacy-two', 'x', 'employee', 1, 0)"
        ))
        connection.execute(text("INSERT INTO sources (name, kind) VALUES ('legacy-source', 'upload')"))
        connection.execute(text(
            "INSERT INTO documents (source_id, filename, content_type, content_hash, text, status, allowed_roles) "
            "VALUES (1, 'legacy.md', 'text/markdown', 'hash', 'text', 'indexed', 'employee')"
        ))
        connection.execute(text("INSERT INTO groups (name) VALUES ('legacy-chat')"))
        connection.execute(text("INSERT INTO group_chats (group_id) VALUES (1)"))
        connection.execute(text(
            "INSERT INTO chat_messages (chat_id, sender_id, sender_username, body, document_id) "
            "VALUES (1, 1, 'legacy-one', 'linked', 1), (1, 1, 'legacy-one', 'orphaned', 999)"
        ))
        connection.execute(text("INSERT INTO direct_chats (low_user_id, high_user_id) VALUES (1, 2)"))
        connection.execute(text(
            "INSERT INTO direct_chat_messages (chat_id, sender_id, sender_username, body, document_id) "
            "VALUES (1, 1, 'legacy-one', 'linked', 1), (1, 1, 'legacy-one', 'orphaned', 999)"
        ))
        connection.execute(text("DELETE FROM chat_message_documents"))
        connection.execute(text("DELETE FROM direct_chat_message_documents"))
        connection.execute(text("DELETE FROM schema_migrations WHERE version = '029_chat_message_documents'"))
    apply_migrations(engine)
    with engine.connect() as connection:
        assert connection.execute(text(
            "SELECT document_id FROM chat_message_documents WHERE message_id = 1"
        )).scalar_one() == 1
        assert connection.execute(text(
            "SELECT COUNT(*) FROM chat_message_documents WHERE message_id = 2"
        )).scalar_one() == 0
        assert connection.execute(text(
            "SELECT document_id FROM direct_chat_message_documents WHERE message_id = 1"
        )).scalar_one() == 1
        assert connection.execute(text(
            "SELECT COUNT(*) FROM direct_chat_message_documents WHERE message_id = 2"
        )).scalar_one() == 0


def test_migration_026_starts_existing_chat_members_at_the_latest_message():
    engine = create_engine("sqlite:///:memory:")
    apply_migrations(engine)
    with engine.begin() as connection:
        connection.execute(text("INSERT INTO users (username, password_hash, role, active, session_version) VALUES ('read-one', 'x', 'employee', 1, 0), ('read-two', 'x', 'employee', 1, 0)"))
        connection.execute(text("INSERT INTO groups (name) VALUES ('read-group')"))
        connection.execute(text("INSERT INTO group_chats (group_id) VALUES (1)"))
        connection.execute(text("INSERT INTO user_groups (user_id, group_id) VALUES (1, 1), (2, 1)"))
        connection.execute(text("INSERT INTO chat_messages (chat_id, sender_id, sender_username, body) VALUES (1, 1, 'read-one', 'legacy-1'), (1, 2, 'read-two', 'legacy-2')"))
        connection.execute(text("INSERT INTO direct_chats (low_user_id, high_user_id) VALUES (1, 2)"))
        connection.execute(text("INSERT INTO direct_chat_messages (chat_id, sender_id, sender_username, body) VALUES (1, 1, 'read-one', 'legacy-dm')"))
        connection.execute(text("DELETE FROM group_chat_read_states"))
        connection.execute(text("DELETE FROM direct_chat_read_states"))
        connection.execute(text("DELETE FROM schema_migrations WHERE version = '026_chat_read_states'"))
    apply_migrations(engine)
    with engine.connect() as connection:
        assert connection.execute(text("SELECT last_read_message_id FROM group_chat_read_states WHERE user_id=1 AND chat_id=1")).scalar_one() == 2
        assert connection.execute(text("SELECT last_read_message_id FROM group_chat_read_states WHERE user_id=2 AND chat_id=1")).scalar_one() == 2
        assert connection.execute(text("SELECT COUNT(*) FROM direct_chat_read_states WHERE last_read_message_id=1")).scalar_one() == 2
