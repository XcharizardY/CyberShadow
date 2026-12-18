"""Tests for whole-database SQLite encryption configuration and driver behavior."""

import sqlite3
from contextlib import closing
import importlib.util

import pytest
from sqlalchemy.engine import URL
from sqlalchemy import text
from sqlalchemy.exc import DatabaseError
from sqlalchemy.pool import QueuePool

from app import db as db_module
from app import migrations as migrations_module
from app.config import Settings
from app.migrations import apply_migrations
from app import models as _models  # noqa: F401
from scripts.database.backup_lib import DatabaseBackupError, create_backup, encrypt_database, restore_backup, verify_database


def test_enabled_sqlcipher_fails_closed_when_driver_is_missing(monkeypatch, tmp_path):
    if importlib.util.find_spec("sqlcipher3") is not None:
        pytest.skip("sqlcipher3 is installed")
    database_url = URL.create("sqlite", database=str(tmp_path / "protected.db")).render_as_string(hide_password=False)
    settings = Settings(database_url=database_url, sqlite_encryption_enabled=True, sqlite_encryption_secret="database-test-key-" + "x" * 40)
    monkeypatch.setattr(db_module, "get_settings", lambda: settings)
    with pytest.raises(RuntimeError, match="sqlcipher3 driver is unavailable"):
        db_module._engine()


def test_sqlalchemy_engine_creates_encrypted_database_and_rejects_wrong_key(monkeypatch, tmp_path):
    pytest.importorskip("sqlcipher3")
    database_path = tmp_path / "orm-encrypted.db"
    database_url = URL.create("sqlite", database=str(database_path)).render_as_string(hide_password=False)
    key = "sqlalchemy-database-test-key-" + "x" * 40
    settings = Settings(database_url=database_url, initialize_database=True, sqlite_encryption_enabled=True, sqlite_encryption_secret=key,
                        storage_encryption_enabled=True, storage_encryption_secret="content-encryption-test-key-" + "z" * 40)
    monkeypatch.setattr(db_module, "get_settings", lambda: settings)
    monkeypatch.setattr(migrations_module, "get_settings", lambda: settings)

    engine = db_module._engine()
    try:
        # pysqlcipher's default SingletonThreadPool closes connections once more than five threads exist, which the API's
        # request and indexing worker threads exceed; the engine must use a pool that never closes a checked-out connection.
        assert isinstance(engine.pool, QueuePool)
        apply_migrations(engine)
        with engine.connect() as connection:
            assert connection.execute(text("SELECT count(*) FROM users")).scalar_one() == 0
            assert connection.execute(text("SELECT count(*) FROM schema_migrations WHERE version='011_encrypt_company_content'")).scalar_one() == 1
    finally:
        engine.dispose()

    with closing(sqlite3.connect(database_path)) as connection, pytest.raises(sqlite3.DatabaseError):
        connection.execute("SELECT name FROM sqlite_master").fetchall()

    wrong_settings = settings.model_copy(update={"sqlite_encryption_secret": "wrong-database-test-key-" + "y" * 40})
    monkeypatch.setattr(db_module, "get_settings", lambda: wrong_settings)
    wrong_engine = db_module._engine()
    try:
        with pytest.raises(DatabaseError):
            with wrong_engine.connect() as connection:
                connection.execute(text("SELECT count(*) FROM users")).scalar_one()
    finally:
        wrong_engine.dispose()


def test_sqlcipher_encrypts_database_and_keeps_backups_encrypted(tmp_path):
    pytest.importorskip("sqlcipher3")
    source = tmp_path / "plain.db"
    encrypted = tmp_path / "protected.db"
    backup = tmp_path / "protected-backup.db"
    with closing(sqlite3.connect(source)) as connection:
        connection.executescript(
            """
            CREATE TABLE schema_migrations (version TEXT PRIMARY KEY, applied_order INTEGER NOT NULL);
            CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL);
            CREATE TABLE documents (id INTEGER PRIMARY KEY, filename TEXT NOT NULL);
            CREATE TABLE chunks (id INTEGER PRIMARY KEY, content TEXT NOT NULL);
            INSERT INTO schema_migrations VALUES ('001_initial', 1);
            INSERT INTO users VALUES (1, 'employee');
            INSERT INTO documents VALUES (1, 'salary-policy.md');
            INSERT INTO chunks VALUES (1, 'private company text');
            """
        )

    key = "database-encryption-test-key-" + "x" * 40
    encrypt_database(source, encrypted, key)
    verify_database(encrypted, encrypted=True, secret=key)
    with closing(sqlite3.connect(encrypted)) as connection, pytest.raises(sqlite3.DatabaseError):
        connection.execute("SELECT name FROM sqlite_master").fetchall()

    create_backup(encrypted, backup, encrypted=True, secret=key)
    verify_database(backup, encrypted=True, secret=key)
    safety = restore_backup(backup, encrypted, encrypted=True, secret=key)
    assert safety is not None and safety.is_file()
    verify_database(encrypted, encrypted=True, secret=key)
    with pytest.raises(DatabaseBackupError, match="Could not read SQLite database"):
        verify_database(encrypted, encrypted=True, secret="wrong-key-" + "y" * 40)

    # Conversion is copy-only: the original database is retained for rollback until the operator verifies the cutover.
    with closing(sqlite3.connect(source)) as connection:
        assert connection.execute("SELECT content FROM chunks").fetchone() == ("private company text",)
