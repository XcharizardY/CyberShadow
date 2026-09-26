"""SQLite pragmas that keep concurrent reads and imports from failing with "database is locked"."""
import os
from types import SimpleNamespace

os.environ.setdefault("CYBERSHADOW_DATABASE_URL", "sqlite:///:memory:")

from sqlalchemy import create_engine

from app.db import SQLITE_BUSY_TIMEOUT_MS, enable_sqlite_foreign_keys


def _pragmas(engine):
    with engine.connect() as connection:
        busy_timeout = connection.exec_driver_sql("PRAGMA busy_timeout").scalar()
        journal_mode = connection.exec_driver_sql("PRAGMA journal_mode").scalar()
        foreign_keys = connection.exec_driver_sql("PRAGMA foreign_keys").scalar()
    return busy_timeout, journal_mode, foreign_keys


def test_sqlite_connections_set_busy_timeout_and_keep_wal_opt_in(tmp_path, monkeypatch):
    from app import db as db_module

    monkeypatch.setattr(db_module, "get_settings", lambda: SimpleNamespace(sqlite_wal_enabled=False))
    engine = create_engine(f"sqlite:///{tmp_path / 'default.db'}")
    enable_sqlite_foreign_keys(engine)
    try:
        assert _pragmas(engine) == (SQLITE_BUSY_TIMEOUT_MS, "delete", 1)
    finally:
        engine.dispose()


def test_wal_is_enabled_only_when_requested_for_a_database_file(tmp_path, monkeypatch):
    from app import db as db_module

    monkeypatch.setattr(db_module, "get_settings", lambda: SimpleNamespace(sqlite_wal_enabled=True))
    engine = create_engine(f"sqlite:///{tmp_path / 'wal.db'}")
    enable_sqlite_foreign_keys(engine)
    try:
        assert _pragmas(engine)[1] == "wal"
    finally:
        engine.dispose()

    memory = create_engine("sqlite:///:memory:")
    enable_sqlite_foreign_keys(memory)
    try:
        assert _pragmas(memory)[1] == "memory"
    finally:
        memory.dispose()
