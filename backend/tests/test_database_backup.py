"""Tests for safe database backup and restore behavior."""

import os
import sqlite3
import subprocess
import sys
from contextlib import closing
from pathlib import Path

import pytest

from scripts.database.backup_lib import (
    DatabaseBackupError,
    create_backup,
    restore_backup,
    sqlite_database_path,
    verify_database,
)


def make_database(path: Path, username: str) -> None:
    with closing(sqlite3.connect(path)) as connection:
        connection.executescript(
            """
            CREATE TABLE schema_migrations (version TEXT PRIMARY KEY, applied_order INTEGER NOT NULL);
            CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL);
            CREATE TABLE documents (id INTEGER PRIMARY KEY, filename TEXT NOT NULL);
            CREATE TABLE chunks (id INTEGER PRIMARY KEY, content TEXT NOT NULL);
            INSERT INTO schema_migrations VALUES ('001_initial', 1);
            """
        )
        connection.execute("INSERT INTO users (username) VALUES (?)", (username,))
        connection.commit()


def usernames(path: Path) -> list[str]:
    with closing(sqlite3.connect(path)) as connection:
        return [row[0] for row in connection.execute("SELECT username FROM users ORDER BY id")]


def test_online_backup_and_restore_preserve_data_and_keep_pre_restore_snapshot(tmp_path):
    live = tmp_path / "cybershadow.db"
    snapshot = tmp_path / "backups" / "snapshot.sqlite3"
    make_database(live, "before-backup")
    with closing(sqlite3.connect(live)) as connection:
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("INSERT INTO users (username) VALUES ('wal-only-row')")
        connection.commit()

    create_backup(live, snapshot)
    assert usernames(snapshot) == ["before-backup", "wal-only-row"]

    with closing(sqlite3.connect(live)) as connection:
        connection.execute("INSERT INTO users (username) VALUES ('after-backup')")
        connection.commit()
    safety_backup = restore_backup(snapshot, live)

    assert safety_backup is not None
    assert safety_backup.is_file()
    assert usernames(safety_backup) == ["before-backup", "wal-only-row", "after-backup"]
    assert usernames(live) == ["before-backup", "wal-only-row"]
    verify_database(live)


def test_backup_refuses_to_overwrite_existing_destination(tmp_path):
    live, backup = tmp_path / "live.db", tmp_path / "backup.db"
    make_database(live, "operator")
    make_database(backup, "keep-me")

    with pytest.raises(DatabaseBackupError, match="refusing to overwrite"):
        create_backup(live, backup)
    assert usernames(backup) == ["keep-me"]


def test_restore_validates_backup_before_touching_live_database(tmp_path):
    live, invalid_backup = tmp_path / "live.db", tmp_path / "bad.db"
    make_database(live, "keep-live")
    invalid_backup.write_bytes(b"not a sqlite database")

    with pytest.raises(DatabaseBackupError):
        restore_backup(invalid_backup, live)
    assert usernames(live) == ["keep-live"]
    assert not (tmp_path / "backups").exists()


def test_database_path_only_accepts_regular_sqlite_files():
    assert sqlite_database_path("sqlite:///./data/cybershadow.db").name == "cybershadow.db"
    with pytest.raises(DatabaseBackupError, match="SQLite"):
        sqlite_database_path("postgresql://localhost/cybershadow")
    with pytest.raises(DatabaseBackupError, match="on-disk"):
        sqlite_database_path("sqlite:///:memory:")


def test_backup_and_restore_commands_round_trip_a_disposable_database(tmp_path):
    live = tmp_path / "cybershadow.db"
    snapshot = tmp_path / "backups" / "operator-backup.sqlite3"
    make_database(live, "before-cli-backup")
    repo = Path(__file__).resolve().parents[2]
    script = repo / "scripts" / "database" / "backup.py"
    env = os.environ.copy()
    env["CYBERSHADOW_DATABASE_URL"] = "sqlite:///" + live.resolve().as_posix()

    backup_result = subprocess.run(
        [sys.executable, str(script), "backup", "--output", str(snapshot)],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert backup_result.returncode == 0, backup_result.stderr
    assert "Backup verified:" in backup_result.stdout

    with closing(sqlite3.connect(live)) as connection:
        connection.execute("INSERT INTO users (username) VALUES ('after-cli-backup')")
        connection.commit()
    restore_result = subprocess.run(
        [sys.executable, str(script), "restore", str(snapshot), "--yes"],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert restore_result.returncode == 0, restore_result.stderr
    assert "Restore verified:" in restore_result.stdout
    assert "Pre-restore backup:" in restore_result.stdout
    assert usernames(live) == ["before-cli-backup"]
