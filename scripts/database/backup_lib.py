"""Safe SQLite snapshot and restore helpers for the single-process deployment."""
from __future__ import annotations

import os
import shutil
import sqlite3
import tempfile
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy.engine import make_url

REQUIRED_TABLES = {"schema_migrations", "users", "documents", "chunks"}


class DatabaseBackupError(RuntimeError):
    """A database file cannot safely be backed up or restored."""


def sqlite_database_path(database_url: str) -> Path:
    """Return the configured on-disk SQLite path; reject memory and other database types."""
    try:
        url = make_url(database_url)
    except Exception as exc:
        raise DatabaseBackupError("CYBERSHADOW_DATABASE_URL is not a valid SQLAlchemy URL") from exc
    if url.get_backend_name() != "sqlite":
        raise DatabaseBackupError("Database backup currently supports on-disk SQLite databases only")
    database = url.database
    if not database or database == ":memory:" or database.startswith("file:") or url.query:
        raise DatabaseBackupError("Database backup requires a regular on-disk SQLite database path")
    return Path(database).expanduser().resolve()


def _driver(encrypted: bool):
    if not encrypted:
        return sqlite3
    try:
        import sqlcipher3
    except ImportError as exc:
        raise DatabaseBackupError("SQLCipher is enabled but sqlcipher3 is unavailable; install backend requirements") from exc
    return sqlcipher3


def _sql_string(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def _connect_readonly(path: Path, *, encrypted: bool = False, secret: str = ""):
    driver = _driver(encrypted)
    connection = driver.connect(path.as_uri() + "?mode=ro", uri=True, timeout=30)
    if encrypted:
        connection.execute(f"PRAGMA key = {_sql_string(secret)}")
    return connection


def verify_database(path: Path, *, encrypted: bool = False, secret: str = "") -> None:
    """Check SQLite integrity and that this is a CyberShadow database."""
    if not path.is_file():
        raise DatabaseBackupError(f"Database file does not exist: {path}")
    try:
        with closing(_connect_readonly(path, encrypted=encrypted, secret=secret)) as connection:
            result = connection.execute("PRAGMA integrity_check").fetchone()
            if result != ("ok",):
                raise DatabaseBackupError(f"SQLite integrity check failed: {result[0] if result else 'no result'}")
            tables = {
                row[0]
                for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")
            }
    except Exception as exc:
        if isinstance(exc, DatabaseBackupError):
            raise
        raise DatabaseBackupError(f"Could not read SQLite database {path}: {exc}") from exc
    missing = REQUIRED_TABLES - tables
    if missing:
        raise DatabaseBackupError(f"Not a complete CyberShadow database; missing tables: {', '.join(sorted(missing))}")


def _temporary_path(directory: Path, prefix: str) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(prefix=prefix, suffix=".tmp", dir=directory, delete=False) as handle:
        return Path(handle.name)


def _copy_snapshot(source_path: Path, destination_path: Path, *, encrypted: bool = False, secret: str = "") -> None:
    """Write a transactionally consistent SQLite snapshot to a new file."""
    temporary = _temporary_path(destination_path.parent, f".{destination_path.name}.")
    try:
        driver = _driver(encrypted)
        with closing(_connect_readonly(source_path, encrypted=encrypted, secret=secret)) as source, closing(driver.connect(str(temporary), timeout=30)) as destination:
            if encrypted:
                destination.execute(f"PRAGMA key = {_sql_string(secret)}")
            source.backup(destination)
        verify_database(temporary, encrypted=encrypted, secret=secret)
        os.replace(temporary, destination_path)
    finally:
        temporary.unlink(missing_ok=True)
        Path(str(temporary) + "-journal").unlink(missing_ok=True)


def create_backup(source: Path, destination: Path, *, encrypted: bool = False, secret: str = "") -> Path:
    """Create an integrity-checked, consistent backup without modifying the live database."""
    source = source.expanduser().resolve()
    destination = destination.expanduser().resolve()
    if source == destination:
        raise DatabaseBackupError("Backup destination must differ from the live database")
    if destination.exists():
        raise DatabaseBackupError(f"Backup already exists; refusing to overwrite it: {destination}")
    verify_database(source, encrypted=encrypted, secret=secret)
    _copy_snapshot(source, destination, encrypted=encrypted, secret=secret)
    return destination


def default_backup_path(database_path: Path, *, now: datetime | None = None) -> Path:
    now = now or datetime.now(timezone.utc)
    stamp = now.astimezone(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    return database_path.parent / "backups" / f"cybershadow-{stamp}.sqlite3"


def restore_backup(backup: Path, database: Path, *, encrypted: bool = False, secret: str = "") -> Path | None:
    """Validate and atomically restore a backup, first snapshotting any current database."""
    backup = backup.expanduser().resolve()
    database = database.expanduser().resolve()
    if backup == database:
        raise DatabaseBackupError("Restore source must differ from the configured live database")
    verify_database(backup, encrypted=encrypted, secret=secret)

    safety_backup = None
    if database.exists():
        safety_backup = default_backup_path(database)
        create_backup(database, safety_backup, encrypted=encrypted, secret=secret)

    temporary = _temporary_path(database.parent, f".{database.name}.restore.")
    try:
        shutil.copyfile(backup, temporary)
        verify_database(temporary, encrypted=encrypted, secret=secret)
        if database.exists():
            shutil.copystat(database, temporary)
        # Replace is atomic on the same filesystem. Stop the API before running restore so
        # no process can hold SQLite connections or recreate WAL sidecars during this step.
        os.replace(temporary, database)
        Path(str(database) + "-wal").unlink(missing_ok=True)
        Path(str(database) + "-shm").unlink(missing_ok=True)
    finally:
        temporary.unlink(missing_ok=True)
        Path(str(temporary) + "-journal").unlink(missing_ok=True)
    verify_database(database, encrypted=encrypted, secret=secret)
    return safety_backup


def encrypt_database(source: Path, destination: Path, secret: str) -> Path:
    """Create a verified SQLCipher copy of a plaintext SQLite database; leave the source untouched."""
    source = source.expanduser().resolve()
    destination = destination.expanduser().resolve()
    if source == destination:
        raise DatabaseBackupError("Encrypted destination must differ from the plaintext source")
    if destination.exists():
        raise DatabaseBackupError(f"Encrypted destination already exists; refusing to overwrite it: {destination}")
    if len(secret) < 32:
        raise DatabaseBackupError("A separate database encryption secret of at least 32 characters is required")
    verify_database(source)
    driver = _driver(True)
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = _temporary_path(destination.parent, f".{destination.name}.encrypt.")
    try:
        with closing(driver.connect(str(source), timeout=30)) as connection:
            connection.execute(f"ATTACH DATABASE {_sql_string(str(temporary))} AS encrypted KEY {_sql_string(secret)}")
            connection.execute("SELECT sqlcipher_export('encrypted')")
            connection.execute("DETACH DATABASE encrypted")
        verify_database(temporary, encrypted=True, secret=secret)
        os.replace(temporary, destination)
    finally:
        temporary.unlink(missing_ok=True)
        for suffix in ("-journal", "-wal", "-shm"):
            Path(str(temporary) + suffix).unlink(missing_ok=True)
    verify_database(destination, encrypted=True, secret=secret)
    return destination
