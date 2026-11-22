"""Create or restore a consistent SQLite database snapshot.

Examples (run from the repository root)::

    python scripts/database/backup.py backup
    python scripts/database/backup.py backup --output data/backups/before-upgrade.sqlite3
    python scripts/database/backup.py restore data/backups/before-upgrade.sqlite3 --yes

Stop the API before restoring. A restore automatically creates a separate snapshot
of the current database before replacing it.
"""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "backend"))

from app.config import get_settings  # noqa: E402
from backup_lib import (  # noqa: E402
    DatabaseBackupError,
    create_backup,
    default_backup_path,
    restore_backup,
    sqlite_database_path,
)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    subparsers = parser.add_subparsers(dest="command", required=True)
    backup_parser = subparsers.add_parser("backup", help="create a verified online SQLite snapshot")
    backup_parser.add_argument("--output", type=Path, help="new backup path; defaults to data/backups/cybershadow-<UTC timestamp>.sqlite3")
    restore_parser = subparsers.add_parser("restore", help="replace the configured database from a verified backup")
    restore_parser.add_argument("backup", type=Path, help="path to a verified SQLite backup")
    restore_parser.add_argument("--yes", action="store_true", help="confirm database replacement")
    arguments = parser.parse_args()

    try:
        settings = get_settings()
        database = sqlite_database_path(settings.database_url)
        encryption = {"encrypted": settings.sqlite_encryption_enabled, "secret": settings.sqlite_encryption_secret}
        if arguments.command == "backup":
            destination = (arguments.output or default_backup_path(database)).resolve()
            created = create_backup(database, destination, **encryption)
            print(f"Backup verified: {created} ({created.stat().st_size} bytes)")
            return 0

        if not arguments.yes:
            parser.error("restore replaces the configured database; stop the API and pass --yes to confirm")
        safety_backup = restore_backup(arguments.backup, database, **encryption)
        print(f"Restore verified: {database}")
        if safety_backup:
            print(f"Pre-restore backup: {safety_backup}")
        return 0
    except (DatabaseBackupError, OSError) as exc:
        print(f"Database backup/restore failed: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
