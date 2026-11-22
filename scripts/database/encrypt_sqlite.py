"""Create an encrypted SQLCipher copy of the configured plaintext SQLite database.

Stop the API before running. The source is left untouched; verify the new copy before
pointing CYBERSHADOW_DATABASE_URL at it and enabling whole-database encryption.
"""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "backend"))

from app.config import get_settings  # noqa: E402
from backup_lib import DatabaseBackupError, encrypt_database, sqlite_database_path  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--output", type=Path, help="new encrypted database path; source is never overwritten")
    arguments = parser.parse_args()
    try:
        settings = get_settings()
        source = sqlite_database_path(settings.database_url)
        if settings.sqlite_encryption_enabled:
            parser.error("The configured database is already marked encrypted; choose a plaintext source URL for conversion")
        if not settings.sqlite_encryption_secret:
            raise DatabaseBackupError("Set CYBERSHADOW_SQLITE_ENCRYPTION_SECRET before converting")
        destination = (arguments.output or source.with_name(source.stem + "-encrypted" + source.suffix)).resolve()
        result = encrypt_database(source, destination, settings.sqlite_encryption_secret)
        print(f"Encrypted database created and verified: {result}")
        print("The plaintext source remains unchanged. Stop the service, update CYBERSHADOW_DATABASE_URL and enable CYBERSHADOW_SQLITE_ENCRYPTION_ENABLED=1 before restarting.")
        return 0
    except (DatabaseBackupError, OSError) as exc:
        print(f"Database encryption failed: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
