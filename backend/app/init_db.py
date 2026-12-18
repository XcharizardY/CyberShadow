"""Explicitly create and migrate a new database.

Usage: python -m app.init_db

The API refuses to create a missing database during ordinary startup. Run this once for a fresh workspace, or set
CYBERSHADOW_INITIALIZE_DATABASE=1 for a single provisioning start. An existing database is migrated in place; the
command never deletes data.
"""

from __future__ import annotations

import os


def main() -> int:
    os.environ["CYBERSHADOW_INITIALIZE_DATABASE"] = "1"
    from .config import get_settings
    from .db import engine
    from .migrations import apply_migrations

    get_settings.cache_clear()
    settings = get_settings()
    settings.validate_for_runtime()
    apply_migrations(engine)
    print(f"Database ready: {engine.url.database}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
