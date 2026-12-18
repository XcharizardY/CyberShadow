"""SQLAlchemy engine setup, SQLite safety hooks, and request-scoped sessions."""

from pathlib import Path
from sqlalchemy import create_engine, event
from sqlalchemy.engine import URL, make_url
from sqlalchemy.orm import DeclarativeBase, sessionmaker
from sqlalchemy.pool import QueuePool
from .config import get_settings


class Base(DeclarativeBase):
    pass


SQLITE_BUSY_TIMEOUT_MS = 30_000
PROJECT_ROOT = Path(__file__).resolve().parents[2]


def resolve_database_url(database_url: str, *, initialize: bool = False, root: Path | None = None) -> str:
    """Resolve relative SQLite paths against the checkout and refuse to create a missing database by accident.

    Relative paths in configuration are anchored to the project root, not the process working directory, so starting
    uvicorn from backend/ cannot open or create a second database under backend/data. A missing on-disk file is an
    error unless the caller explicitly opted into initialization.
    """
    parsed = make_url(database_url)
    if parsed.get_backend_name() != "sqlite":
        return database_url
    database = parsed.database
    if not database or database == ":memory:" or database.startswith("file:"):
        return database_url
    path = Path(database).expanduser()
    if not path.is_absolute():
        path = ((root or PROJECT_ROOT) / path).resolve()
    if not path.exists():
        if not initialize:
            raise RuntimeError(
                f"Database file not found: {path}. Refusing to create a new empty database. "
                "Check CYBERSHADOW_DATABASE_URL and the working directory; to create a first database deliberately, "
                "run `python -m app.init_db` (or set CYBERSHADOW_INITIALIZE_DATABASE=1 for that startup only)."
            )
        path.parent.mkdir(parents=True, exist_ok=True)
    resolved = parsed.set(database=str(path))
    return resolved.render_as_string(hide_password=False)


def enable_sqlite_foreign_keys(target) -> None:
    """SQLite ignores FOREIGN KEY constraints (including ON DELETE CASCADE) unless enabled on every connection.

    The same hook sets the per-connection busy timeout (a long import must not fail other requests with "database is
    locked" after the 5-second driver default) and, when enabled and the database is a file, write-ahead logging."""
    if target.dialect.name != "sqlite":
        return
    database = target.url.database
    use_wal = get_settings().sqlite_wal_enabled and bool(database) and database != ":memory:" and not database.startswith("file:")

    @event.listens_for(target, "connect")
    def _enable(dbapi_connection, _record):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.execute(f"PRAGMA busy_timeout={SQLITE_BUSY_TIMEOUT_MS}")
        if use_wal:
            cursor.execute("PRAGMA journal_mode=WAL")
        cursor.close()


def _engine():
    settings = get_settings()
    url = resolve_database_url(settings.database_url, initialize=settings.initialize_database)
    parsed = make_url(url)
    is_sqlite = parsed.get_backend_name() == "sqlite"
    if settings.sqlite_encryption_enabled:
        if parsed.query or not parsed.database or parsed.database == ":memory:" or parsed.database.startswith("file:"):
            raise RuntimeError("SQLCipher requires CYBERSHADOW_DATABASE_URL to be a regular on-disk SQLite path without URI options")
        try:
            import sqlcipher3  # noqa: F401
        except ImportError as exc:
            raise RuntimeError("Whole-database encryption is enabled, but the sqlcipher3 driver is unavailable; install backend requirements") from exc
        url = URL.create("sqlite+pysqlcipher", username="", password=settings.sqlite_encryption_secret, database=parsed.database)
        # The pysqlcipher dialect defaults to SingletonThreadPool, which closes an arbitrary connection once more than
        # five thread identities exist. The API runs sync endpoints and indexing jobs on a worker pool, so that default
        # can close a connection another request is using (or crash inside SQLCipher). QueuePool keeps every checked-out
        # connection with a single borrower, while check_same_thread=False lets it move between worker threads.
        created = create_engine(url, poolclass=QueuePool, connect_args={"check_same_thread": False})
    else:
        created = create_engine(url, connect_args={"check_same_thread": False} if is_sqlite else {})
    enable_sqlite_foreign_keys(created)
    return created


engine = _engine()
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
