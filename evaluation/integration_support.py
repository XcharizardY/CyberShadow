"""Shared helpers for runtime validation and gated integration tests."""
from __future__ import annotations

import os
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

DATASET = Path(__file__).parent / "datasets" / "company_v1"


@dataclass
class RuntimeFixture:
    engine: object
    session_factory: sessionmaker
    employee: object
    admin: object
    employee_token: str
    admin_token: str
    employee_mcp_token: str
    admin_mcp_token: str
    vacation_document_id: int


def seed_company_v1(db, provider) -> dict[str, int]:
    from app.ingestion import index_upload

    ids: dict[str, int] = {}
    for path in sorted(DATASET.rglob("*.md")):
        roles = ["employee", "manager", "admin"] if "confidential" not in path.name else ["admin"]
        document, _ = index_upload(
            db,
            path.name,
            "text/markdown",
            path.read_bytes(),
            f"company_v1/{path.parent.name}",
            roles,
            provider,
        )
        ids[path.relative_to(DATASET).as_posix()] = document.id
    return ids


@contextmanager
def isolated_runtime():
    """Provision an in-memory database with company_v1 indexed by the active embedding provider."""
    from app.config import get_settings
    from app.embeddings import get_embedding_provider
    from app.migrations import apply_migrations
    from app.models import User
    from app.security import hash_password, mcp_token_for, token_for

    prior_db = os.environ.get("CYBERSHADOW_DATABASE_URL")
    os.environ["CYBERSHADOW_DATABASE_URL"] = "sqlite:///:memory:"
    get_settings.cache_clear()

    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
    apply_migrations(engine)
    session_factory = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    db = session_factory()
    try:
        employee = User(username="runtime-employee", password_hash=hash_password("runtime-test-password-1"), role="employee")
        admin = User(username="runtime-admin", password_hash=hash_password("runtime-test-password-2"), role="admin")
        db.add_all([employee, admin])
        db.commit()
        db.refresh(employee)
        db.refresh(admin)
        ids = seed_company_v1(db, get_embedding_provider(get_settings()))
        fixture = RuntimeFixture(
            engine=engine,
            session_factory=session_factory,
            employee=employee,
            admin=admin,
            employee_token=token_for(employee),
            admin_token=token_for(admin),
            employee_mcp_token=mcp_token_for(employee),
            admin_mcp_token=mcp_token_for(admin),
            vacation_document_id=ids["hr/vacation-policy.md"],
        )
        yield fixture
    finally:
        db.close()
        if prior_db is None:
            os.environ.pop("CYBERSHADOW_DATABASE_URL", None)
        else:
            os.environ["CYBERSHADOW_DATABASE_URL"] = prior_db
        get_settings.cache_clear()
