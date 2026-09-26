"""Tests for password hash creation, verification, and upgrade behavior."""

import base64
import hashlib
import os
from types import SimpleNamespace

os.environ.setdefault("CYBERSHADOW_DATABASE_URL", "sqlite:///:memory:")
os.environ.setdefault("CYBERSHADOW_EMBEDDING_PROVIDER", "deterministic")

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import get_settings
from app.db import get_db
from app.main import app, rate_windows
from app.migrations import apply_migrations
from app.models import User
from app.security import (
    LEGACY_PASSWORD_ITERATIONS,
    MAX_PASSWORD_ITERATIONS,
    PASSWORD_ITERATIONS,
    PASSWORD_SCHEME,
    hash_password,
    needs_rehash,
    verify_login,
    verify_password,
)

PASSWORD = "correct horse battery staple"


def legacy_hash(password: str, salt: bytes = b"0123456789abcdef") -> str:
    """The format written before iteration counts were stored: base64(salt + PBKDF2-SHA256 at 310,000 rounds)."""
    return base64.b64encode(salt + hashlib.pbkdf2_hmac("sha256", password.encode(), salt, LEGACY_PASSWORD_ITERATIONS)).decode()


def test_new_hashes_carry_scheme_iterations_and_a_fresh_salt():
    first, second = hash_password(PASSWORD), hash_password(PASSWORD)
    scheme, iterations, salt, digest = first.split("$")
    assert scheme == PASSWORD_SCHEME and int(iterations) == PASSWORD_ITERATIONS
    assert len(base64.b64decode(salt)) == 16 and len(base64.b64decode(digest)) == 32
    assert first != second  # random salt per hash
    assert PASSWORD_ITERATIONS > LEGACY_PASSWORD_ITERATIONS


def test_verify_accepts_the_right_password_and_rejects_others_in_both_formats():
    for stored in (hash_password(PASSWORD), legacy_hash(PASSWORD)):
        assert verify_password(PASSWORD, stored) is True
        assert verify_password(PASSWORD + "x", stored) is False
        assert verify_password("", stored) is False


def test_verification_uses_the_stored_iteration_count():
    stored = hash_password(PASSWORD, iterations=1_000)
    assert verify_password(PASSWORD, stored) is True
    assert verify_password(PASSWORD, stored.replace("$1000$", "$1001$")) is False


def test_only_legacy_or_weaker_hashes_need_a_rehash():
    assert needs_rehash(legacy_hash(PASSWORD)) is True
    assert needs_rehash(hash_password(PASSWORD, iterations=LEGACY_PASSWORD_ITERATIONS)) is True
    assert needs_rehash(hash_password(PASSWORD)) is False


@pytest.mark.parametrize("stored", [
    "",
    "not base64 !!!",
    base64.b64encode(b"short").decode(),
    f"{PASSWORD_SCHEME}$600000$onlythree",
    f"{PASSWORD_SCHEME}$abc$c2FsdHNhbHRzYWx0$ZGlnZXN0",
    f"{PASSWORD_SCHEME}$0$c2FsdHNhbHRzYWx0$ZGlnZXN0",
    f"{PASSWORD_SCHEME}$-5$c2FsdHNhbHRzYWx0$ZGlnZXN0",
    f"{PASSWORD_SCHEME}$600000$c2FsdA==$ZGlnZXN0",  # salt shorter than 8 bytes
    f"{PASSWORD_SCHEME}$600000$c2FsdHNhbHRzYWx0$",  # empty digest
    f"{PASSWORD_SCHEME}$600000$!!!!$ZGlnZXN0",
    f"{PASSWORD_SCHEME}$600000$c2FsdHNhbHRzYWx0$ZGlnZXN0$extra",
])
def test_malformed_stored_hashes_fail_closed_without_raising(stored):
    assert verify_password(PASSWORD, stored) is False
    assert needs_rehash(stored) is False


def test_an_absurd_iteration_count_is_refused_instead_of_computed():
    stored = f"{PASSWORD_SCHEME}${MAX_PASSWORD_ITERATIONS + 1}$c2FsdHNhbHRzYWx0$ZGlnZXN0"
    assert verify_password(PASSWORD, stored) is False


def test_verify_login_rejects_unknown_users_and_checks_known_ones():
    assert verify_login(None, PASSWORD) is False
    user = SimpleNamespace(password_hash=hash_password(PASSWORD))
    assert verify_login(user, PASSWORD) is True and verify_login(user, "wrong") is False


@pytest.fixture()
def env():
    get_settings.cache_clear()
    rate_windows.clear()
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    session_local = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    apply_migrations(engine)
    with session_local() as db:
        db.add(User(username="legacy-user", password_hash=legacy_hash(PASSWORD), role="employee"))
        db.add(User(username="current-user", password_hash=hash_password(PASSWORD), role="employee"))
        db.commit()

    def override_db():
        session = session_local()
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db] = override_db
    try:
        with TestClient(app) as client:
            yield SimpleNamespace(client=client, session=session_local)
    finally:
        app.dependency_overrides.clear()
        rate_windows.clear()
        engine.dispose()


def stored_hash(env, username: str) -> str:
    with env.session() as db:
        return db.query(User).filter_by(username=username).one().password_hash


def test_login_upgrades_a_legacy_hash_and_the_account_keeps_working(env):
    legacy = stored_hash(env, "legacy-user")
    assert needs_rehash(legacy)
    first = env.client.post("/api/v1/auth/login", json={"username": "legacy-user", "password": PASSWORD})
    assert first.status_code == 200
    upgraded = stored_hash(env, "legacy-user")
    assert upgraded != legacy and upgraded.startswith(PASSWORD_SCHEME + "$") and not needs_rehash(upgraded)
    second = env.client.post("/api/v1/auth/login", json={"username": "legacy-user", "password": PASSWORD})
    assert second.status_code == 200
    assert stored_hash(env, "legacy-user") == upgraded  # a current hash is not rewritten on every login


def test_failed_logins_never_rewrite_the_stored_hash(env):
    legacy = stored_hash(env, "legacy-user")
    assert env.client.post("/api/v1/auth/login", json={"username": "legacy-user", "password": "wrong-password-1"}).status_code == 401
    assert stored_hash(env, "legacy-user") == legacy


def test_a_current_hash_is_left_alone_at_login(env):
    before = stored_hash(env, "current-user")
    assert env.client.post("/api/v1/auth/login", json={"username": "current-user", "password": PASSWORD}).status_code == 200
    assert stored_hash(env, "current-user") == before
