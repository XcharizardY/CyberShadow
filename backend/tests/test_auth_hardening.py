"""Regression tests for the authentication/ingestion hardening pass."""
import os
import time
import threading
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace

os.environ.setdefault("CYBERSHADOW_DATABASE_URL", "sqlite:///:memory:")
os.environ.setdefault("CYBERSHADOW_EMBEDDING_PROVIDER", "deterministic")

import jwt
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import ConfigurationError, Settings, get_settings
from app.db import Base, enable_sqlite_foreign_keys, get_db
from app.ingestion import extract_text
from app.main import app, rate_windows
from app.migrations import apply_migrations
from app.models import AuditEvent, Chunk, User
from app.security import hash_password, token_for, verify_password
from app.services.login_throttle import LoginThrottle
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

PASSWORD = "test-password-123"


@pytest.fixture()
def api():
    get_settings.cache_clear()
    rate_windows.clear()
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    session_local = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    apply_migrations(engine)
    with session_local() as db:
        active = User(username="active", password_hash=hash_password(PASSWORD), role="employee")
        inactive = User(username="inactive", password_hash=hash_password(PASSWORD), role="employee", active=False)
        admin = User(username="admin", password_hash=hash_password(PASSWORD), role="admin")
        db.add_all([active, inactive, admin])
        db.commit()
        db.refresh(active)
        db.refresh(admin)
        active_id, active_token, admin_id, admin_token = active.id, token_for(active), admin.id, token_for(admin)

    def override_db():
        session = session_local()
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db] = override_db
    try:
        with TestClient(app) as client:
            yield SimpleNamespace(client=client, engine=engine, active_id=active_id, token=active_token, admin_id=admin_id, admin_token=admin_token)
    finally:
        app.dependency_overrides.clear()
        rate_windows.clear()
        engine.dispose()


def login(api, username, password=PASSWORD):
    return api.client.post("/api/v1/auth/login", json={"username": username, "password": password})


def test_active_user_can_log_in(api):
    assert login(api, "active").status_code == 200


def test_active_user_can_log_in_with_provisioned_email(api):
    from sqlalchemy.orm import Session

    with Session(bind=api.engine) as db:
        user = db.query(User).filter_by(username="active").one()
        user.email = "active@example.test"
        db.commit()

    response = login(api, " ACTIVE@example.test ")
    assert response.status_code == 200
    assert response.json()["token_type"] == "bearer"


def test_desktop_readiness_requires_a_per_launch_handshake(api, monkeypatch):
    monkeypatch.setenv("CYBERSHADOW_DESKTOP_STARTUP_TOKEN", "one-time-desktop-startup-token")

    denied = api.client.get("/api/v1/desktop/ready")
    accepted = api.client.get(
        "/api/v1/desktop/ready",
        headers={"X-CyberShadow-Startup-Token": "one-time-desktop-startup-token"},
    )
    assert denied.status_code == 404
    assert accepted.status_code == 200
    assert accepted.json() == {"ready": True}


def test_inactive_user_cannot_obtain_a_token(api):
    assert login(api, "inactive").status_code == 401


def test_wrong_password_and_unknown_user_look_identical(api):
    wrong = login(api, "active", "not-the-password")
    unknown = login(api, "nobody")
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.json() == unknown.json()


def test_token_without_expiry_is_rejected(api):
    settings = get_settings()
    forever = jwt.encode({"sub": str(api.active_id), "role": "employee"}, settings.jwt_secret, algorithm=settings.jwt_algorithm)
    assert api.client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {forever}"}).status_code == 401
    assert api.client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {api.token}"}).status_code == 200


def test_deactivation_invalidates_sessions_even_after_reactivation(api):
    admin_headers = {"Authorization": f"Bearer {api.admin_token}"}
    target_headers = {"Authorization": f"Bearer {api.token}"}
    url = f"/api/v1/admin/users/{api.active_id}"
    assert api.client.patch(url, json={"active": False}, headers=admin_headers).status_code == 200
    assert api.client.get("/api/v1/auth/me", headers=target_headers).status_code == 401
    assert api.client.patch(url, json={"active": True}, headers=admin_headers).status_code == 200
    assert api.client.get("/api/v1/auth/me", headers=target_headers).status_code == 401
    assert login(api, "active").status_code == 200


def test_api_rate_limit_state_is_shared_across_paths(api):
    api.client.get("/api/v1/unknown-one")
    api.client.get("/api/v1/unknown-two")
    assert len(rate_windows) == 1


def test_oversized_upload_body_is_rejected_before_multipart_parsing(api, monkeypatch):
    monkeypatch.setenv("CYBERSHADOW_MAX_UPLOAD_BYTES", "8")
    get_settings.cache_clear()
    response = api.client.post(
        "/api/v1/documents",
        headers={"Authorization": f"Bearer {api.admin_token}"},
        files={"file": ("large.txt", b"x" * (70 * 1024), "text/plain")},
    )
    assert response.status_code == 413


def test_malformed_stored_hash_fails_closed():
    assert verify_password("anything", "not-base64!!") is False
    assert verify_password("anything", "") is False


def test_csv_with_utf8_bom_is_parsed_without_the_bom():
    text = extract_text("people.csv", b"\xef\xbb\xbfname,team\nAda,Platform\n")
    assert text == "name | team\nAda | Platform"


def test_external_sign_in_is_hidden_for_personal_workspace(api):
    response = api.client.get("/api/v1/auth/providers").json()
    assert response["providers"] == []
    assert response["account_setup_available"] is False  # the fixture already provisioned accounts
    assert response["company_signup_available"] is False
    assert response["workspace_type"] == "PERSONAL"
    assert api.client.get("/api/v1/auth/oidc/google/start", follow_redirects=False).status_code == 404
    assert api.client.post("/api/v1/auth/signup", json={
        "username": "company-only", "password": "a-unique-company-password-2026",
    }).status_code == 404


def test_desktop_company_setup_requires_admin_and_persists_the_workspace_type(api, monkeypatch, tmp_path):
    from sqlalchemy.orm import Session

    monkeypatch.setenv("CYBERSHADOW_MODE", "LOCAL")
    monkeypatch.setenv("CYBERSHADOW_WORKSPACE_TYPE", "PERSONAL")
    monkeypatch.setenv("CYBERSHADOW_DESKTOP_STARTUP_TOKEN", "test-startup-token")
    monkeypatch.setenv("CYBERSHADOW_DESKTOP_WORKSPACE_FILE", str(tmp_path / "workspace-type"))
    get_settings.cache_clear()

    forbidden = api.client.post("/api/v1/workspace/company-setup", headers={"Authorization": f"Bearer {api.token}"})
    assert forbidden.status_code == 403

    setup = api.client.post("/api/v1/workspace/company-setup", headers={"Authorization": f"Bearer {api.admin_token}"})
    assert setup.status_code == 200
    assert setup.json() == {"workspace_type": "COMPANY"}
    assert (tmp_path / "workspace-type").read_text(encoding="ascii").strip() == "COMPANY"
    assert api.client.get("/api/v1/system/status", headers={"Authorization": f"Bearer {api.admin_token}"}).json()["workspace_type"] == "COMPANY"
    assert api.client.get("/api/v1/auth/providers").json()["company_signup_available"] is False

    with Session(bind=api.engine) as db:
        assert db.query(AuditEvent).filter_by(
            actor="admin", action="company_workspace_setup", outcome="success",
        ).count() == 1

    again = api.client.post("/api/v1/workspace/company-setup", headers={"Authorization": f"Bearer {api.admin_token}"})
    assert again.status_code == 409


def test_empty_personal_workspace_can_create_one_initial_owner_account(api, monkeypatch):
    from sqlalchemy.orm import Session

    monkeypatch.setenv("CYBERSHADOW_WORKSPACE_TYPE", "PERSONAL")
    get_settings.cache_clear()
    with Session(bind=api.engine) as db:
        db.query(User).delete()
        db.commit()

    status = api.client.get("/api/v1/auth/providers")
    assert status.json()["account_setup_available"] is True
    assert status.json()["workspace_type"] == "PERSONAL"
    created = api.client.post("/api/v1/auth/setup", json={
        "username": "personal-owner", "password": "correct-horse-battery-2026",
    })
    assert created.status_code == 200
    assert api.client.get("/api/v1/auth/me").json()["role"] == "admin"
    assert api.client.get("/api/v1/auth/providers").json()["account_setup_available"] is False
    assert api.client.post("/api/v1/auth/setup", json={
        "username": "second-owner", "password": "another-secure-password-2026",
    }).status_code == 409


def test_company_workspace_cannot_use_public_initial_account_setup(api, monkeypatch):
    monkeypatch.setenv("CYBERSHADOW_WORKSPACE_TYPE", "COMPANY")
    get_settings.cache_clear()
    assert api.client.get("/api/v1/auth/providers").json()["account_setup_available"] is False
    assert api.client.get("/api/v1/auth/providers").json()["workspace_type"] == "COMPANY"
    assert api.client.post("/api/v1/auth/setup", json={
        "username": "company-owner", "password": "a-secure-password-2026",
    }).status_code == 404


def test_company_signup_stays_disabled_even_when_legacy_setting_is_enabled(api, monkeypatch):
    monkeypatch.setenv("CYBERSHADOW_WORKSPACE_TYPE", "COMPANY")
    monkeypatch.setenv("CYBERSHADOW_COMPANY_SIGNUP_ENABLED", "1")
    get_settings.cache_clear()
    api.client.headers["Origin"] = "cybershadow://app"
    providers = api.client.get("/api/v1/auth/providers").json()
    assert providers["company_signup_available"] is False
    assert providers["account_setup_available"] is False

    created = api.client.post("/api/v1/auth/signup", json={
        "username": "new-company-member", "password": "a-unique-company-password-2026",
    })
    assert created.status_code == 404
    assert api.client.get("/api/v1/auth/me").status_code == 401

    admin = {"Authorization": f"Bearer {api.admin_token}", "Origin": "cybershadow://app"}
    direct = api.client.post("/api/v1/admin/users", headers=admin, json={
        "username": "direct-company-member", "password": "a-unique-company-password-2026", "role": "employee",
    })
    assert direct.status_code == 403


def test_company_signup_is_unavailable_until_an_active_admin_exists(api, monkeypatch):
    from sqlalchemy.orm import Session

    monkeypatch.setenv("CYBERSHADOW_WORKSPACE_TYPE", "COMPANY")
    monkeypatch.setenv("CYBERSHADOW_COMPANY_SIGNUP_ENABLED", "1")
    get_settings.cache_clear()
    with Session(bind=api.engine) as db:
        db.query(User).filter_by(username="admin").one().active = False
        db.commit()

    assert api.client.get("/api/v1/auth/providers").json()["company_signup_available"] is False
    assert api.client.post("/api/v1/auth/signup", json={
        "username": "no-admin", "password": "a-unique-company-password-2026",
    }).status_code == 404


def test_public_company_signup_is_disabled_by_default(api, monkeypatch):
    monkeypatch.setenv("CYBERSHADOW_WORKSPACE_TYPE", "COMPANY")
    monkeypatch.delenv("CYBERSHADOW_COMPANY_SIGNUP_ENABLED", raising=False)
    get_settings.cache_clear()

    assert api.client.get("/api/v1/auth/providers").json()["company_signup_available"] is False
    assert api.client.post("/api/v1/auth/signup", json={
        "username": "uninvited", "password": "a-unique-company-password-2026",
    }).status_code == 404


def test_google_oidc_links_only_a_provisioned_verified_email(api, monkeypatch, caplog):
    import base64
    import httpx
    from cryptography.hazmat.primitives.asymmetric import rsa
    from sqlalchemy.orm import Session
    from app.config import get_settings
    from app.models import UserIdentity
    caplog.set_level("INFO", logger="cybershadow.app")

    monkeypatch.setenv("CYBERSHADOW_WORKSPACE_TYPE", "COMPANY")
    monkeypatch.setenv("CYBERSHADOW_GOOGLE_CLIENT_ID", "google-client")
    monkeypatch.setenv("CYBERSHADOW_GOOGLE_CLIENT_SECRET", "google-secret")
    monkeypatch.setenv("CYBERSHADOW_PUBLIC_URL", "https://cybershadow.example")
    monkeypatch.setenv("CYBERSHADOW_JWT_SECRET", "oidc-test-secret-" + "x" * 40)
    get_settings.cache_clear()
    admin_login = api.client.post("/api/v1/auth/login", json={"username": "admin", "password": PASSWORD})
    assert admin_login.status_code == 200
    with Session(bind=api.engine) as db:
        sso_member = User(username="sso-member", password_hash=hash_password("a-secure-password-123"),
                          email="member@example.test", role="employee")
        db.add(sso_member)
        db.flush()
        sso_member_id = sso_member.id
        db.commit()
    api.client.cookies.clear()

    start = api.client.get("/api/v1/auth/oidc/google/start", follow_redirects=False)
    assert start.status_code == 302
    from urllib.parse import parse_qs, urlsplit
    query = parse_qs(urlsplit(start.headers["location"]).query)
    assert query["code_challenge_method"] == ["S256"]
    assert query["nonce"]
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    nonce = query["nonce"][0]
    def make_token(token_nonce, verified):
        return jwt.encode({"iss": "https://accounts.google.com", "aud": "google-client", "sub": "google-subject-1",
                           "iat": int(time.time()), "exp": int(time.time()) + 300, "nonce": token_nonce,
                           "email": "member@example.test", "email_verified": verified}, key,
                          algorithm="RS256", headers={"kid": "key-1"})
    token = make_token(nonce, False)
    numbers = key.public_key().public_numbers()
    def b64int(value):
        return base64.urlsafe_b64encode(value.to_bytes((value.bit_length() + 7) // 8, "big")).rstrip(b"=").decode()
    jwks = {"keys": [{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": "key-1",
                      "n": b64int(numbers.n), "e": b64int(numbers.e)}]}

    class FakeResponse:
        def __init__(self, data): self.data = data
        def raise_for_status(self): return None
        def json(self): return self.data

    class FakeAsyncClient:
        def __init__(self, *args, **kwargs): pass
        async def __aenter__(self): return self
        async def __aexit__(self, *args): return None
        async def post(self, *args, **kwargs): return FakeResponse({"id_token": token})
        async def get(self, *args, **kwargs): return FakeResponse(jwks)

    monkeypatch.setattr(httpx, "AsyncClient", FakeAsyncClient)
    rejected = api.client.get("/api/v1/auth/oidc/google/callback", params={"code": "unverified-code", "state": query["state"][0]}, follow_redirects=False)
    assert rejected.status_code == 401
    assert api.client.get("/api/v1/auth/me").status_code == 401

    start = api.client.get("/api/v1/auth/oidc/google/start", follow_redirects=False)
    query = parse_qs(urlsplit(start.headers["location"]).query)
    token = make_token(query["nonce"][0], True)
    callback = api.client.get("/api/v1/auth/oidc/google/callback", params={"code": "one-use-code", "state": query["state"][0]}, follow_redirects=False)
    assert callback.status_code == 303, caplog.text
    assert callback.headers["location"] == "/"
    assert api.client.get("/api/v1/auth/me").json()["username"] == "sso-member"
    with Session(bind=api.engine) as db:
        linked = db.query(UserIdentity).filter_by(provider="google", subject="google-subject-1").one()
        assert linked.user_id == sso_member_id


# --- failed-login throttle -------------------------------------------------------------------------------------

class FakeClock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


def test_throttle_blocks_after_max_failures_and_reports_wait():
    clock = FakeClock()
    throttle = LoginThrottle(clock)
    for _ in range(3):
        assert throttle.retry_after("k", 3, 60) == 0
        throttle.record_failure("k", 60)
    assert throttle.retry_after("k", 3, 60) == 60
    clock.now += 45
    assert throttle.retry_after("k", 3, 60) == 15
    clock.now += 15
    assert throttle.retry_after("k", 3, 60) == 0  # oldest failure has aged out


def test_throttle_keys_are_independent_and_clear_resets_one_key():
    throttle = LoginThrottle(FakeClock())
    for _ in range(3):
        throttle.record_failure("a", 60)
    assert throttle.retry_after("a", 3, 60) > 0 and throttle.retry_after("b", 3, 60) == 0
    throttle.clear("a")
    assert throttle.retry_after("a", 3, 60) == 0


def test_throttle_limit_of_zero_disables_it():
    throttle = LoginThrottle(FakeClock())
    for _ in range(10):
        throttle.record_failure("k", 60)
    assert throttle.retry_after("k", 0, 60) == 0


def test_repeated_wrong_passwords_lock_the_account_for_that_client(api):
    for _ in range(5):
        assert login(api, "active", "wrong-password").status_code == 401
    blocked = login(api, "active", "wrong-password")
    assert blocked.status_code == 429 and int(blocked.headers["Retry-After"]) > 0
    assert login(api, "active").status_code == 429  # even the right password waits out the lockout
    assert login(api, "inactive").status_code == 401  # other accounts are unaffected (and this one is simply inactive)


def test_parallel_wrong_passwords_cannot_bypass_the_login_failure_limit():
    throttle = LoginThrottle(clock=lambda: 100.0)
    limit = get_settings().login_max_failures
    count = limit + 3
    keys = ("account|127.0.0.1|active", "ip|127.0.0.1")
    limits = ((keys[0], limit), (keys[1], get_settings().login_ip_max_failures))
    all_started = threading.Barrier(count)
    admitted = threading.Barrier(limit)

    def attempt(_index):
        all_started.wait(timeout=10)
        wait = throttle.begin_attempt(limits, 300)
        if wait:
            return 429
        admitted.wait(timeout=10)  # keep every admitted guess in-flight until the full limit is reserved
        throttle.finish_attempt(keys, 300, failed=True)
        return 401

    with ThreadPoolExecutor(max_workers=count) as pool:
        statuses = list(pool.map(attempt, range(count)))

    assert statuses.count(401) == limit
    assert statuses.count(429) == count - limit
    assert throttle.begin_attempt(limits, 300) > 0  # completed failures continue to lock out later attempts


def test_a_successful_login_resets_the_failure_count(api):
    for _ in range(4):
        assert login(api, "active", "wrong-password").status_code == 401
    assert login(api, "active").status_code == 200
    for _ in range(4):
        assert login(api, "active", "wrong-password").status_code == 401


# --- configuration and database ---------------------------------------------------------------------------------

def test_weak_bootstrap_password_is_refused_outside_local_mode():
    base = {"jwt_secret": "x" * 40, "bootstrap_admin_username": "admin", "agent_tools_enabled": False,
            "sqlite_encryption_enabled": True, "sqlite_encryption_secret": "d" * 40}
    for weak in ("short", "set-a-unique-12-character-or-longer-password"):
        with pytest.raises(ConfigurationError):
            Settings(mode="ON_PREMISES", bootstrap_admin_password=weak, **base).validate_for_runtime()
    Settings(mode="ON_PREMISES", bootstrap_admin_password="a-genuinely-unique-passphrase", **base).validate_for_runtime()
    Settings(mode="ON_PREMISES", bootstrap_admin_password="", **base).validate_for_runtime()  # nothing to bootstrap
    Settings(mode="LOCAL", bootstrap_admin_password="short", **base).validate_for_runtime()  # warns, does not raise


def test_sqlite_foreign_keys_are_enforced():
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    enable_sqlite_foreign_keys(engine)
    Base.metadata.create_all(engine)
    with engine.connect() as connection:
        assert connection.exec_driver_sql("PRAGMA foreign_keys").scalar() == 1
    with Session(engine) as session:
        session.add(Chunk(document_id=999, ordinal=0, text="orphan", embedding="[]"))
        with pytest.raises(IntegrityError):
            session.commit()
    engine.dispose()
