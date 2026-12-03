"""Behavioral tests for company administration, account provisioning, file permissions, and temporary access."""

import os
import hashlib
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

os.environ.setdefault("CYBERSHADOW_DATABASE_URL", "sqlite:///:memory:")
os.environ.setdefault("CYBERSHADOW_EMBEDDING_PROVIDER", "deterministic")

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import get_settings
from app import db as db_module, indexing as indexing_module
from app import main as main_module
from app.admin import FolderCreate
from app.db import get_db
from app.embeddings import DeterministicEmbeddingProvider
from app.ingestion import index_upload
from app.main import app, rate_windows
from app.migrations import apply_migrations
from app.models import ChatMessage, ChatMessageDocument, CompanyInvitation, DirectChatMessage, DirectChatMessageDocument, Document, DocumentACL, DocumentChangeRequest, Folder, FolderACL, McpToken, User
from app.security import hash_password, token_for
from app.services.authorization import can_manage_folder, can_read_folder, can_write_folder

ADMIN = "/api/v1/admin"


def test_folder_names_reject_blank_and_path_separators():
    with pytest.raises(ValueError):
        FolderCreate(name="   ")
    with pytest.raises(ValueError):
        FolderCreate(name="../payroll")
    assert FolderCreate(name="  Finance  ").name == "Finance"


def test_folder_rename_preserves_access_and_updates_descendant_paths(api):
    root = api.h["root"]
    parent = api.client.post(ADMIN + "/folders", headers=root, json={"name": "Operations"}).json()
    sibling = api.client.post(ADMIN + "/folders", headers=root, json={"name": "Finance"}).json()
    child = api.client.post(ADMIN + "/folders", headers=root,
                            json={"name": "Reports", "parent_id": parent["id"]}).json()
    grant = api.client.post(f"{ADMIN}/folders/{parent['id']}/acl", headers=root,
                            json={"user_id": api.ids["emp"], "access_level": "viewer"})
    assert grant.status_code == 201
    with api.session() as db:
        document, _ = index_upload(db, "monthly.md", "text/markdown", b"Operations monthly report.",
                                   f"Company Library folder {child['id']}", ["admin"],
                                   DeterministicEmbeddingProvider(), folder_id=child["id"])
        document_id = document.id
    employee = api.h["emp"]
    assert api.client.get(f"/api/v1/documents/{document_id}", headers=employee).status_code == 200

    assert api.client.patch(f"{ADMIN}/folders/{parent['id']}", headers=root, json={"name": "Finance"}).status_code == 409
    assert api.client.patch(f"{ADMIN}/folders/{parent['id']}", headers=root, json={"name": "../escape"}).status_code == 422
    renamed = api.client.patch(f"{ADMIN}/folders/{parent['id']}", headers=root, json={"name": "People Operations"})
    assert renamed.status_code == 200
    folders = api.client.get("/api/v1/folders", headers=employee).json()["folders"]
    assert {folder["path"] for folder in folders} == {"People Operations", "People Operations/Reports"}
    document = next(item for item in api.client.get("/api/v1/documents", headers=employee).json()["documents"]
                    if item["id"] == document_id)
    assert document["folder_path"] == "People Operations/Reports"
    assert api.client.get(f"/api/v1/documents/{document_id}", headers=employee).status_code == 200


@pytest.fixture()
def api(monkeypatch):
    monkeypatch.setenv("CYBERSHADOW_STORAGE_ENCRYPTION_ENABLED", "1")
    monkeypatch.setenv("CYBERSHADOW_STORAGE_ENCRYPTION_SECRET", "folder-library-test-key-" + "x" * 40)
    monkeypatch.setenv("CYBERSHADOW_SQLITE_ENCRYPTION_ENABLED", "1")
    monkeypatch.setenv("CYBERSHADOW_SQLITE_ENCRYPTION_SECRET", "folder-database-test-key-" + "x" * 40)
    get_settings.cache_clear()
    rate_windows.clear()
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    # Match the application engine: SQLite only enforces ON DELETE actions when the pragma is set
    # on each connection, and these tests delete documents that chat messages link to.
    db_module.enable_sqlite_foreign_keys(engine)
    session_local = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    # TestClient startup calls bootstrap before request dependency overrides take effect.
    # Keep bootstrap on this fixture DB rather than the workspace database.
    monkeypatch.setattr(main_module, "engine", engine)
    monkeypatch.setattr(db_module, "SessionLocal", session_local)
    # Indexing imports SessionLocal directly, so it needs the same isolated test DB
    # as startup and request dependencies when TestClient runs approval jobs.
    monkeypatch.setattr(indexing_module, "SessionLocal", session_local)
    apply_migrations(engine)
    with session_local() as db:
        users = {name: User(username=name, password_hash=hash_password("test-password-123"), role=role) for name, role in [("root", "admin"), ("boss", "admin"), ("emp", "employee")]}
        db.add_all(users.values())
        db.commit()
        for user in users.values():
            db.refresh(user)
        document, _ = index_upload(db, "plan.md", "text/markdown", b"Restricted planning document.", "HR", ["admin"], DeterministicEmbeddingProvider())
        ids = {name: user.id for name, user in users.items()}
        tokens = {name: {"Authorization": f"Bearer {token_for(user)}"} for name, user in users.items()}
        document_id = document.id

    def override_db():
        session = session_local()
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db] = override_db
    try:
        with TestClient(app) as client:
            yield SimpleNamespace(client=client, ids=ids, h=tokens, doc=document_id, session=session_local)
    finally:
        app.dependency_overrides.clear()
        rate_windows.clear()
        engine.dispose()


def can_read(api, name="emp"):
    return api.client.get(f"/api/v1/documents/{api.doc}", headers=api.h[name]).status_code == 200


def test_admin_endpoints_reject_non_admins(api):
    for method, path in [("get", "/users"), ("get", "/groups"), ("get", f"/documents/{api.doc}/acl")]:
        assert getattr(api.client, method)(ADMIN + path, headers=api.h["emp"]).status_code == 403
    assert api.client.get(ADMIN + "/users").status_code == 401


def test_list_users_includes_role_active_and_groups(api):
    users = {u["username"]: u for u in api.client.get(ADMIN + "/users", headers=api.h["root"]).json()["users"]}
    assert users["emp"] == {
        "id": api.ids["emp"], "username": "emp", "email": None, "role": "employee", "active": True,
        "temporary_role": None, "expires_at": None, "groups": [],
    }


def test_admin_can_assign_unique_sso_email_to_existing_account(api):
    response = api.client.patch(f"{ADMIN}/users/{api.ids['emp']}", headers=api.h["root"], json={"email": "  EMP@example.com "})
    assert response.status_code == 200
    assert response.json()["email"] == "emp@example.com"
    assert response.json()["role"] == "employee"
    conflict = api.client.patch(f"{ADMIN}/users/{api.ids['root']}", headers=api.h["root"], json={"email": "EMP@example.com"})
    assert conflict.status_code == 409


def test_new_employee_can_join_groups_as_part_of_account_creation(api):
    root = api.h["root"]
    first = api.client.post(ADMIN + "/groups", headers=root, json={"name": "onboarding-hr"}).json()
    second = api.client.post(ADMIN + "/groups", headers=root, json={"name": "onboarding-staff"}).json()

    created = api.client.post(ADMIN + "/users", headers=root, json={
        "username": "new-hire", "password": "welcome-password-123", "role": "employee",
        "group_ids": [first["id"], second["id"]],
    })
    assert created.status_code == 200
    users = api.client.get(ADMIN + "/users", headers=root).json()["users"]
    created_user = next(user for user in users if user["id"] == created.json()["id"])
    assert set(created_user["groups"]) == {"onboarding-hr", "onboarding-staff"}

    rejected = api.client.post(ADMIN + "/users", headers=root, json={
        "username": "invalid-hire", "password": "welcome-password-123", "role": "employee",
        "group_ids": [999999],
    })
    assert rejected.status_code == 404
    assert "invalid-hire" not in {user["username"] for user in api.client.get(ADMIN + "/users", headers=root).json()["users"]}


def _company_workspace(monkeypatch, api):
    monkeypatch.setenv("CYBERSHADOW_WORKSPACE_TYPE", "COMPANY")
    get_settings.cache_clear()
    api.client.headers["Origin"] = "cybershadow://app"


def test_company_invitation_is_admin_only_and_redeems_once_with_groups(api, monkeypatch):
    _company_workspace(monkeypatch, api)
    root = api.h["root"]
    group = api.client.post(ADMIN + "/groups", headers=root, json={"name": "invite-team"}).json()

    assert api.client.get(ADMIN + "/invitations", headers=api.h["emp"]).status_code == 403
    assert api.client.post(ADMIN + "/invitations", headers=api.h["emp"], json={
        "username": "invited-person", "group_ids": [group["id"]],
    }).status_code == 403

    issued = api.client.post(ADMIN + "/invitations", headers=root, json={
        "username": "invited-person", "group_ids": [group["id"]],
    })
    assert issued.status_code == 201, issued.text
    code = issued.json()["code"]
    assert len(code) == 43
    listed = api.client.get(ADMIN + "/invitations", headers=root).json()["invitations"]
    assert listed[0]["status"] == "pending"
    assert listed[0]["groups"] == ["invite-team"]
    assert "code" not in listed[0] and "token_digest" not in listed[0]
    with api.session() as db:
        invite = db.query(CompanyInvitation).filter_by(username="invited-person").one()
        assert invite.token_digest == hashlib.sha256(code.encode("ascii")).hexdigest()
        assert code not in invite.token_digest

    redeemed = api.client.post("/api/v1/auth/invitations/redeem", json={
        "code": code, "password": "a-unique-invitation-password-2026",
    })
    assert redeemed.status_code == 201, redeemed.text
    assert api.client.get("/api/v1/auth/me").json()["username"] == "invited-person"
    users = api.client.get(ADMIN + "/users", headers=root).json()["users"]
    user = next(item for item in users if item["username"] == "invited-person")
    assert user["role"] == "employee" and user["groups"] == ["invite-team"]
    assert api.client.post("/api/v1/auth/invitations/redeem", json={
        "code": code, "password": "another-unique-password-2026",
    }).status_code == 400
    assert api.client.get(ADMIN + "/invitations", headers=root).json()["invitations"][0]["status"] == "redeemed"


def test_company_invitation_revoke_and_expiry_are_enforced(api, monkeypatch):
    _company_workspace(monkeypatch, api)
    root = api.h["root"]
    revoked = api.client.post(ADMIN + "/invitations", headers=root, json={"username": "revoked-person"}).json()
    revoke_result = api.client.post(f"{ADMIN}/invitations/{revoked['invitation']['id']}/revoke", headers=root)
    assert revoke_result.status_code == 200
    assert api.client.post("/api/v1/auth/invitations/redeem", json={
        "code": revoked["code"], "password": "a-unique-invitation-password-2026",
    }).status_code == 400

    expired = api.client.post(ADMIN + "/invitations", headers=root, json={"username": "expired-person"}).json()
    with api.session() as db:
        invite = db.get(CompanyInvitation, expired["invitation"]["id"])
        invite.expires_at = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(seconds=1)
        db.commit()
    assert api.client.post("/api/v1/auth/invitations/redeem", json={
        "code": expired["code"], "password": "a-unique-invitation-password-2026",
    }).status_code == 400
    statuses = {item["username"]: item["status"] for item in api.client.get(ADMIN + "/invitations", headers=root).json()["invitations"]}
    assert statuses == {"revoked-person": "revoked", "expired-person": "expired"}


def test_concurrent_redemption_claims_an_invitation_once(tmp_path, monkeypatch):
    monkeypatch.setenv("CYBERSHADOW_MODE", "LOCAL")
    monkeypatch.setenv("CYBERSHADOW_WORKSPACE_TYPE", "COMPANY")
    monkeypatch.setenv("CYBERSHADOW_DATABASE_URL", f"sqlite:///{(tmp_path / 'invitation-race.db').as_posix()}")
    get_settings.cache_clear()
    engine = create_engine(get_settings().database_url, connect_args={"check_same_thread": False, "timeout": 30})
    db_module.enable_sqlite_foreign_keys(engine)
    session_local = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    monkeypatch.setattr(main_module, "engine", engine)
    monkeypatch.setattr(db_module, "SessionLocal", session_local)
    apply_migrations(engine)

    code = "a" * 43
    with session_local() as db:
        db.add(User(username="race-admin", password_hash=hash_password("test-password-123"), role="admin"))
        db.add(CompanyInvitation(username="race-member", token_digest=hashlib.sha256(code.encode("ascii")).hexdigest(),
                                 expires_at=datetime.now(timezone.utc).replace(tzinfo=None) + timedelta(days=7)))
        db.commit()

    try:
        with TestClient(app) as client:
            def redeem(_index):
                return client.post("/api/v1/auth/invitations/redeem", json={
                    "code": code, "password": "a-unique-invitation-password-2026",
                }).status_code

            with ThreadPoolExecutor(max_workers=2) as pool:
                statuses = list(pool.map(redeem, range(2)))
        assert sorted(statuses) == [201, 400]
        with session_local() as db:
            assert db.query(User).filter_by(username="race-member").count() == 1
            invite = db.query(CompanyInvitation).one()
            assert invite.redeemed_at is not None
    finally:
        app.dependency_overrides.clear()
        rate_windows.clear()
        engine.dispose()


def test_temporary_role_account_proposes_changes_for_approval_and_rejection_erases_content(api, monkeypatch):
    _company_workspace(monkeypatch, api)
    expiry = (datetime.now(timezone.utc) + timedelta(days=3)).isoformat()
    created = api.client.post(ADMIN + "/users", headers=api.h["root"], json={
        "username": "temp-freelancer", "password": "welcome-password-123", "temporary_role": "freelancer",
        "expires_at": expiry,
    })
    assert created.status_code == 200, created.text
    assert created.json()["role"] == "employee"
    assert created.json()["temporary_role"] == "freelancer"
    temp_login = api.client.post("/api/v1/auth/login", json={"username": "temp-freelancer", "password": "welcome-password-123"})
    assert temp_login.status_code == 200
    temp_headers = {"Authorization": f"Bearer {temp_login.json()['access_token']}"}
    assert api.client.get("/api/v1/documents", headers=temp_headers).headers["cache-control"] == "no-store"
    assert api.client.post("/api/v1/auth/mcp-token", headers=temp_headers).status_code == 403

    with api.session() as db:
        folder = Folder(name="temporary-review")
        db.add(folder); db.flush()
        document, _ = index_upload(db, "policy.md", "text/markdown", b"Original contents.",
                                   f"Company Library folder {folder.id}", ["admin"],
                                   DeterministicEmbeddingProvider(), folder_id=folder.id)
        temp_user = db.query(User).filter_by(username="temp-freelancer").one()
        assert temp_user.temporary_role == "freelancer"
        temporary_reviewer = User(
            username="temp-reviewer",
            password_hash=hash_password("welcome-password-123"),
            role="employee",
            temporary_role="viewer",
            expires_at=datetime.now(timezone.utc).replace(tzinfo=None) + timedelta(days=3),
        )
        reviewer = User(username="file-reader", password_hash=hash_password("welcome-password-123"), role="employee")
        db.add_all([temporary_reviewer, reviewer]); db.flush()
        db.add(FolderACL(folder_id=folder.id, user_id=temporary_reviewer.id, access_level="viewer", effect="allow"))
        db.add(FolderACL(folder_id=folder.id, user_id=reviewer.id, access_level="viewer", effect="allow"))
        # A temporary tier only caps folder access; the freelancer must be granted this folder explicitly.
        db.add(FolderACL(folder_id=folder.id, user_id=temp_user.id, access_level="viewer", effect="allow"))
        db.commit()
        folder_id, document_id = folder.id, document.id
        temporary_reviewer_headers = {"Authorization": f"Bearer {token_for(temporary_reviewer)}"}
        reviewer_headers = {"Authorization": f"Bearer {token_for(reviewer)}"}

    proposal = api.client.post("/api/v1/documents", headers=temp_headers,
                               data={"folder_id": str(folder_id), "supersedes_document_id": str(document_id)},
                               files={"file": ("policy.md", b"Approved contents.", "text/markdown")})
    assert proposal.status_code == 202, proposal.text
    assert proposal.json()["approval_required"] is True
    change_id = proposal.json()["request_id"]
    with api.session() as db:
        change = db.get(DocumentChangeRequest, change_id)
        assert change.status == "pending"
        assert change.raw_content_encrypted.startswith("enc:v2:")
        assert change.raw_content == b"Approved contents."

    change_url = f"/api/v1/document-changes/{change_id}"
    assert api.client.get(change_url, headers=temporary_reviewer_headers).status_code == 404
    assert api.client.post(f"{change_url}/approve", headers=temporary_reviewer_headers).status_code == 404

    detail = api.client.get(f"/api/v1/document-changes/{change_id}", headers=reviewer_headers)
    assert detail.status_code == 200 and detail.json()["can_review"] is True
    assert detail.json()["current_text"] == "Original contents."
    assert detail.json()["proposed_text"] == "Approved contents."
    approved = api.client.post(f"/api/v1/document-changes/{change_id}/approve", headers=reviewer_headers)
    assert approved.status_code == 202, approved.text
    history = api.client.get(f"/api/v1/documents/{document_id}/history", headers=reviewer_headers).json()["revisions"]
    current = next(item for item in history if item["lifecycle"] == "current")
    assert api.client.get(f"/api/v1/documents/{current['id']}", headers=reviewer_headers).json()["text"] == "Approved contents."
    with api.session() as db:
        change = db.get(DocumentChangeRequest, change_id)
        assert change.status == "approved"
        assert change.raw_content_encrypted == ""

    rejected_proposal = api.client.post("/api/v1/documents", headers=temp_headers,
                                        data={"folder_id": str(folder_id), "supersedes_document_id": str(current["id"])},
                                        files={"file": ("policy.md", b"Rejected contents.", "text/markdown")})
    assert rejected_proposal.status_code == 202
    rejected_id = rejected_proposal.json()["request_id"]
    rejected = api.client.post(f"/api/v1/document-changes/{rejected_id}/reject", headers=reviewer_headers)
    assert rejected.status_code == 200 and rejected.json()["status"] == "rejected"
    with api.session() as db:
        change = db.get(DocumentChangeRequest, rejected_id)
        assert change.raw_content_encrypted == ""
        assert change.raw_content == b""
    assert api.client.get(f"/api/v1/documents/{current['id']}", headers=reviewer_headers).json()["text"] == "Approved contents."
    assert api.client.get("/api/v1/me/files/1", headers=temp_headers).status_code == 403
    assert all(tool["name"] != "create_file" for tool in api.client.get("/api/v1/agent/tools", headers=temp_headers).json()["tools"])


def test_temporary_account_expiry_blocks_tokens_and_admin_can_extend(api, monkeypatch):
    _company_workspace(monkeypatch, api)
    expires = (datetime.now(timezone.utc) + timedelta(hours=2)).isoformat()
    created = api.client.post(ADMIN + "/users", headers=api.h["root"], json={
        "username": "temp-viewer", "password": "welcome-password-123", "temporary_role": "viewer", "expires_at": expires,
    })
    assert created.status_code == 200
    login = api.client.post("/api/v1/auth/login", json={"username": "temp-viewer", "password": "welcome-password-123"})
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}
    with api.session() as db:
        user = db.get(User, created.json()["id"])
        user.expires_at = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(seconds=1)
        db.commit()
    assert api.client.get("/api/v1/auth/me", headers=headers).status_code == 401
    assert api.client.post("/api/v1/auth/login", json={"username": "temp-viewer", "password": "welcome-password-123"}).status_code == 401
    extended = api.client.patch(f"{ADMIN}/users/{created.json()['id']}", headers=api.h["root"], json={
        "expires_at": (datetime.now(timezone.utc) + timedelta(days=1)).isoformat(),
    })
    assert extended.status_code == 200 and extended.json()["active"] is True
    assert api.client.get("/api/v1/auth/me", headers=headers).status_code == 401
    assert api.client.post("/api/v1/auth/login", json={"username": "temp-viewer", "password": "welcome-password-123"}).status_code == 200


def test_group_lifecycle_and_membership(api):
    created = api.client.post(ADMIN + "/groups", headers=api.h["root"], json={"name": "finance"})
    assert created.status_code == 201
    gid = created.json()["id"]
    assert api.client.post(ADMIN + "/groups", headers=api.h["root"], json={"name": "finance"}).status_code == 409
    assert api.client.post(ADMIN + "/groups", headers=api.h["root"], json={"name": "!"}).status_code == 422
    for _ in range(2):  # adding twice is idempotent
        assert api.client.put(f"{ADMIN}/groups/{gid}/members/{api.ids['emp']}", headers=api.h["root"]).status_code == 200
    group = api.client.get(ADMIN + "/groups", headers=api.h["root"]).json()["groups"][0]
    assert [m["username"] for m in group["members"]] == ["emp"]
    assert api.client.delete(f"{ADMIN}/groups/{gid}/members/{api.ids['emp']}", headers=api.h["root"]).status_code == 200
    assert api.client.get(ADMIN + "/groups", headers=api.h["root"]).json()["groups"][0]["members"] == []
    assert api.client.put(f"{ADMIN}/groups/999/members/{api.ids['emp']}", headers=api.h["root"]).status_code == 404


def test_company_setup_overview_tracks_employee_file_access(api, monkeypatch):
    monkeypatch.setenv("CYBERSHADOW_WORKSPACE_TYPE", "COMPANY")
    get_settings.cache_clear()
    try:
        root, employee = api.h["root"], api.h["emp"]
        assert api.client.get(ADMIN + "/overview", headers=employee).status_code == 403

        initial = api.client.get(ADMIN + "/overview", headers=root)
        assert initial.status_code == 200
        assert initial.json()["company_setup"] == {
            "secure_storage": True,
            "employee_in_group": False,
            "shared_folder": False,
            "readable_file": False,
        }
        monkeypatch.setenv("CYBERSHADOW_STORAGE_ENCRYPTION_ENABLED", "0")
        get_settings.cache_clear()
        assert api.client.get(ADMIN + "/overview", headers=root).json()["company_setup"]["secure_storage"] is False
        monkeypatch.setenv("CYBERSHADOW_STORAGE_ENCRYPTION_ENABLED", "1")
        get_settings.cache_clear()

        group_id = api.client.post(ADMIN + "/groups", headers=root, json={"name": "setup-team"}).json()["id"]
        assert api.client.put(f"{ADMIN}/groups/{group_id}/members/{api.ids['emp']}", headers=root).status_code == 200
        assert api.client.get(ADMIN + "/overview", headers=root).json()["company_setup"]["employee_in_group"] is True

        folder = api.client.post(ADMIN + "/folders", headers=root, json={"name": "Team files"})
        assert folder.status_code == 201
        folder_id = folder.json()["id"]
        assert api.client.post(f"{ADMIN}/folders/{folder_id}/acl", headers=root,
                               json={"group_id": group_id, "access_level": "viewer"}).status_code == 201
        assert api.client.get(ADMIN + "/overview", headers=root).json()["company_setup"]["shared_folder"] is True

        with api.session() as db:
            document, _ = index_upload(
                db, "setup-first.md", "text/markdown", b"First team setup document.",
                f"Company Library folder {folder_id}", ["employee"],
                DeterministicEmbeddingProvider(), folder_id=folder_id,
            )
            document_id = document.id
        ready = api.client.get(ADMIN + "/overview", headers=root)
        assert ready.json()["company_setup"]["readable_file"] is True
        assert "setup-first.md" not in ready.text

        with api.session() as db:
            db.add(DocumentACL(document_id=document_id, user_id=api.ids["emp"], effect="deny"))
            db.commit()
        blocked = api.client.get(ADMIN + "/overview", headers=root)
        assert blocked.json()["company_setup"]["shared_folder"] is True
        assert blocked.json()["company_setup"]["readable_file"] is False
    finally:
        get_settings.cache_clear()


def test_group_rename_preserves_members_and_updates_chat_room(api):
    root, employee = api.h["root"], api.h["emp"]
    original = api.client.post(ADMIN + "/groups", headers=root, json={"name": "operations-old"}).json()
    api.client.post(ADMIN + "/groups", headers=root, json={"name": "operations-existing"})
    api.client.put(f"{ADMIN}/groups/{original['id']}/members/{api.ids['emp']}", headers=root)

    assert api.client.patch(f"{ADMIN}/groups/{original['id']}", headers=root, json={"name": "operations-existing"}).status_code == 409
    assert api.client.patch(f"{ADMIN}/groups/{original['id']}", headers=root, json={"name": "x"}).status_code == 422
    renamed = api.client.patch(f"{ADMIN}/groups/{original['id']}", headers=root, json={"name": "operations-team"})
    assert renamed.status_code == 200 and renamed.json()["name"] == "operations-team"
    assert [member["username"] for member in renamed.json()["members"]] == ["emp"]
    rooms = api.client.get("/api/v1/chats", headers=employee).json()["chats"]
    assert {room["name"] for room in rooms if room["kind"] == "group"} == {"operations-team"}


def test_allow_rule_grants_access_and_removal_revokes_it(api):
    assert not can_read(api)
    rule = api.client.post(f"{ADMIN}/documents/{api.doc}/acl", headers=api.h["root"], json={"user_id": api.ids["emp"], "effect": "allow"})
    assert rule.status_code == 201 and rule.json()["user"] == "emp"
    assert can_read(api)
    assert api.client.delete(f"{ADMIN}/documents/{api.doc}/acl/{rule.json()['id']}", headers=api.h["root"]).status_code == 200
    assert not can_read(api)


def test_group_deny_overrides_user_allow(api):
    gid = api.client.post(ADMIN + "/groups", headers=api.h["root"], json={"name": "contractors"}).json()["id"]
    api.client.put(f"{ADMIN}/groups/{gid}/members/{api.ids['emp']}", headers=api.h["root"])
    api.client.post(f"{ADMIN}/documents/{api.doc}/acl", headers=api.h["root"], json={"user_id": api.ids["emp"], "effect": "allow"})
    assert can_read(api)
    api.client.post(f"{ADMIN}/documents/{api.doc}/acl", headers=api.h["root"], json={"group_id": gid, "effect": "deny"})
    assert not can_read(api)


def test_deleting_a_group_removes_its_rules(api):
    api.client.post(f"{ADMIN}/documents/{api.doc}/acl", headers=api.h["root"], json={"user_id": api.ids["emp"], "effect": "allow"})
    gid = api.client.post(ADMIN + "/groups", headers=api.h["root"], json={"name": "temp"}).json()["id"]
    api.client.put(f"{ADMIN}/groups/{gid}/members/{api.ids['emp']}", headers=api.h["root"])
    api.client.post(f"{ADMIN}/documents/{api.doc}/acl", headers=api.h["root"], json={"group_id": gid, "effect": "deny"})
    assert not can_read(api)
    assert api.client.delete(f"{ADMIN}/groups/{gid}", headers=api.h["root"]).status_code == 200
    rules = api.client.get(f"{ADMIN}/documents/{api.doc}/acl", headers=api.h["root"]).json()["rules"]
    assert [r["effect"] for r in rules] == ["allow"]
    assert can_read(api)


def test_invalid_and_conflicting_rules_are_rejected(api):
    url = f"{ADMIN}/documents/{api.doc}/acl"
    root = api.h["root"]
    assert api.client.post(url, headers=root, json={"effect": "allow"}).status_code == 422
    assert api.client.post(url, headers=root, json={"user_id": api.ids["emp"], "group_id": 1, "effect": "allow"}).status_code == 422
    assert api.client.post(url, headers=root, json={"user_id": api.ids["emp"], "effect": "maybe"}).status_code == 422
    assert api.client.post(url, headers=root, json={"user_id": 999, "effect": "allow"}).status_code == 404
    assert api.client.post(f"{ADMIN}/documents/999/acl", headers=root, json={"user_id": api.ids["emp"], "effect": "allow"}).status_code == 404
    assert api.client.post(url, headers=root, json={"user_id": api.ids["emp"], "effect": "allow"}).status_code == 201
    assert api.client.post(url, headers=root, json={"user_id": api.ids["emp"], "effect": "allow"}).status_code == 409  # duplicate
    assert api.client.post(url, headers=root, json={"user_id": api.ids["emp"], "effect": "deny"}).status_code == 409  # conflicting
    assert api.client.delete(f"{ADMIN}/documents/{api.doc}/acl/999", headers=root).status_code == 404


def test_document_roles_can_be_changed_and_are_validated(api):
    url = f"{ADMIN}/documents/{api.doc}"
    root = api.h["root"]
    assert api.client.patch(url, headers=root, json={"allowed_roles": []}).status_code == 422
    assert api.client.patch(url, headers=root, json={"allowed_roles": ["superuser"]}).status_code == 422
    changed = api.client.patch(url, headers=root, json={"allowed_roles": ["employee", "manager", "employee"]})
    assert changed.json()["allowed_roles"] == "employee,manager"
    assert can_read(api)
    api.client.patch(url, headers=root, json={"allowed_roles": ["admin"]})
    assert not can_read(api)


def test_user_role_and_activation_changes(api):
    root = api.h["root"]
    promoted = api.client.patch(f"{ADMIN}/users/{api.ids['emp']}", headers=root, json={"role": "admin"})
    assert promoted.json()["role"] == "admin" and can_read(api)  # role takes effect on the very next request
    api.client.patch(f"{ADMIN}/users/{api.ids['emp']}", headers=root, json={"role": "employee"})
    assert not can_read(api)
    assert api.client.patch(f"{ADMIN}/users/{api.ids['emp']}", headers=root, json={"active": False}).json()["active"] is False
    assert api.client.get("/api/v1/auth/me", headers=api.h["emp"]).status_code == 401  # deactivated users lose access at once
    assert api.client.patch(f"{ADMIN}/users/{api.ids['emp']}", headers=root, json={}).status_code == 422
    assert api.client.patch(f"{ADMIN}/users/999", headers=root, json={"active": True}).status_code == 404


def test_deactivating_a_user_revokes_their_mcp_tokens_even_after_reactivation(api):
    root, employee = api.h["root"], api.h["emp"]
    token = api.client.post("/api/v1/auth/mcp-token", headers=employee, json={"label": "laptop"}).json()
    assert api.client.patch(f"{ADMIN}/users/{api.ids['emp']}", headers=root, json={"active": False}).status_code == 200
    with api.session() as db:
        assert db.get(McpToken, token["token_id"]).revoked_at is not None
    assert api.client.patch(f"{ADMIN}/users/{api.ids['emp']}", headers=root, json={"active": True}).status_code == 200
    with api.session() as db:
        assert db.get(McpToken, token["token_id"]).revoked_at is not None  # reactivation must not revive the token


def test_administrators_cannot_lock_themselves_out(api):
    root = api.h["root"]
    assert api.client.patch(f"{ADMIN}/users/{api.ids['root']}", headers=root, json={"role": "employee"}).status_code == 409
    assert api.client.patch(f"{ADMIN}/users/{api.ids['root']}", headers=root, json={"active": False}).status_code == 409
    assert api.client.patch(f"{ADMIN}/users/{api.ids['root']}", headers=root, json={"role": "admin", "active": True}).status_code == 200  # no-op is fine


def test_employee_can_change_password_and_revoke_old_sessions_and_tokens(api):
    employee = api.h["emp"]
    token = api.client.post("/api/v1/auth/mcp-token", headers=employee, json={"label": "laptop"}).json()
    assert api.client.post("/api/v1/auth/password", headers=employee, json={
        "current_password": "wrong-password-123", "new_password": "new-employee-password-456",
    }).status_code == 403
    changed = api.client.post("/api/v1/auth/password", headers=employee, json={
        "current_password": "test-password-123", "new_password": "new-employee-password-456",
    })
    assert changed.status_code == 200 and changed.json()["password_changed"] is True
    assert api.client.get("/api/v1/auth/me", headers=employee).status_code == 401
    assert api.client.post("/api/v1/auth/login", json={"username": "emp", "password": "test-password-123"}).status_code == 401
    assert api.client.post("/api/v1/auth/login", json={"username": "emp", "password": "new-employee-password-456"}).status_code == 200
    with api.session() as db:
        assert db.get(McpToken, token["token_id"]).revoked_at is not None


def test_admin_password_reset_revokes_user_sessions_without_logging_secret(api):
    root, employee = api.h["root"], api.h["emp"]
    token = api.client.post("/api/v1/auth/mcp-token", headers=employee, json={"label": "laptop"}).json()
    secret = "temporary-password-789"
    self_reset = api.client.post(f"{ADMIN}/users/{api.ids['root']}/password", headers=root,
                                 json={"new_password": secret})
    assert self_reset.status_code == 409
    reset = api.client.post(f"{ADMIN}/users/{api.ids['emp']}/password", headers=root,
                            json={"new_password": secret})
    assert reset.status_code == 200 and reset.json()["password_reset"] is True
    assert api.client.get("/api/v1/auth/me", headers=employee).status_code == 401
    assert api.client.post("/api/v1/auth/login", json={"username": "emp", "password": "test-password-123"}).status_code == 401
    assert api.client.post("/api/v1/auth/login", json={"username": "emp", "password": secret}).status_code == 200
    with api.session() as db:
        assert db.get(McpToken, token["token_id"]).revoked_at is not None
    targets = [event["target"] for event in api.client.get(ADMIN + "/audit", headers=root).json()["events"]]
    assert secret not in targets


def test_mutations_are_audited(api):
    root = api.h["root"]
    api.client.post(f"{ADMIN}/documents/{api.doc}/acl", headers=root, json={"user_id": api.ids["emp"], "effect": "deny"})
    api.client.post(ADMIN + "/groups", headers=root, json={"name": "auditors"})
    api.client.patch(f"{ADMIN}/users/{api.ids['emp']}", headers=root, json={"role": "manager"})
    actions = {(e["actor"], e["action"]) for e in api.client.get(ADMIN + "/audit", headers=root).json()["events"]}
    assert {("root", "acl_add"), ("root", "group_create"), ("root", "user_update")} <= actions


def test_audit_filters_treat_like_wildcards_literally(api):
    root = api.h["root"]
    assert api.client.post(ADMIN + "/groups", headers=root, json={"name": "audit-wildcard"}).status_code == 201
    assert api.client.get(ADMIN + "/audit", headers=root, params={"actor": "%"}).json()["events"] == []
    assert api.client.get(ADMIN + "/audit", headers=root, params={"target": "_"}).json()["events"] == []
    assert api.client.get(ADMIN + "/audit", headers=root, params={"actor": "root"}).json()["events"]


def test_folder_acl_is_inherited_and_deny_wins(api):
    root = api.h["root"]
    parent = api.client.post(ADMIN + "/folders", headers=root, json={"name": "Finance"})
    assert parent.status_code == 201
    child = api.client.post(ADMIN + "/folders", headers=root, json={"name": "Payroll", "parent_id": parent.json()["id"]})
    assert child.status_code == 201
    group = api.client.post(ADMIN + "/groups", headers=root, json={"name": "finance-team"}).json()
    api.client.put(f"{ADMIN}/groups/{group['id']}/members/{api.ids['emp']}", headers=root)
    grant = api.client.post(f"{ADMIN}/folders/{parent.json()['id']}/acl", headers=root,
                            json={"group_id": group["id"], "access_level": "viewer"})
    assert grant.status_code == 201

    with api.session() as db:
        document, _ = index_upload(db, "salary.md", "text/markdown", b"Salary records remain confidential.",
                                   f"Company Library folder {child.json()['id']}", ["employee"],
                                   DeterministicEmbeddingProvider(), folder_id=child.json()["id"])
        doc_id = document.id
    assert api.client.get(f"/api/v1/documents/{doc_id}", headers=api.h["emp"]).status_code == 200

    deny = api.client.post(f"{ADMIN}/folders/{child.json()['id']}/acl", headers=root,
                           json={"group_id": group["id"], "effect": "deny"})
    assert deny.status_code == 201
    assert api.client.get(f"/api/v1/documents/{doc_id}", headers=api.h["emp"]).status_code == 404
    assert doc_id not in {doc["id"] for doc in api.client.get("/api/v1/documents", headers=api.h["emp"]).json()["documents"]}


def test_foldered_documents_ignore_legacy_role_grants(api):
    root = api.h["root"]
    folder = api.client.post(ADMIN + "/folders", headers=root, json={"name": "Private"}).json()
    with api.session() as db:
        document, _ = index_upload(db, "private.md", "text/markdown", b"Private company planning.",
                                   f"Company Library folder {folder['id']}", ["employee"],
                                   DeterministicEmbeddingProvider(), folder_id=folder["id"])
        doc_id = document.id
        assert db.get(Document, doc_id).allowed_roles == "employee"
    assert api.client.get(f"/api/v1/documents/{doc_id}", headers=api.h["emp"]).status_code == 404


def test_two_users_only_see_the_folder_files_they_can_access(api):
    """The shared-drive boundary from account creation through list, open and search.

    The two users have the same employee role and no groups. Their only difference is a direct Viewer grant on
    one root folder, so any cross-folder result would be an authorization failure rather than a role accident.
    """
    root = api.h["root"]
    password = "folder-e2e-password-123"
    accounts = {}
    for username in ("alice-folder", "bob-folder"):
        created = api.client.post(ADMIN + "/users", headers=root,
                                  json={"username": username, "password": password, "role": "employee"})
        assert created.status_code == 200
        login = api.client.post("/api/v1/auth/login", json={"username": username, "password": password})
        assert login.status_code == 200
        accounts[username] = {
            "id": created.json()["id"],
            "headers": {"Authorization": f"Bearer {login.json()['access_token']}"},
            "folder_name": f"{username} files",
            "filename": f"{username}.md",
            "marker": f"marker-{username}",
            "other": "bob-folder" if username == "alice-folder" else "alice-folder",
        }

    for username, account in accounts.items():
        folder = api.client.post(ADMIN + "/folders", headers=root, json={"name": account["folder_name"]})
        assert folder.status_code == 201
        account["folder_id"] = folder.json()["id"]
        grant = api.client.post(f"{ADMIN}/folders/{account['folder_id']}/acl", headers=root,
                                json={"user_id": account["id"], "access_level": "viewer"})
        assert grant.status_code == 201

    with api.session() as db:
        for account in accounts.values():
            document, _ = index_upload(
                db, account["filename"], "text/markdown",
                f"{account['marker']} payroll allowance policy for {account['folder_name']}.".encode(),
                f"Company Library folder {account['folder_id']}", ["employee"],
                DeterministicEmbeddingProvider(), folder_id=account["folder_id"],
            )
            account["document_id"] = document.id

    for username, account in accounts.items():
        other = accounts[account["other"]]
        folders = api.client.get("/api/v1/folders", headers=account["headers"])
        assert folders.status_code == 200
        assert {folder["id"] for folder in folders.json()["folders"]} == {account["folder_id"]}
        assert {folder["name"] for folder in folders.json()["folders"]} == {account["folder_name"]}

        listed = api.client.get("/api/v1/documents", headers=account["headers"])
        assert listed.status_code == 200
        assert {document["id"] for document in listed.json()["documents"]} == {account["document_id"]}

        opened = api.client.get(f"/api/v1/documents/{account['document_id']}", headers=account["headers"])
        assert opened.status_code == 200
        assert account["marker"] in opened.json()["text"]
        assert api.client.get(f"/api/v1/documents/{other['document_id']}", headers=account["headers"]).status_code == 404

        search = api.client.post("/api/v1/search", headers=account["headers"],
                                 json={"query": "payroll allowance policy", "limit": 20})
        assert search.status_code == 200
        assert {result["filename"] for result in search.json()["results"]} == {account["filename"]}

    # Control: both files are searchable when the caller is allowed to see both.
    admin_search = api.client.post("/api/v1/search", headers=root,
                                   json={"query": "payroll allowance policy", "limit": 20})
    assert admin_search.status_code == 200
    assert {result["filename"] for result in admin_search.json()["results"]} >= {
        account["filename"] for account in accounts.values()
    }


def test_group_chat_follows_membership_encrypts_messages_and_rechecks_file_access(api):
    root, employee, outside = api.h["root"], api.h["emp"], api.h["boss"]
    group = api.client.post(ADMIN + "/groups", headers=root, json={"name": "chat-finance"})
    assert group.status_code == 201
    group_id = group.json()["id"]
    assert api.client.put(f"{ADMIN}/groups/{group_id}/members/{api.ids['emp']}", headers=root).status_code == 200

    rooms = api.client.get("/api/v1/chats", headers=employee)
    assert rooms.status_code == 200
    chat_id, = [room["id"] for room in rooms.json()["chats"] if room["name"] == "chat-finance"]
    assert all(room["name"] != "chat-finance" for room in api.client.get("/api/v1/chats", headers=outside).json()["chats"])
    assert api.client.get(f"/api/v1/chats/{chat_id}/messages", headers=outside).status_code == 404
    assert api.client.post(f"/api/v1/chats/{chat_id}/messages", headers=outside, json={"body": "unauthorized"}).status_code == 404
    assert api.client.post(f"/api/v1/chats/{chat_id}/messages", headers=employee, json={"body": "  "}).status_code == 422

    grant = api.client.post(f"{ADMIN}/documents/{api.doc}/acl", headers=root,
                            json={"user_id": api.ids["emp"], "effect": "allow"})
    assert grant.status_code == 201
    sent = api.client.post(f"/api/v1/chats/{chat_id}/messages", headers=employee,
                           json={"body": "Quarterly plan attached", "document_id": api.doc})
    assert sent.status_code == 201
    assert sent.json()["document"] == {"id": api.doc, "filename": "plan.md"}

    with api.session() as db:
        stored = db.execute(text("SELECT body FROM chat_messages WHERE id = :id"), {"id": sent.json()["id"]}).scalar_one()
        assert stored.startswith("enc:v2:")

    assert api.client.delete(f"{ADMIN}/documents/{api.doc}/acl/{grant.json()['id']}", headers=root).status_code == 200
    history = api.client.get(f"/api/v1/chats/{chat_id}/messages", headers=employee).json()["messages"]
    assert history[0]["body"] == "Quarterly plan attached"
    assert history[0]["document"] is None  # losing document access hides the file link in persisted history

    assert api.client.delete(f"{ADMIN}/groups/{group_id}/members/{api.ids['emp']}", headers=root).status_code == 200
    assert all(room["name"] != "chat-finance" for room in api.client.get("/api/v1/chats", headers=employee).json()["chats"])
    assert api.client.get(f"/api/v1/chats/{chat_id}/messages", headers=employee).status_code == 404
    assert api.client.delete(f"{ADMIN}/groups/{group_id}", headers=root).status_code == 200
    with api.session() as db:
        assert db.query(ChatMessage).filter_by(chat_id=chat_id).count() == 0


def test_group_and_direct_chat_history_reports_more_pages_with_exclusive_cursors(api):
    root, employee = api.h["root"], api.h["emp"]
    group_id = api.client.post(ADMIN + "/groups", headers=root, json={"name": "chat-pagination"}).json()["id"]
    assert api.client.put(f"{ADMIN}/groups/{group_id}/members/{api.ids['emp']}", headers=root).status_code == 200
    assert api.client.put(f"{ADMIN}/groups/{group_id}/members/{api.ids['boss']}", headers=root).status_code == 200
    group_chat_id = next(room["id"] for room in api.client.get("/api/v1/chats", headers=employee).json()["chats"] if room["name"] == "chat-pagination")
    direct_chat_id = api.client.post("/api/v1/chats/direct", headers=employee, json={"user_id": api.ids["boss"]}).json()["id"]

    with api.session() as db:
        for index in range(101):
            group_message = ChatMessage(chat_id=group_chat_id, sender_id=api.ids["boss"], sender_username="boss", body_encrypted="")
            db.add(group_message)
            db.flush()
            group_message.body = f"group message {index}"
        for index in range(100):
            direct_message = DirectChatMessage(chat_id=direct_chat_id, sender_id=api.ids["boss"], sender_username="boss", body_encrypted="")
            db.add(direct_message)
            db.flush()
            direct_message.body = f"direct message {index}"
        db.commit()

    group_url = f"/api/v1/chats/{group_chat_id}/messages"
    newest_page = api.client.get(f"{group_url}?limit=100", headers=employee).json()
    assert len(newest_page["messages"]) == 100 and newest_page["has_more"] is True
    assert [message["id"] for message in newest_page["messages"]] == list(range(2, 102))
    oldest_page = api.client.get(f"{group_url}?before={newest_page['messages'][0]['id']}&limit=100", headers=employee).json()
    assert [message["id"] for message in oldest_page["messages"]] == [1]
    assert oldest_page["has_more"] is False

    direct_page = api.client.get(f"/api/v1/chats/direct/{direct_chat_id}/messages?limit=100", headers=employee).json()
    assert len(direct_page["messages"]) == 100 and direct_page["has_more"] is False


def test_group_chat_message_owner_can_edit_and_tombstone_but_coworkers_cannot(api):
    root, employee, coworker = api.h["root"], api.h["emp"], api.h["boss"]
    group_id = api.client.post(ADMIN + "/groups", headers=root, json={"name": "chat-mutations"}).json()["id"]
    for user_id in (api.ids["emp"], api.ids["boss"]):
        assert api.client.put(f"{ADMIN}/groups/{group_id}/members/{user_id}", headers=root).status_code == 200
    chat_id = next(room["id"] for room in api.client.get("/api/v1/chats", headers=employee).json()["chats"] if room["name"] == "chat-mutations")
    grant = api.client.post(f"{ADMIN}/documents/{api.doc}/acl", headers=root, json={"user_id": api.ids["emp"], "effect": "allow"}).json()
    sent = api.client.post(f"/api/v1/chats/{chat_id}/messages", headers=employee,
                           json={"body": "Original text", "document_id": api.doc})
    assert sent.status_code == 201 and sent.json()["is_own"] is True

    edited = api.client.patch(f"/api/v1/chats/{chat_id}/messages/{sent.json()['id']}", headers=employee, json={"body": "Corrected text"})
    assert edited.status_code == 200 and edited.json()["body"] == "Corrected text"
    assert edited.json()["id"] == sent.json()["id"] and edited.json()["edited_at"]
    history = api.client.get(f"/api/v1/chats/{chat_id}/messages", headers=coworker).json()["messages"]
    assert history[0]["body"] == "Corrected text" and history[0]["is_own"] is False
    assert api.client.patch(f"/api/v1/chats/{chat_id}/messages/{sent.json()['id']}", headers=coworker, json={"body": "Hijack"}).status_code == 404

    deleted = api.client.delete(f"/api/v1/chats/{chat_id}/messages/{sent.json()['id']}", headers=employee)
    assert deleted.status_code == 200 and deleted.json()["deleted"] is True
    assert deleted.json()["body"] == "" and deleted.json()["document"] is None
    assert api.client.patch(f"/api/v1/chats/{chat_id}/messages/{sent.json()['id']}", headers=employee, json={"body": "Revive"}).status_code == 404
    assert api.client.delete(f"/api/v1/chats/{chat_id}/messages/{sent.json()['id']}", headers=employee).status_code == 404
    peer_view = api.client.get(f"/api/v1/chats/{chat_id}/messages", headers=coworker).json()["messages"][0]
    assert peer_view["deleted"] is True and peer_view["body"] == "" and peer_view["document"] is None
    with api.session() as db:
        raw = db.execute(text("SELECT body, document_id, deleted_at FROM chat_messages WHERE id=:id"), {"id": sent.json()["id"]}).one()
        assert raw.body.startswith("enc:v2:") and raw.document_id is None and raw.deleted_at is not None
    assert api.client.delete(f"{ADMIN}/documents/{api.doc}/acl/{grant['id']}", headers=root).status_code == 200


def test_chat_messages_link_multiple_documents_and_filter_each_reader(api):
    root, employee, coworker = api.h["root"], api.h["emp"], api.h["boss"]
    group_id = api.client.post(ADMIN + "/groups", headers=root, json={"name": "chat-files"}).json()["id"]
    for user_id in (api.ids["emp"], api.ids["boss"]):
        assert api.client.put(f"{ADMIN}/groups/{group_id}/members/{user_id}", headers=root).status_code == 200
    chat_id = next(room["id"] for room in api.client.get("/api/v1/chats", headers=employee).json()["chats"]
                   if room["name"] == "chat-files")

    with api.session() as db:
        shared, _ = index_upload(db, "shared.md", "text/markdown", b"Shared file.", "HR", ["admin"],
                                 DeterministicEmbeddingProvider())
        restricted, _ = index_upload(db, "restricted.md", "text/markdown", b"Restricted file.", "HR", ["admin"],
                                     DeterministicEmbeddingProvider())
        second, _ = index_upload(db, "second.md", "text/markdown", b"Second file.", "HR", ["admin"],
                                 DeterministicEmbeddingProvider())
        shared_id, restricted_id, second_id = shared.id, restricted.id, second.id

    for document_id in (shared_id, second_id):
        grant = api.client.post(f"{ADMIN}/documents/{document_id}/acl", headers=root,
                                json={"user_id": api.ids["emp"], "effect": "allow"})
        assert grant.status_code == 201

    sent = api.client.post(f"/api/v1/chats/{chat_id}/messages", headers=coworker, json={
        "body": "Three files",
        "document_ids": [restricted_id, shared_id, second_id],
    })
    assert sent.status_code == 201
    assert [document["id"] for document in sent.json()["documents"]] == [restricted_id, shared_id, second_id]
    assert sent.json()["document"] == {"id": restricted_id, "filename": "restricted.md"}

    # The legacy single-document projection is the first document this reader can open, not the
    # first link overall.
    employee_view = next(message for message in api.client.get(
        f"/api/v1/chats/{chat_id}/messages", headers=employee
    ).json()["messages"] if message["id"] == sent.json()["id"])
    assert [document["id"] for document in employee_view["documents"]] == [shared_id, second_id]
    assert employee_view["document"] == {"id": shared_id, "filename": "shared.md"}

    denied = api.client.post(f"/api/v1/chats/{chat_id}/messages", headers=employee, json={
        "body": "", "document_ids": [restricted_id],
    })
    assert denied.status_code == 404
    assert api.client.post(f"/api/v1/chats/{chat_id}/messages", headers=employee, json={
        "body": "", "document_id": restricted_id,
    }).status_code == 404
    assert api.client.post(f"/api/v1/chats/{chat_id}/messages", headers=employee, json={
        "body": "",
    }).status_code == 422
    assert len(api.client.get(f"/api/v1/chats/{chat_id}/messages", headers=employee).json()["messages"]) == 1

    legacy = api.client.post(f"/api/v1/chats/{chat_id}/messages", headers=employee, json={
        "body": "One file", "document_id": shared_id,
    })
    assert legacy.status_code == 201
    assert [document["id"] for document in legacy.json()["documents"]] == [shared_id]

    assert api.client.post(f"/api/v1/chats/{chat_id}/messages", headers=employee, json={
        "body": "", "document_ids": [shared_id, shared_id],
    }).status_code == 422
    assert api.client.post(f"/api/v1/chats/{chat_id}/messages", headers=employee, json={
        "body": "", "document_ids": list(range(1, 12)),
    }).status_code == 422
    assert api.client.post(f"/api/v1/chats/{chat_id}/messages", headers=employee, json={
        "body": "", "document_id": shared_id, "document_ids": [second_id],
    }).status_code == 422

    # The desktop client sends both fields for older servers; matching values are accepted.
    matching = api.client.post(f"/api/v1/chats/{chat_id}/messages", headers=employee, json={
        "body": "Matching fields", "document_id": shared_id, "document_ids": [shared_id, second_id],
    })
    assert matching.status_code == 201
    assert [document["id"] for document in matching.json()["documents"]] == [shared_id, second_id]
    assert api.client.post(f"/api/v1/chats/{chat_id}/messages", headers=employee, json={
        "body": "", "document_ids": [999999],
    }).status_code == 404

    edited = api.client.patch(f"/api/v1/chats/{chat_id}/messages/{legacy.json()['id']}", headers=employee,
                              json={"body": "Still one file"})
    assert edited.status_code == 200
    assert [document["id"] for document in edited.json()["documents"]] == [shared_id]

    deleted = api.client.delete(f"/api/v1/chats/{chat_id}/messages/{legacy.json()['id']}", headers=employee)
    assert deleted.status_code == 200
    assert deleted.json()["documents"] == [] and deleted.json()["document"] is None
    with api.session() as db:
        assert db.query(ChatMessageDocument).filter_by(message_id=legacy.json()["id"]).count() == 0

    direct_id = api.client.post("/api/v1/chats/direct", headers=employee, json={"user_id": api.ids["boss"]}).json()["id"]
    direct = api.client.post(f"/api/v1/chats/direct/{direct_id}/messages", headers=employee, json={
        "body": "Direct files", "document_ids": [shared_id, second_id],
    })
    assert direct.status_code == 201
    assert [document["id"] for document in direct.json()["documents"]] == [shared_id, second_id]
    coworker_view = api.client.get(f"/api/v1/chats/direct/{direct_id}/messages", headers=coworker).json()["messages"][0]
    assert [document["id"] for document in coworker_view["documents"]] == [shared_id, second_id]
    deleted_direct = api.client.delete(f"/api/v1/chats/direct/{direct_id}/messages/{direct.json()['id']}",
                                       headers=employee)
    assert deleted_direct.json()["documents"] == []
    with api.session() as db:
        assert db.query(DirectChatMessageDocument).filter_by(message_id=direct.json()["id"]).count() == 0

    # Deleting a linked document removes its link. Deleting the first link clears the legacy
    # column, but the remaining link must still let the owner edit the message to empty text.
    assert api.client.delete(f"/api/v1/documents/{second_id}", headers=root).status_code == 200
    remaining = next(message for message in api.client.get(
        f"/api/v1/chats/{chat_id}/messages", headers=employee
    ).json()["messages"] if message["id"] == sent.json()["id"])
    assert [document["id"] for document in remaining["documents"]] == [shared_id]
    assert api.client.delete(f"/api/v1/documents/{shared_id}", headers=root).status_code == 200
    emptied = api.client.patch(f"/api/v1/chats/{chat_id}/messages/{sent.json()['id']}", headers=coworker,
                               json={"body": ""})
    assert emptied.status_code == 200
    assert emptied.json()["body"] == ""
    assert [document["id"] for document in emptied.json()["documents"]] == [restricted_id]
    with api.session() as db:
        assert db.query(ChatMessageDocument).filter_by(message_id=sent.json()["id"]).count() == 1

    # Removing the last attachment makes the empty body invalid again.
    orphan = api.client.post(f"/api/v1/chats/{chat_id}/messages", headers=coworker, json={
        "body": "", "document_ids": [restricted_id],
    }).json()
    assert [document["id"] for document in orphan["documents"]] == [restricted_id]
    assert api.client.delete(f"/api/v1/documents/{restricted_id}", headers=root).status_code == 200
    assert api.client.patch(f"/api/v1/chats/{chat_id}/messages/{orphan['id']}", headers=coworker,
                            json={"body": ""}).status_code == 422
    with api.session() as db:
        assert db.query(ChatMessageDocument).filter_by(message_id=orphan["id"]).count() == 0


def test_direct_chat_message_mutations_are_owner_only_and_leave_unread_position(api):
    root, employee, coworker = api.h["root"], api.h["emp"], api.h["boss"]
    group_id = api.client.post(ADMIN + "/groups", headers=root, json={"name": "direct-mutations"}).json()["id"]
    for user_id in (api.ids["emp"], api.ids["boss"]):
        assert api.client.put(f"{ADMIN}/groups/{group_id}/members/{user_id}", headers=root).status_code == 200
    chat_id = api.client.post("/api/v1/chats/direct", headers=employee, json={"user_id": api.ids["boss"]}).json()["id"]
    sent = api.client.post(f"/api/v1/chats/direct/{chat_id}/messages", headers=employee, json={"body": "Direct message"}).json()
    assert sent["is_own"] is True
    assert api.client.patch(f"/api/v1/chats/direct/{chat_id}/messages/{sent['id']}", headers=coworker, json={"body": "No"}).status_code == 404
    edited = api.client.patch(f"/api/v1/chats/direct/{chat_id}/messages/{sent['id']}", headers=employee, json={"body": "Edited direct"})
    assert edited.status_code == 200 and edited.json()["body"] == "Edited direct"
    assert api.client.post(f"/api/v1/chats/direct/{chat_id}/read", headers=coworker, json={"through_message_id": sent["id"]}).status_code == 200
    incoming = api.client.post(f"/api/v1/chats/direct/{chat_id}/messages", headers=employee, json={"body": "Unread incoming"}).json()
    assert api.client.delete(f"/api/v1/chats/direct/{chat_id}/messages/{incoming['id']}", headers=employee).status_code == 200
    assert next(room["unread_count"] for room in api.client.get("/api/v1/chats", headers=coworker).json()["chats"] if room["kind"] == "direct" and room["id"] == chat_id) == 1
    with api.session() as db:
        assert db.query(DirectChatMessage).filter_by(id=incoming["id"], deleted_at=None).count() == 0


def test_chat_refuses_requests_without_both_encryption_layers(api, monkeypatch):
    monkeypatch.setenv("CYBERSHADOW_SQLITE_ENCRYPTION_ENABLED", "0")
    get_settings.cache_clear()
    try:
        response = api.client.get("/api/v1/chats", headers=api.h["emp"])
        assert response.status_code == 503
        assert "database encryption" in response.json()["detail"]
    finally:
        get_settings.cache_clear()


def test_direct_chat_is_limited_to_current_shared_group_members(api):
    root, employee, coworker = api.h["root"], api.h["emp"], api.h["boss"]
    group = api.client.post(ADMIN + "/groups", headers=root, json={"name": "dm-collaborators"}).json()
    group_id = group["id"]
    for user_id in (api.ids["emp"], api.ids["boss"]):
        assert api.client.put(f"{ADMIN}/groups/{group_id}/members/{user_id}", headers=root).status_code == 200

    people = api.client.get("/api/v1/chats/people", headers=employee)
    assert people.status_code == 200
    assert {person["id"] for person in people.json()["people"]} == {api.ids["boss"]}
    assert api.client.get("/api/v1/chats/people", headers=root).json()["people"] == []
    assert api.client.post("/api/v1/chats/direct", headers=root, json={"user_id": api.ids["emp"]}).status_code == 404
    assert api.client.post("/api/v1/chats/direct", headers=employee, json={"user_id": api.ids["emp"]}).status_code == 422

    started = api.client.post("/api/v1/chats/direct", headers=employee, json={"user_id": api.ids["boss"]})
    assert started.status_code == 200
    chat_id = started.json()["id"]
    repeated = api.client.post("/api/v1/chats/direct", headers=coworker, json={"user_id": api.ids["emp"]})
    assert repeated.status_code == 200 and repeated.json()["id"] == chat_id

    sent = api.client.post(f"/api/v1/chats/direct/{chat_id}/messages", headers=employee, json={"body": "Private check-in"})
    assert sent.status_code == 201
    assert api.client.get(f"/api/v1/chats/direct/{chat_id}/messages", headers=coworker).json()["messages"][0]["body"] == "Private check-in"
    assert api.client.get(f"/api/v1/chats/direct/{chat_id}/messages", headers=root).status_code == 404

    assert api.client.delete(f"{ADMIN}/groups/{group_id}/members/{api.ids['boss']}", headers=root).status_code == 200
    assert api.client.get(f"/api/v1/chats/direct/{chat_id}/messages", headers=employee).status_code == 404
    assert api.client.get(f"/api/v1/chats/direct/{chat_id}/messages", headers=coworker).status_code == 404


def test_chat_unread_counts_sync_and_read_positions_are_access_checked(api):
    root, employee, coworker, outsider = api.h["root"], api.h["emp"], api.h["boss"], api.h["root"]
    group_id = api.client.post(ADMIN + "/groups", headers=root, json={"name": "unread-team"}).json()["id"]
    assert api.client.put(f"{ADMIN}/groups/{group_id}/members/{api.ids['boss']}", headers=root).status_code == 200
    chat_id = next(room["id"] for room in api.client.get("/api/v1/chats", headers=coworker).json()["chats"] if room["name"] == "unread-team")
    old = api.client.post(f"/api/v1/chats/{chat_id}/messages", headers=coworker, json={"body": "Before joining"}).json()
    provisioned = api.client.post(ADMIN + "/users", headers=root, json={
        "username": "unread-new-user", "password": "welcome-password-123", "group_ids": [group_id],
    })
    assert provisioned.status_code == 200
    new_login = api.client.post("/api/v1/auth/login", json={"username": "unread-new-user", "password": "welcome-password-123"}).json()
    new_headers = {"Authorization": f"Bearer {new_login['access_token']}"}
    assert next(room["unread_count"] for room in api.client.get("/api/v1/chats", headers=new_headers).json()["chats"] if room["id"] == chat_id) == 0
    assert api.client.put(f"{ADMIN}/groups/{group_id}/members/{api.ids['emp']}", headers=root).status_code == 200
    assert next(room["unread_count"] for room in api.client.get("/api/v1/chats", headers=employee).json()["chats"] if room["id"] == chat_id) == 0

    first = api.client.post(f"/api/v1/chats/{chat_id}/messages", headers=coworker, json={"body": "New message"}).json()
    second = api.client.post(f"/api/v1/chats/{chat_id}/messages", headers=coworker, json={"body": "Another new message"}).json()
    assert api.client.get("/api/v1/chats/unread", headers=employee).json()["unread_count"] == 2
    summary = next(room for room in api.client.get("/api/v1/chats/unread", headers=employee).json()["chats"] if room["id"] == chat_id)
    assert summary["last_message_id"] == second["id"]
    assert summary["latest_unread_message_id"] == second["id"]
    assert summary["latest_unread_sender"] == "boss"
    assert "body" not in summary
    api.client.post(f"/api/v1/chats/{chat_id}/messages", headers=employee, json={"body": "My own message"})
    assert api.client.get("/api/v1/chats/unread", headers=employee).json()["unread_count"] == 2
    assert api.client.post(f"/api/v1/chats/{chat_id}/read", headers=outsider, json={"through_message_id": second["id"]}).status_code == 404
    assert api.client.post(f"/api/v1/chats/{chat_id}/read", headers=employee, json={"through_message_id": 999999}).status_code == 404
    assert api.client.post(f"/api/v1/chats/{chat_id}/read", headers=employee, json={"through_message_id": first["id"]}).status_code == 200
    assert api.client.get("/api/v1/chats/unread", headers=employee).json()["unread_count"] == 1
    api.client.post(f"/api/v1/chats/{chat_id}/read", headers=employee, json={"through_message_id": second["id"]})
    summary = next(room for room in api.client.get("/api/v1/chats/unread", headers=employee).json()["chats"] if room["id"] == chat_id)
    assert summary["latest_unread_message_id"] is None
    assert summary["latest_unread_sender"] is None
    api.client.post(f"/api/v1/chats/{chat_id}/read", headers=employee, json={"through_message_id": first["id"]})
    assert api.client.get("/api/v1/chats/unread", headers=employee).json()["unread_count"] == 0

    direct_id = api.client.post("/api/v1/chats/direct", headers=employee, json={"user_id": api.ids["boss"]}).json()["id"]
    direct_message = api.client.post(f"/api/v1/chats/direct/{direct_id}/messages", headers=coworker, json={"body": "Direct unread"}).json()
    direct_summary = next(room for room in api.client.get("/api/v1/chats", headers=employee).json()["chats"] if room["kind"] == "direct" and room["id"] == direct_id)
    assert direct_summary["unread_count"] == 1
    assert direct_summary["latest_unread_message_id"] == direct_message["id"]
    assert direct_summary["latest_unread_sender"] == "boss"
    assert api.client.post(f"/api/v1/chats/direct/{direct_id}/read", headers=employee, json={"through_message_id": direct_message["id"]}).status_code == 200
    assert api.client.get("/api/v1/chats/unread", headers=employee).json()["unread_count"] == 0

    tombstone = api.client.post(f"/api/v1/chats/{chat_id}/messages", headers=coworker, json={"body": "Remove this alert"}).json()
    assert api.client.delete(f"/api/v1/chats/{chat_id}/messages/{tombstone['id']}", headers=coworker).status_code == 200
    summary = next(room for room in api.client.get("/api/v1/chats/unread", headers=employee).json()["chats"] if room["id"] == chat_id)
    assert summary["latest_unread_message_id"] is None
    assert summary["latest_unread_sender"] is None


# --- temporary tiers cap folder access; they never grant it (ADR-030) -----------------------------------------------

def _temporary_user(api, name, tier):
    created = api.client.post(ADMIN + "/users", headers=api.h["root"], json={
        "username": name, "password": "welcome-password-123", "temporary_role": tier,
        "expires_at": (datetime.now(timezone.utc) + timedelta(days=3)).isoformat(),
    })
    assert created.status_code == 200, created.text
    login = api.client.post("/api/v1/auth/login", json={"username": name, "password": "welcome-password-123"})
    assert login.status_code == 200, login.text
    return created.json()["id"], {"Authorization": f"Bearer {login.json()['access_token']}"}


def _library_folder(api, name, text, parent_id=None):
    """A folder with one document in it and no ACLs, so any access a test sees must come from the rule under test."""
    with api.session() as db:
        folder = Folder(name=name, parent_id=parent_id)
        db.add(folder)
        db.flush()
        document, _ = index_upload(db, f"{name}.md", "text/markdown", text.encode(),
                                   f"Company Library folder {folder.id}", ["admin"],
                                   DeterministicEmbeddingProvider(), folder_id=folder.id)
        return folder.id, document.id


@pytest.mark.parametrize("tier", ["intern", "manager"])
def test_temporary_account_without_a_folder_grant_sees_nothing(api, monkeypatch, tier):
    _company_workspace(monkeypatch, api)
    folder_id, document_id = _library_folder(api, "payroll", "Confidential payroll tier marker.")
    _, headers = _temporary_user(api, f"temp-{tier}", tier)

    assert api.client.get("/api/v1/folders", headers=headers).json()["folders"] == []
    assert api.client.get(f"/api/v1/documents/{document_id}", headers=headers).status_code == 404
    listed = api.client.get("/api/v1/documents", headers=headers).json()["documents"]
    assert document_id not in {item["id"] for item in listed}
    search = api.client.post("/api/v1/search", headers=headers, json={"query": "payroll tier marker", "limit": 20})
    assert search.status_code == 200 and search.json()["results"] == []
    proposal = api.client.post("/api/v1/documents", headers=headers, data={"folder_id": str(folder_id)},
                               files={"file": ("payroll.md", b"Injected change.", "text/markdown")})
    assert proposal.status_code == 403


@pytest.mark.parametrize("tier, granted, expected", [
    ("intern", "manager", (True, False, False)),       # viewer tier caps a manager grant
    ("freelancer", "manager", (True, True, False)),    # contributor tier caps a manager grant
    ("freelancer", "viewer", (True, False, False)),    # the tier never raises a smaller grant
    ("manager", "manager", (True, True, True)),
])
def test_temporary_tier_caps_but_never_raises_a_folder_grant(api, monkeypatch, tier, granted, expected):
    _company_workspace(monkeypatch, api)
    folder_id, _ = _library_folder(api, "tiered", "Tiered folder marker.")
    user_id, _ = _temporary_user(api, f"temp-{tier}-{granted}", tier)
    with api.session() as db:
        db.add(FolderACL(folder_id=folder_id, user_id=user_id, access_level=granted, effect="allow"))
        db.commit()
        user = db.get(User, user_id)
        assert (can_read_folder(db, user, folder_id), can_write_folder(db, user, folder_id),
                can_manage_folder(db, user, folder_id)) == expected


def test_explicit_deny_still_blocks_a_granted_temporary_account(api, monkeypatch):
    _company_workspace(monkeypatch, api)
    parent_id, parent_doc = _library_folder(api, "granted-parent", "Parent folder marker.")
    child_id, child_doc = _library_folder(api, "denied-child", "Child folder marker.", parent_id=parent_id)
    user_id, headers = _temporary_user(api, "temp-denied", "freelancer")
    with api.session() as db:
        db.add(FolderACL(folder_id=parent_id, user_id=user_id, access_level="viewer", effect="allow"))
        db.add(FolderACL(folder_id=child_id, user_id=user_id, access_level="viewer", effect="deny"))
        db.commit()
    assert api.client.get(f"/api/v1/documents/{parent_doc}", headers=headers).status_code == 200
    assert api.client.get(f"/api/v1/documents/{child_doc}", headers=headers).status_code == 404


def test_temporary_manager_cannot_change_acls_on_folders_it_was_not_granted(api, monkeypatch):
    _company_workspace(monkeypatch, api)
    folder_id, _ = _library_folder(api, "restricted", "Restricted folder marker.")
    _, headers = _temporary_user(api, "temp-acl-manager", "manager")
    acl_url = f"{ADMIN}/folders/{folder_id}/acl"
    assert api.client.get(acl_url, headers=headers).status_code == 403
    widened = api.client.post(acl_url, headers=headers, json={"user_id": api.ids["emp"], "access_level": "viewer"})
    assert widened.status_code == 403
    with api.session() as db:
        assert db.query(FolderACL).filter_by(folder_id=folder_id).count() == 0
