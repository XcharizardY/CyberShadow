"""Account administration plus folder-scoped sharing and document permissions.

Account and group administration is admin-only. Folder permissions can be managed by an administrator or a
Folder Manager on that tree. Every mutation writes an audit event; permission changes take effect on the next
request because authorization is evaluated per request and never cached (see services/authorization.py).
"""
from datetime import datetime, timedelta, timezone
import hashlib
import re
import secrets
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field, field_validator
from sqlalchemy.orm import Session

from .config import WorkspaceType, get_settings
from .db import get_db
from .models import ChatMessage, CompanyInvitation, DirectChat, Document, DocumentACL, DocumentChangeRequest, Folder, FolderACL, Group, GroupChat, User, UserIdentity
from .security import current_user, hash_password, require_role, revoke_all_mcp_tokens
from .services.accounts import is_user_active, utc_iso, utcnow_naive
from .services.authorization import can_manage_folder
from .services.audit import audit
from .services.chat_read_state import initialize_group_read_state

router = APIRouter(prefix="/api/v1/admin", tags=["admin"])

Role = Literal["employee", "manager", "admin"]


class UserPatch(BaseModel):
    role: Role | None = None
    active: bool | None = None
    expires_at: datetime | None = None
    email: str | None = Field(default=None, max_length=320)

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip().lower()
        if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", value):
            raise ValueError("Enter a valid email address")
        return value

    @field_validator("expires_at")
    @classmethod
    def normalize_expiry(cls, value: datetime | None) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None:
            raise ValueError("Expiry time must include a timezone")
        return value.astimezone(timezone.utc).replace(tzinfo=None)


class PasswordReset(BaseModel):
    new_password: str = Field(min_length=12, max_length=256)


class GroupCreate(BaseModel):
    name: str = Field(pattern=r"^[A-Za-z0-9 _.-]{2,80}$")


class CompanyInvitationCreate(BaseModel):
    username: str = Field(pattern=r"^[A-Za-z0-9_.-]{3,80}$")
    group_ids: list[int] = Field(default_factory=list, max_length=50)


class AclRuleCreate(BaseModel):
    user_id: int | None = None
    group_id: int | None = None
    effect: Literal["allow", "deny"]


class DocumentRolesPatch(BaseModel):
    allowed_roles: list[Role] = Field(min_length=1)


class FolderCreate(BaseModel):
    name: str = Field(min_length=1, max_length=160, pattern=r"^[^/\\]+$")
    parent_id: int | None = None

    @field_validator("name")
    @classmethod
    def nonblank_name(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("Folder name cannot be blank")
        return value


class FolderRename(BaseModel):
    name: str = Field(min_length=1, max_length=160, pattern=r"^[^/\\]+$")

    @field_validator("name")
    @classmethod
    def nonblank_name(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("Folder name cannot be blank")
        return value


class FolderAclCreate(BaseModel):
    user_id: int | None = None
    group_id: int | None = None
    access_level: Literal["viewer", "contributor", "manager"] = "viewer"
    effect: Literal["allow", "deny"] = "allow"


def _get(db: Session, model, ident: int, label: str):
    row = db.get(model, ident)
    if row is None:
        raise HTTPException(404, f"{label} not found")
    return row


def _user_json(user: User) -> dict:
    return {
        "id": user.id,
        "username": user.username,
        "email": user.email,
        "role": user.role,
        "active": is_user_active(user),
        "temporary_role": user.temporary_role,
        "expires_at": utc_iso(user.expires_at),
        "groups": sorted(group.name for group in user.groups),
    }


def _company_invitation_json(invitation: CompanyInvitation, now: datetime) -> dict:
    status = (
        "revoked" if invitation.revoked_at is not None
        else "redeemed" if invitation.redeemed_at is not None
        else "expired" if invitation.expires_at <= now
        else "pending"
    )
    return {
        "id": invitation.id,
        "username": invitation.username,
        "groups": sorted(group.name for group in invitation.groups),
        "status": status,
        "created_at": utc_iso(invitation.created_at),
        "expires_at": utc_iso(invitation.expires_at),
        "redeemed_at": utc_iso(invitation.redeemed_at),
        "revoked_at": utc_iso(invitation.revoked_at),
    }


def _group_json(group: Group) -> dict:
    return {"id": group.id, "name": group.name, "members": sorted(({"id": u.id, "username": u.username} for u in group.users), key=lambda m: m["username"])}


def _rule_json(db: Session, rule: DocumentACL) -> dict:
    user = db.get(User, rule.user_id) if rule.user_id else None
    group = db.get(Group, rule.group_id) if rule.group_id else None
    return {"id": rule.id, "effect": rule.effect, "user_id": rule.user_id, "user": user.username if user else None, "group_id": rule.group_id, "group": group.name if group else None}


def _folder_rule_json(db: Session, rule: FolderACL) -> dict:
    user = db.get(User, rule.user_id) if rule.user_id else None
    group = db.get(Group, rule.group_id) if rule.group_id else None
    return {"id": rule.id, "effect": rule.effect, "access_level": rule.access_level,
            "user_id": rule.user_id, "user": user.username if user else None,
            "group_id": rule.group_id, "group": group.name if group else None}


def _can_manage(db: Session, user: User, folder_id: int) -> bool:
    return user.role == "admin" or can_manage_folder(db, user, folder_id)


def _require_encrypted_library() -> None:
    if not get_settings().storage_encryption_enabled:
        raise HTTPException(503, "Enable encrypted company storage before using the folder library")
    if not get_settings().sqlite_encryption_enabled:
        raise HTTPException(503, "Enable whole-database SQLCipher encryption before using the folder library")


@router.get("/folders")
def list_folders(db: Session = Depends(get_db), _: User = Depends(require_role("admin"))):
    folders = db.query(Folder).order_by(Folder.parent_id, Folder.name, Folder.id).all()
    return {"folders": [{"id": folder.id, "name": folder.name, "parent_id": folder.parent_id,
                          "created_at": folder.created_at} for folder in folders]}


@router.post("/folders", status_code=201)
def create_folder(payload: FolderCreate, request: Request, db: Session = Depends(get_db), user: User = Depends(current_user)):
    _require_encrypted_library()
    if payload.parent_id is not None:
        parent = db.get(Folder, payload.parent_id)
        if parent is None:
            raise HTTPException(404, "Parent folder not found")
        if not _can_manage(db, user, parent.id):
            raise HTTPException(403, "Folder manager access required")
    elif user.role != "admin":
        raise HTTPException(403, "Only administrators can create a root folder")
    siblings = db.query(Folder.id).filter(Folder.parent_id == payload.parent_id, Folder.name == payload.name.strip()).first()
    if siblings:
        raise HTTPException(409, "A folder with that name already exists here")
    folder = Folder(name=payload.name.strip(), parent_id=payload.parent_id, created_by=user.id)
    db.add(folder); db.commit(); db.refresh(folder)
    audit(db, user.username, "folder_create", f"{folder.id}:{folder.name}", request_id=request.state.request_id)
    return {"id": folder.id, "name": folder.name, "parent_id": folder.parent_id}


@router.patch("/folders/{folder_id}")
def rename_folder(folder_id: int, payload: FolderRename, request: Request, db: Session = Depends(get_db), user: User = Depends(current_user)):
    _require_encrypted_library()
    folder = _get(db, Folder, folder_id, "Folder")
    if not _can_manage(db, user, folder_id):
        raise HTTPException(403, "Folder manager access required")
    duplicate = db.query(Folder.id).filter(
        Folder.parent_id == folder.parent_id,
        Folder.name == payload.name,
        Folder.id != folder.id,
    ).first()
    if duplicate:
        raise HTTPException(409, "A folder with that name already exists here")
    old_name = folder.name
    if old_name != payload.name:
        folder.name = payload.name
        db.commit()
        audit(db, user.username, "folder_rename", f"{folder.id}:{old_name}->{folder.name}", request_id=request.state.request_id)
    return {"id": folder.id, "name": folder.name, "parent_id": folder.parent_id}


@router.delete("/folders/{folder_id}")
def delete_folder(folder_id: int, request: Request, db: Session = Depends(get_db), user: User = Depends(current_user)):
    folder = _get(db, Folder, folder_id, "Folder")
    if not _can_manage(db, user, folder_id):
        raise HTTPException(403, "Folder manager access required")
    if db.query(Folder.id).filter(Folder.parent_id == folder_id).first() or db.query(Document.id).filter(Document.folder_id == folder_id).first():
        raise HTTPException(409, "Move or delete the folder contents before deleting this folder")
    db.query(FolderACL).filter_by(folder_id=folder_id).delete(synchronize_session=False)
    name = folder.name
    db.delete(folder); db.commit()
    audit(db, user.username, "folder_delete", f"{folder_id}:{name}", request_id=request.state.request_id)
    return {"deleted": folder_id}


@router.get("/folders/{folder_id}/acl")
def list_folder_acl(folder_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    folder = _get(db, Folder, folder_id, "Folder")
    if not _can_manage(db, user, folder_id):
        raise HTTPException(403, "Folder manager access required")
    rules = db.query(FolderACL).filter_by(folder_id=folder_id).order_by(FolderACL.id).all()
    return {"folder_id": folder.id, "name": folder.name, "rules": [_folder_rule_json(db, rule) for rule in rules]}


@router.post("/folders/{folder_id}/acl", status_code=201)
def add_folder_acl(folder_id: int, payload: FolderAclCreate, request: Request, db: Session = Depends(get_db), user: User = Depends(current_user)):
    _require_encrypted_library()
    folder = _get(db, Folder, folder_id, "Folder")
    if not _can_manage(db, user, folder_id):
        raise HTTPException(403, "Folder manager access required")
    if (payload.user_id is None) == (payload.group_id is None):
        raise HTTPException(422, "Provide exactly one of user_id or group_id")
    principal = _get(db, User, payload.user_id, "User") if payload.user_id is not None else _get(db, Group, payload.group_id, "Group")
    existing = db.query(FolderACL).filter_by(folder_id=folder.id, user_id=payload.user_id, group_id=payload.group_id).first()
    if existing:
        raise HTTPException(409, "An access rule already exists for this principal")
    rule = FolderACL(folder_id=folder.id, user_id=payload.user_id, group_id=payload.group_id,
                     access_level=payload.access_level, effect=payload.effect)
    db.add(rule); db.commit(); db.refresh(rule)
    principal_name = principal.username if payload.user_id is not None else principal.name
    audit(db, user.username, "folder_acl_add", f"{folder.id} {payload.effect} {payload.access_level} {principal_name}", request_id=request.state.request_id)
    return _folder_rule_json(db, rule)


@router.delete("/folders/{folder_id}/acl/{rule_id}")
def remove_folder_acl(folder_id: int, rule_id: int, request: Request, db: Session = Depends(get_db), user: User = Depends(current_user)):
    folder = _get(db, Folder, folder_id, "Folder")
    if not _can_manage(db, user, folder_id):
        raise HTTPException(403, "Folder manager access required")
    rule = db.get(FolderACL, rule_id)
    if rule is None or rule.folder_id != folder_id:
        raise HTTPException(404, "Rule not found")
    db.delete(rule); db.commit()
    audit(db, user.username, "folder_acl_remove", f"folder {folder_id} rule {rule_id}", request_id=request.state.request_id)
    return {"deleted": rule_id}


# --- users ---------------------------------------------------------------------------------------------------

@router.post("/invitations", status_code=201)
def create_company_invitation(
    payload: CompanyInvitationCreate,
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(require_role("admin")),
):
    if get_settings().effective_workspace_type != WorkspaceType.COMPANY:
        raise HTTPException(404, "Employee invitations are available only in a Company workspace")

    admin_id, admin_username = admin.id, admin.username
    if db.get_bind().dialect.name == "sqlite":
        # The admin dependency has read the user row already. Start a write transaction before checking for a
        # duplicate active invitation so concurrent clicks cannot issue multiple codes for the same username.
        db.commit()
        db.connection().exec_driver_sql("BEGIN IMMEDIATE")
    username = payload.username.strip()
    now = utcnow_naive()
    if db.query(User.id).filter(User.username == username).first():
        raise HTTPException(409, "That username is already in use")
    if db.query(CompanyInvitation.id).filter(
        CompanyInvitation.username == username,
        CompanyInvitation.redeemed_at.is_(None),
        CompanyInvitation.revoked_at.is_(None),
        CompanyInvitation.expires_at > now,
    ).first():
        raise HTTPException(409, "There is already a pending invitation for that username")

    group_ids = set(payload.group_ids)
    if any(group_id < 1 for group_id in group_ids):
        raise HTTPException(422, "Group IDs must be positive")
    groups = db.query(Group).filter(Group.id.in_(group_ids)).all() if group_ids else []
    if len(groups) != len(group_ids):
        raise HTTPException(404, "One or more groups not found")

    code = secrets.token_urlsafe(32)
    invitation = CompanyInvitation(
        username=username,
        token_digest=hashlib.sha256(code.encode("ascii")).hexdigest(),
        created_by_id=admin_id,
        expires_at=now + timedelta(days=7),
        groups=groups,
    )
    db.add(invitation)
    db.commit()
    db.refresh(invitation)
    audit(db, admin_username, "company_invitation_create", f"invitation {invitation.id} for {username}", request_id=request.state.request_id)
    return {"invitation": _company_invitation_json(invitation, now), "code": code}


@router.get("/invitations")
def list_company_invitations(
    db: Session = Depends(get_db),
    _: User = Depends(require_role("admin")),
):
    if get_settings().effective_workspace_type != WorkspaceType.COMPANY:
        raise HTTPException(404, "Employee invitations are available only in a Company workspace")
    now = utcnow_naive()
    rows = db.query(CompanyInvitation).order_by(CompanyInvitation.created_at.desc(), CompanyInvitation.id.desc()).limit(200).all()
    return {"invitations": [_company_invitation_json(row, now) for row in rows]}


@router.post("/invitations/{invitation_id}/revoke")
def revoke_company_invitation(
    invitation_id: int,
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(require_role("admin")),
):
    if get_settings().effective_workspace_type != WorkspaceType.COMPANY:
        raise HTTPException(404, "Employee invitations are available only in a Company workspace")
    admin_username = admin.username
    if db.get_bind().dialect.name == "sqlite":
        db.commit()
        db.connection().exec_driver_sql("BEGIN IMMEDIATE")
    now = utcnow_naive()
    changed = db.query(CompanyInvitation).filter(
        CompanyInvitation.id == invitation_id,
        CompanyInvitation.redeemed_at.is_(None),
        CompanyInvitation.revoked_at.is_(None),
        CompanyInvitation.expires_at > now,
    ).update({CompanyInvitation.revoked_at: now}, synchronize_session=False)
    if changed != 1:
        db.rollback()
        invitation = db.get(CompanyInvitation, invitation_id)
        if invitation is None:
            raise HTTPException(404, "Invitation not found")
        raise HTTPException(409, "Only a pending invitation can be revoked")
    db.commit()
    audit(db, admin_username, "company_invitation_revoke", f"invitation {invitation_id}", request_id=request.state.request_id)
    return {"id": invitation_id, "revoked": True}

@router.get("/users")
def list_users(db: Session = Depends(get_db), _: User = Depends(require_role("admin"))):
    return {"users": [_user_json(user) for user in db.query(User).order_by(User.username).all()]}


@router.patch("/users/{user_id}")
def update_user(user_id: int, payload: UserPatch, request: Request, db: Session = Depends(get_db), admin: User = Depends(require_role("admin"))):
    user = _get(db, User, user_id, "User")
    expiry_provided = "expires_at" in payload.model_fields_set
    email_provided = "email" in payload.model_fields_set
    if payload.role is None and payload.active is None and not expiry_provided and not email_provided:
        raise HTTPException(422, "Provide role, active status, temporary expiry, or work email")
    if email_provided and payload.email and db.query(User.id).filter(User.email == payload.email, User.id != user_id).first():
        raise HTTPException(409, "That email is already assigned to another account")
    if expiry_provided and payload.role is not None and payload.role != user.role:
        raise HTTPException(422, "Change the account role and temporary expiry in separate requests")
    if expiry_provided:
        if user.temporary_role is None:
            raise HTTPException(422, "Only temporary-access accounts have an expiry time")
        if payload.expires_at is None or payload.expires_at <= utcnow_naive():
            raise HTTPException(422, "Temporary account expiry must be in the future")
    changing_role = payload.role is not None and payload.role != user.role
    deactivating = payload.active is False and user.active
    if user.id == admin.id and (changing_role or deactivating):
        raise HTTPException(409, "Administrators cannot change their own role or deactivate themselves")
    changes = []
    if changing_role:
        changes.append(f"role {user.role}->{payload.role}")
        user.role = payload.role
        if user.temporary_role is not None:
            changes.append(f"temporary role {user.temporary_role} cleared")
            user.temporary_role = None
            user.expires_at = None
    if expiry_provided and payload.expires_at != user.expires_at:
        changes.append(f"temporary expiry {utc_iso(user.expires_at)}->{utc_iso(payload.expires_at)}")
        user.expires_at = payload.expires_at
        user.session_version += 1
        revoke_all_mcp_tokens(db, user)
    if email_provided and payload.email != user.email:
        changes.append("work email updated")
        user.email = payload.email
        db.query(UserIdentity).filter_by(user_id=user.id).delete(synchronize_session=False)
        user.session_version += 1
        revoke_all_mcp_tokens(db, user)
    if payload.active is not None and payload.active != user.active:
        changes.append(f"active {user.active}->{payload.active}")
        user.active = payload.active
        if payload.active is False:
            # Any token issued before this access withdrawal remains invalid after reactivation. Login tokens carry the
            # session version; MCP tokens carry no version, so they are revoked by ID instead.
            user.session_version += 1
            revoke_all_mcp_tokens(db, user)
    db.commit()
    audit(db, admin.username, "user_update", f"{user.username}: {', '.join(changes) or 'no change'}", request_id=request.state.request_id)
    return _user_json(user)


@router.delete("/users/{user_id}")
def delete_user(user_id: int, request: Request, db: Session = Depends(get_db), admin: User = Depends(require_role("admin"))):
    """Remove an inactive Company account without deleting chat or file-change history."""
    settings = get_settings()
    if settings.effective_workspace_type.value != "COMPANY":
        raise HTTPException(403, "Account removal is available only in a Company workspace")
    user = _get(db, User, user_id, "User")
    if user.id == admin.id:
        raise HTTPException(409, "You cannot delete your own account")
    if user.username == settings.bootstrap_admin_username and settings.bootstrap_admin_password:
        raise HTTPException(409, "This account is configured as the bootstrap administrator. Clear its bootstrap settings before deleting it.")
    if is_user_active(user):
        raise HTTPException(409, "Deactivate this account before deleting it")
    if db.query(DirectChat.id).filter(
        (DirectChat.low_user_id == user.id) | (DirectChat.high_user_id == user.id)
    ).first():
        raise HTTPException(409, "This account has direct-chat history. Keep it deactivated to preserve those conversations.")
    if db.query(DocumentChangeRequest.id).filter_by(requested_by_id=user.id).first():
        raise HTTPException(409, "This account has file-change history. Keep it deactivated to preserve those records.")
    if user.role == "admin":
        other_active_admin = any(
            candidate.id != user.id and is_user_active(candidate)
            for candidate in db.query(User).filter_by(role="admin").all()
        )
        if not other_active_admin:
            raise HTTPException(409, "At least one other active administrator must remain")

    username, role = user.username, user.role
    audit(db, admin.username, "user_delete", f"{username} role {role}", request_id=request.state.request_id)
    db.delete(user)
    db.commit()
    return {"deleted": user_id}


@router.post("/users/{user_id}/password")
def reset_user_password(user_id: int, payload: PasswordReset, request: Request, db: Session = Depends(get_db), admin: User = Depends(require_role("admin"))):
    user = _get(db, User, user_id, "User")
    if user.id == admin.id:
        raise HTTPException(409, "Use the self-service password change for your own account")
    user.password_hash = hash_password(payload.new_password)
    user.session_version += 1
    revoke_all_mcp_tokens(db, user)
    db.commit()
    audit(db, admin.username, "user_password_reset", user.username, request_id=request.state.request_id)
    return {"password_reset": True}


# --- groups --------------------------------------------------------------------------------------------------

@router.get("/groups")
def list_groups(db: Session = Depends(get_db), _: User = Depends(require_role("admin"))):
    return {"groups": [_group_json(group) for group in db.query(Group).order_by(Group.name).all()]}


@router.post("/groups", status_code=201)
def create_group(payload: GroupCreate, request: Request, db: Session = Depends(get_db), admin: User = Depends(require_role("admin"))):
    if db.query(Group).filter_by(name=payload.name).first():
        raise HTTPException(409, "Group name exists")
    group = Group(name=payload.name)
    db.add(group)
    db.flush()
    db.add(GroupChat(group_id=group.id))
    db.commit()
    audit(db, admin.username, "group_create", group.name, request_id=request.state.request_id)
    return _group_json(group)


@router.patch("/groups/{group_id}")
def rename_group(group_id: int, payload: GroupCreate, request: Request, db: Session = Depends(get_db), admin: User = Depends(require_role("admin"))):
    group = _get(db, Group, group_id, "Group")
    duplicate = db.query(Group.id).filter(Group.name == payload.name, Group.id != group.id).first()
    if duplicate:
        raise HTTPException(409, "Group name exists")
    old_name = group.name
    if old_name != payload.name:
        group.name = payload.name
        db.commit()
        audit(db, admin.username, "group_rename", f"{old_name}->{group.name}", request_id=request.state.request_id)
    return _group_json(group)


@router.delete("/groups/{group_id}")
def delete_group(group_id: int, request: Request, db: Session = Depends(get_db), admin: User = Depends(require_role("admin"))):
    group = _get(db, Group, group_id, "Group")
    name = group.name
    chat = db.query(GroupChat).filter_by(group_id=group.id).one_or_none()
    if chat is not None:
        db.query(ChatMessage).filter_by(chat_id=chat.id).delete(synchronize_session=False)
        db.delete(chat)
        db.flush()  # Delete the chat before its group; the group's FK cascade would otherwise race the ORM delete.
    db.query(DocumentACL).filter_by(group_id=group.id).delete()  # do not rely on database-level cascades
    db.query(FolderACL).filter_by(group_id=group.id).delete()
    db.delete(group)
    db.commit()
    audit(db, admin.username, "group_delete", name, request_id=request.state.request_id)
    return {"deleted": group_id}


@router.put("/groups/{group_id}/members/{user_id}")
def add_group_member(group_id: int, user_id: int, request: Request, db: Session = Depends(get_db), admin: User = Depends(require_role("admin"))):
    group, user = _get(db, Group, group_id, "Group"), _get(db, User, user_id, "User")
    if user not in group.users:
        group.users.append(user)
        db.flush()
        initialize_group_read_state(db, user.id, group.id)
        db.commit()
        audit(db, admin.username, "group_member_add", f"{group.name}: {user.username}", request_id=request.state.request_id)
    return {"group_id": group.id, "user_id": user.id}


@router.delete("/groups/{group_id}/members/{user_id}")
def remove_group_member(group_id: int, user_id: int, request: Request, db: Session = Depends(get_db), admin: User = Depends(require_role("admin"))):
    group, user = _get(db, Group, group_id, "Group"), _get(db, User, user_id, "User")
    if user in group.users:
        group.users.remove(user)
        db.commit()
        audit(db, admin.username, "group_member_remove", f"{group.name}: {user.username}", request_id=request.state.request_id)
    return {"group_id": group.id, "user_id": user.id}


# --- document permissions -------------------------------------------------------------------------------------

@router.get("/documents/{document_id}/acl")
def list_document_acl(document_id: int, db: Session = Depends(get_db), _: User = Depends(require_role("admin"))):
    document = _get(db, Document, document_id, "Document")
    rules = db.query(DocumentACL).filter_by(document_id=document.id).order_by(DocumentACL.id).all()
    return {"document_id": document.id, "filename": document.filename, "allowed_roles": document.allowed_roles, "rules": [_rule_json(db, rule) for rule in rules]}


@router.post("/documents/{document_id}/acl", status_code=201)
def add_acl_rule(document_id: int, payload: AclRuleCreate, request: Request, db: Session = Depends(get_db), admin: User = Depends(require_role("admin"))):
    document = _get(db, Document, document_id, "Document")
    if (payload.user_id is None) == (payload.group_id is None):
        raise HTTPException(422, "Provide exactly one of user_id or group_id")
    principal = _get(db, User, payload.user_id, "User") if payload.user_id is not None else _get(db, Group, payload.group_id, "Group")
    name = principal.username if payload.user_id is not None else principal.name
    existing = db.query(DocumentACL).filter_by(document_id=document.id, user_id=payload.user_id, group_id=payload.group_id).first()
    if existing:
        if existing.effect == payload.effect:
            raise HTTPException(409, "This rule already exists")
        raise HTTPException(409, f"A {existing.effect} rule already exists for this principal; remove it first")
    rule = DocumentACL(document_id=document.id, user_id=payload.user_id, group_id=payload.group_id, effect=payload.effect)
    db.add(rule)
    db.commit()
    audit(db, admin.username, "acl_add", f"doc {document.id} {payload.effect} {name}", request_id=request.state.request_id)
    return _rule_json(db, rule)


@router.delete("/documents/{document_id}/acl/{rule_id}")
def remove_acl_rule(document_id: int, rule_id: int, request: Request, db: Session = Depends(get_db), admin: User = Depends(require_role("admin"))):
    rule = db.get(DocumentACL, rule_id)
    if rule is None or rule.document_id != document_id:
        raise HTTPException(404, "Rule not found")
    summary = f"doc {document_id} {rule.effect} rule {rule_id}"
    db.delete(rule)
    db.commit()
    audit(db, admin.username, "acl_remove", summary, request_id=request.state.request_id)
    return {"deleted": rule_id}


@router.patch("/documents/{document_id}")
def update_document_roles(document_id: int, payload: DocumentRolesPatch, request: Request, db: Session = Depends(get_db), admin: User = Depends(require_role("admin"))):
    document = _get(db, Document, document_id, "Document")
    previous = document.allowed_roles
    document.allowed_roles = ",".join(sorted(set(payload.allowed_roles)))
    db.commit()
    audit(db, admin.username, "document_roles_update", f"doc {document.id}: {previous} -> {document.allowed_roles}", request_id=request.state.request_id)
    return {"id": document.id, "allowed_roles": document.allowed_roles}
