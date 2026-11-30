"""HTTP routes and request models for authentication and workspace identity."""

import base64
import hashlib
import logging
import os
import re
import secrets
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

import jwt
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.responses import RedirectResponse
from pydantic import BaseModel, ConfigDict, Field, model_validator
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .config import WorkspaceType, get_settings
from .db import get_db
from .models import CompanyInvitation, User, UserIdentity
from .security import (
    MCP_SCOPE, current_user, hash_password,
    issue_mcp_token as issue_mcp_token_service, list_mcp_tokens, require_role,
    revoke_all_mcp_tokens, revoke_login_token, revoke_mcp_token,
    needs_rehash, set_session_cookie, token_for, token_is_active,
    verify_login, verify_password,
)
from .services.accounts import active_user_predicate, is_user_active, utcnow_naive
from .services.audit import audit
from .services.client_ip import resolve_client_ip
from .services.login_throttle import LoginThrottle
from .services.chat_read_state import initialize_group_read_state

logger = logging.getLogger("cybershadow.app")
router = APIRouter()
login_throttle = LoginThrottle()


def client_ip(request: Request) -> str:
    """The socket peer, unless that peer is a configured proxy: then the first untrusted X-Forwarded-For hop."""
    return resolve_client_ip(
        request.client.host if request.client else None,
        request.headers.get("X-Forwarded-For"),
        get_settings().trusted_proxy_networks,
    )


class Login(BaseModel): username: str = Field(max_length=320); password: str = Field(max_length=256)


class InitialAccount(BaseModel):
    username: str = Field(pattern=r"^[A-Za-z0-9_.-]{3,80}$")
    password: str = Field(min_length=12, max_length=256)
    email: str | None = Field(default=None, max_length=320)

    @model_validator(mode="after")
    def normalize_email(self):
        if self.email is not None:
            self.email = self.email.strip().lower()
            if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", self.email):
                raise ValueError("Enter a valid email address")
        return self


class CompanySignup(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str = Field(pattern=r"^[A-Za-z0-9_.-]{3,80}$")
    password: str = Field(min_length=12, max_length=256)


class CompanyInvitationRedeem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    code: str = Field(pattern=r"^[A-Za-z0-9_-]{43}$")
    password: str = Field(min_length=12, max_length=256)


class PasswordChange(BaseModel):
    current_password: str = Field(min_length=1, max_length=256)
    new_password: str = Field(min_length=12, max_length=256)


class Token(BaseModel): access_token: str; token_type: str = "bearer"


@router.post("/api/v1/auth/login", response_model=Token)
def login(payload: Login, request: Request, response: Response, db: Session = Depends(get_db)):
    settings = get_settings()
    peer_ip = client_ip(request)
    identifier = payload.username.strip()
    account_key, ip_key = f"account|{peer_ip}|{identifier.lower()}", f"ip|{peer_ip}"
    limits = ((account_key, settings.login_max_failures), (ip_key, settings.login_ip_max_failures))
    reservation_keys = tuple(key for key, limit in limits if limit > 0)
    wait = login_throttle.begin_attempt(limits, settings.login_lockout_seconds)
    if wait:  # checked before the password, so a blocked client also costs no PBKDF2 time
        audit(db, "authentication", "authentication", outcome="throttled", request_id=request.state.request_id)
        raise HTTPException(429, f"Too many failed login attempts. Try again in {wait} seconds.", headers={"Retry-After": str(wait)})
    reservation_finished = False
    try:
        user = db.query(User).filter_by(username=identifier).one_or_none()
        if user is None and "@" in identifier:
            user = db.query(User).filter(User.email == identifier.lower()).one_or_none()
        # Password is always checked first so timing does not reveal inactive accounts.
        valid_credentials = verify_login(user, payload.password) and is_user_active(user)
        login_throttle.finish_attempt(reservation_keys, settings.login_lockout_seconds, failed=not valid_credentials)
        reservation_finished = True
    finally:
        if not reservation_finished:
            login_throttle.finish_attempt(reservation_keys, settings.login_lockout_seconds, failed=False)
    if not valid_credentials:
        audit(db, "authentication", "authentication", outcome="denied", request_id=request.state.request_id)
        raise HTTPException(401, "Invalid credentials")
    if needs_rehash(user.password_hash):  # upgrade legacy or weaker hashes while the verified plaintext is in hand
        user.password_hash = hash_password(payload.password)
        db.commit()
    audit(db, user.username, "authentication", request_id=request.state.request_id)
    access_token = token_for(user)
    # The browser authenticates with this cookie, which page scripts cannot read. The JSON token remains for CLI/MCP clients.
    set_session_cookie(response, access_token)
    return Token(access_token=access_token)


def _oidc_providers():
    settings = get_settings()
    if settings.effective_workspace_type != WorkspaceType.COMPANY:
        return []
    providers = []
    if settings.google_client_id and settings.google_client_secret:
        providers.append({"id": "google", "name": "Google"})
    if all((settings.oidc_issuer, settings.oidc_authorization_endpoint, settings.oidc_token_endpoint,
            settings.oidc_jwks_uri, settings.oidc_client_id, settings.oidc_client_secret)):
        providers.append({"id": "oidc", "name": settings.oidc_provider_name})
    return providers


def _oidc_config(provider: str):
    settings = get_settings()
    if provider == "google" and settings.google_client_id and settings.google_client_secret:
        return {
            "client_id": settings.google_client_id, "client_secret": settings.google_client_secret,
            "issuer": "https://accounts.google.com", "issuers": {"https://accounts.google.com", "accounts.google.com"},
            "authorization_endpoint": "https://accounts.google.com/o/oauth2/v2/auth",
            "token_endpoint": "https://oauth2.googleapis.com/token",
            "jwks_uri": "https://www.googleapis.com/oauth2/v3/certs",
        }
    if provider == "oidc" and any(item["id"] == "oidc" for item in _oidc_providers()):
        return {
            "client_id": settings.oidc_client_id, "client_secret": settings.oidc_client_secret,
            "issuer": settings.oidc_issuer, "issuers": {settings.oidc_issuer},
            "authorization_endpoint": settings.oidc_authorization_endpoint,
            "token_endpoint": settings.oidc_token_endpoint, "jwks_uri": settings.oidc_jwks_uri,
        }
    raise HTTPException(404, "Sign-in provider is unavailable")


def _oidc_redirect_uri(request: Request, provider: str) -> str:
    configured = get_settings().public_url.rstrip("/")
    if configured:
        return f"{configured}/api/v1/auth/oidc/{provider}/callback"
    # Local development convenience. Company installations should set PUBLIC_URL to their HTTPS origin.
    if request.url.hostname in {"localhost", "127.0.0.1", "::1"}:
        return f"{str(request.base_url).rstrip('/')}/api/v1/auth/oidc/{provider}/callback"
    raise HTTPException(503, "External sign-in requires CYBERSHADOW_PUBLIC_URL")


@router.get("/api/v1/auth/providers")
def auth_providers(db: Session = Depends(get_db)):
    settings = get_settings()
    setup_available = settings.effective_workspace_type == WorkspaceType.PERSONAL and db.query(User.id).first() is None
    return {
        "providers": _oidc_providers(),
        "account_setup_available": setup_available,
        "company_signup_available": False,
        "workspace_type": settings.effective_workspace_type.value,
    }


@router.post("/api/v1/workspace/company-setup")
def enable_desktop_company_workspace(
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(require_role("admin")),
):
    """Enable Company features for this desktop database after an administrator signs in."""
    settings = get_settings()
    marker_name = os.environ.get("CYBERSHADOW_DESKTOP_WORKSPACE_FILE", "")
    if not marker_name or not os.environ.get("CYBERSHADOW_DESKTOP_STARTUP_TOKEN"):
        raise HTTPException(404, "Company setup is available only in the desktop app")
    if settings.mode.value != "LOCAL":
        raise HTTPException(404, "Company setup is unavailable")
    if settings.effective_workspace_type == WorkspaceType.COMPANY:
        raise HTTPException(409, "This is already a Company workspace")

    marker = Path(marker_name)
    temporary_marker: Path | None = None
    try:
        marker.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(mode="w", encoding="ascii", dir=marker.parent, delete=False) as stream:
            temporary_marker = Path(stream.name)
            stream.write("COMPANY\n")
        os.replace(temporary_marker, marker)
    except OSError:
        if temporary_marker is not None:
            try:
                temporary_marker.unlink(missing_ok=True)
            except OSError:
                pass
        logger.exception("Could not save the desktop Company workspace setting")
        raise HTTPException(503, "Company setup could not be saved. Please retry.") from None

    # Keep the current process in sync with the durable marker. Electron reads this marker on later launches.
    settings.workspace_type = WorkspaceType.COMPANY
    audit(db, admin.username, "company_workspace_setup", outcome="success", request_id=request.state.request_id)
    return {"workspace_type": WorkspaceType.COMPANY.value}


@router.post("/api/v1/auth/setup", response_model=Token)
def setup_initial_account(payload: InitialAccount, request: Request, response: Response, db: Session = Depends(get_db)):
    """Create the single initial owner account on an empty Personal installation."""
    if get_settings().effective_workspace_type != WorkspaceType.PERSONAL:
        raise HTTPException(404, "Initial account setup is available only for Personal workspaces")
    try:
        # The installation database is SQLite. BEGIN IMMEDIATE serializes simultaneous first-run setup attempts
        # across workers, so only one request can observe an empty user table and become its owner.
        db.connection().exec_driver_sql("BEGIN IMMEDIATE")
        if db.query(User.id).first() is not None:
            db.rollback()
            raise HTTPException(409, "This workspace already has an account. Ask an administrator to create accounts.")
        user = User(username=payload.username, password_hash=hash_password(payload.password), email=payload.email, role="admin")
        db.add(user)
        db.flush()
        audit(db, user.username, "initial_account_setup", outcome="success", request_id=request.state.request_id)
        db.commit()
    except HTTPException:
        raise
    except Exception:
        db.rollback()
        logger.exception("Initial Personal account setup failed")
        raise HTTPException(503, "Account setup could not be completed. Please retry.") from None
    access_token = token_for(user)
    set_session_cookie(response, access_token)
    return Token(access_token=access_token)


@router.post("/api/v1/auth/signup", response_model=Token, status_code=201)
def signup_company_account(payload: CompanySignup, request: Request, response: Response, db: Session = Depends(get_db)):
    """Public Company account creation is disabled; employees must redeem an administrator invitation."""
    raise HTTPException(404, "Company employee sign-up is invitation-only")


@router.post("/api/v1/auth/invitations/redeem", response_model=Token, status_code=201)
def redeem_company_invitation(
    payload: CompanyInvitationRedeem,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
):
    settings = get_settings()
    peer_ip = client_ip(request)
    throttle_key = f"company-invitation|{peer_ip}"
    limits = ((throttle_key, settings.login_ip_max_failures),)
    reservation_keys = tuple(key for key, limit in limits if limit > 0)
    wait = login_throttle.begin_attempt(limits, settings.login_lockout_seconds)
    if wait:
        raise HTTPException(429, "Too many invitation attempts. Try again later.", headers={"Retry-After": str(wait)})

    reservation_finished = False
    failed = True
    try:
        if settings.effective_workspace_type != WorkspaceType.COMPANY:
            raise HTTPException(404, "Employee invitations are available only in a Company workspace")

        # SQLite must serialize the read/consume/create sequence across workers. Other supported SQL engines
        # still rely on the conditional UPDATE below to claim the invitation exactly once.
        if db.get_bind().dialect.name == "sqlite":
            db.connection().exec_driver_sql("BEGIN IMMEDIATE")
        digest = hashlib.sha256(payload.code.encode("ascii")).hexdigest()
        now = utcnow_naive()
        invitation = db.query(CompanyInvitation).filter_by(token_digest=digest).one_or_none()
        if (
            invitation is None
            or invitation.redeemed_at is not None
            or invitation.revoked_at is not None
            or invitation.expires_at <= now
        ):
            raise HTTPException(400, "This invitation code is invalid or is no longer available")

        password_hash = hash_password(payload.password)
        # Conditional consume is the one-use guard across concurrent requests and workers.
        consumed = db.query(CompanyInvitation).filter(
            CompanyInvitation.id == invitation.id,
            CompanyInvitation.token_digest == digest,
            CompanyInvitation.redeemed_at.is_(None),
            CompanyInvitation.revoked_at.is_(None),
            CompanyInvitation.expires_at > now,
        ).update({CompanyInvitation.redeemed_at: now}, synchronize_session=False)
        if consumed != 1:
            db.rollback()
            raise HTTPException(400, "This invitation code is invalid or is no longer available")

        user = User(
            username=invitation.username,
            password_hash=password_hash,
            email=None,
            role="employee",
            groups=list(invitation.groups),
        )
        db.add(user)
        db.flush()
        for group in user.groups:
            initialize_group_read_state(db, user.id, group.id)
        audit(db, user.username, "company_invitation_redeem", f"invitation {invitation.id}", request_id=request.state.request_id)

        access_token = token_for(user)
        set_session_cookie(response, access_token)
        failed = False
        login_throttle.finish_attempt(reservation_keys, settings.login_lockout_seconds, failed=False)
        reservation_finished = True
        return Token(access_token=access_token)
    except IntegrityError:
        db.rollback()
        raise HTTPException(400, "This invitation code is invalid or is no longer available") from None
    finally:
        if not reservation_finished:
            login_throttle.finish_attempt(reservation_keys, settings.login_lockout_seconds, failed=failed)


@router.get("/api/v1/auth/oidc/{provider}/start")
def oidc_start(provider: str, request: Request):
    if get_settings().effective_workspace_type != WorkspaceType.COMPANY:
        raise HTTPException(404, "Sign-in provider is unavailable")
    config = _oidc_config(provider)
    if provider not in {item["id"] for item in _oidc_providers()}:
        raise HTTPException(404, "Sign-in provider is unavailable")
    state, nonce, verifier = secrets.token_urlsafe(32), secrets.token_urlsafe(32), secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    expires = int(time.time()) + 600
    flow = jwt.encode({"state": state, "nonce": nonce, "verifier": verifier, "provider": provider,
                       "exp": expires, "purpose": "oidc_login"}, get_settings().jwt_secret,
                      algorithm=get_settings().jwt_algorithm)
    redirect_uri = _oidc_redirect_uri(request, provider)
    query = {
        "client_id": config["client_id"], "redirect_uri": redirect_uri, "response_type": "code",
        "scope": "openid email profile", "state": state, "nonce": nonce,
        "code_challenge": challenge, "code_challenge_method": "S256",
    }
    from urllib.parse import urlencode
    separator = "&" if "?" in config["authorization_endpoint"] else "?"
    redirect = RedirectResponse(config["authorization_endpoint"] + separator + urlencode(query), status_code=302)
    redirect.set_cookie("cybershadow_oidc_flow", flow, max_age=600, httponly=True,
                        secure=get_settings().cookie_secure, samesite="lax", path="/api/v1/auth/oidc")
    return redirect


@router.get("/api/v1/auth/oidc/{provider}/callback")
async def oidc_callback(provider: str, request: Request, db: Session = Depends(get_db)):
    if get_settings().effective_workspace_type != WorkspaceType.COMPANY:
        raise HTTPException(404, "Sign-in provider is unavailable")
    config = _oidc_config(provider)
    flow_cookie = request.cookies.get("cybershadow_oidc_flow", "")
    try:
        flow = jwt.decode(flow_cookie, get_settings().jwt_secret, algorithms=[get_settings().jwt_algorithm],
                          options={"require": ["exp", "purpose", "provider", "state", "nonce", "verifier"]})
    except jwt.PyJWTError:
        raise HTTPException(400, "Sign-in expired. Please try again.") from None
    response = RedirectResponse(url="/", status_code=303)
    response.delete_cookie("cybershadow_oidc_flow", path="/api/v1/auth/oidc", httponly=True,
                           secure=get_settings().cookie_secure, samesite="lax")
    if (flow.get("purpose") != "oidc_login" or flow.get("provider") != provider
            or not secrets.compare_digest(str(flow.get("state", "")), request.query_params.get("state", ""))):
        raise HTTPException(400, "Sign-in could not be verified")
    code = request.query_params.get("code", "")
    if not code or len(code) > 4096 or request.query_params.get("error"):
        raise HTTPException(400, "Sign-in was cancelled or denied")
    redirect_uri = _oidc_redirect_uri(request, provider)
    import httpx
    try:
        async with httpx.AsyncClient(timeout=8.0, follow_redirects=False) as client:
            token_response = await client.post(config["token_endpoint"], data={
                "grant_type": "authorization_code", "code": code, "redirect_uri": redirect_uri,
                "client_id": config["client_id"], "client_secret": config["client_secret"],
                "code_verifier": flow["verifier"],
            }, headers={"Accept": "application/json"})
            token_response.raise_for_status()
            token_data = token_response.json()
            id_token = token_data.get("id_token")
            if not isinstance(id_token, str) or len(id_token) > 16384:
                raise ValueError("Missing identity token")
            header = jwt.get_unverified_header(id_token)
            if header.get("alg") not in {"RS256", "ES256"} or not isinstance(header.get("kid"), str):
                raise ValueError("Unsupported identity token")
            jwks_response = await client.get(config["jwks_uri"], headers={"Accept": "application/json"})
            jwks_response.raise_for_status()
            jwks = jwks_response.json().get("keys", [])
        key_data = next((key for key in jwks if key.get("kid") == header["kid"] and key.get("use", "sig") == "sig"), None)
        if key_data is None:
            raise ValueError("Signing key unavailable")
        claims = jwt.decode(id_token, jwt.PyJWK.from_dict(key_data).key, algorithms=[header["alg"]],
                            audience=config["client_id"],
                            options={"require": ["exp", "iat", "iss", "aud", "sub"]})
        if claims.get("iss") not in config["issuers"]:
            raise ValueError("Unexpected token issuer")
        audience = claims.get("aud")
        if "azp" in claims and claims["azp"] != config["client_id"]:
            raise ValueError("Unexpected authorized party")
        if isinstance(audience, list) and len(audience) > 1 and claims.get("azp") != config["client_id"]:
            raise ValueError("Unexpected authorized party")
        if not secrets.compare_digest(str(claims.get("nonce", "")), str(flow["nonce"])):
            raise ValueError("Nonce mismatch")
        email = claims.get("email")
        if not isinstance(email, str) or claims.get("email_verified") is not True:
            raise ValueError("Provider email is not verified")
        email = email.strip().lower()
        subject = claims.get("sub")
        if not email or len(email) > 320 or not isinstance(subject, str) or not subject or len(subject) > 255:
            raise ValueError("Invalid identity claims")
    except (httpx.HTTPError, ValueError, KeyError, TypeError, jwt.PyJWTError) as exc:
        logger.info("External sign-in failed provider=%s reason=%s", provider, type(exc).__name__)
        raise HTTPException(401, "Could not verify your identity. Please try again.") from None

    identity_provider = provider
    if provider == "oidc":
        identity_provider = "oidc:" + hashlib.sha256(config["issuer"].encode("utf-8")).hexdigest()[:24]
    identity = db.query(UserIdentity).filter_by(provider=identity_provider, subject=subject).one_or_none()
    user = db.get(User, identity.user_id) if identity else db.query(User).filter(User.email == email).one_or_none()
    if not user or not is_user_active(user):
        audit(db, "external", "authentication_sso", provider, outcome="denied", request_id=request.state.request_id)
        raise HTTPException(403, "Sign-in is not enabled for this account. Contact your company administrator.")
    if identity is None:
        db.add(UserIdentity(user_id=user.id, provider=identity_provider, subject=subject))
        try:
            db.commit()
        except IntegrityError:
            db.rollback()
            raise HTTPException(409, "This identity is already linked. Contact your administrator.") from None
    audit(db, user.username, "authentication_sso", provider, request_id=request.state.request_id)
    set_session_cookie(response, token_for(user))
    return response


@router.post("/api/v1/auth/logout")
def logout(request: Request, response: Response, db: Session = Depends(get_db), user: User = Depends(current_user)):
    """End the browser session and deny the presented token immediately, even if a copy was exfiltrated."""
    settings = get_settings()
    claims = getattr(request.state, "auth_claims", {})
    revoked = revoke_login_token(db, claims)
    audit(db, user.username, "authentication_logout", outcome="success" if revoked else "legacy_token", request_id=request.state.request_id)
    response.delete_cookie(key=settings.session_cookie_name, path="/", secure=settings.cookie_secure, httponly=True, samesite="lax")
    response.headers["Cache-Control"] = "no-store"
    return {"signed_out": True, "token_revoked": revoked}


@router.post("/api/v1/auth/password")
def change_password(payload: PasswordChange, request: Request, response: Response, db: Session = Depends(get_db), user: User = Depends(current_user)):
    settings = get_settings()
    peer_ip = client_ip(request)
    account_key, ip_key = f"account|{peer_ip}|password-change|{user.id}", f"ip|{peer_ip}"
    limits = ((account_key, settings.login_max_failures), (ip_key, settings.login_ip_max_failures))
    reservation_keys = tuple(key for key, limit in limits if limit > 0)
    wait = login_throttle.begin_attempt(limits, settings.login_lockout_seconds)
    if wait:
        audit(db, user.username, "password_change", user.username, outcome="throttled", request_id=request.state.request_id)
        raise HTTPException(429, f"Too many password attempts. Try again in {wait} seconds.", headers={"Retry-After": str(wait)})
    reservation_finished = False
    try:
        valid_current_password = verify_password(payload.current_password, user.password_hash)
        login_throttle.finish_attempt(reservation_keys, settings.login_lockout_seconds, failed=not valid_current_password)
        reservation_finished = True
    finally:
        if not reservation_finished:
            login_throttle.finish_attempt(reservation_keys, settings.login_lockout_seconds, failed=False)
    if not valid_current_password:
        audit(db, user.username, "password_change", user.username, outcome="denied", request_id=request.state.request_id)
        raise HTTPException(403, "Current password is incorrect")
    if payload.new_password == payload.current_password:
        raise HTTPException(422, "Choose a password different from the current one")
    user.password_hash = hash_password(payload.new_password)
    user.session_version += 1
    revoke_all_mcp_tokens(db, user)
    db.commit()
    # Replace this browser's cookie with a fresh session while invalidating every other login token.
    set_session_cookie(response, token_for(user))
    audit(db, user.username, "password_change", user.username, request_id=request.state.request_id)
    return {"password_changed": True}


@router.get("/api/v1/auth/me")
def me(user: User = Depends(current_user)):
    return {
        "id": user.id,
        "username": user.username,
        "role": user.role,
        "temporary_role": user.temporary_role,
        "expires_at": _utc_iso(user.expires_at),
    }


class McpTokenIn(BaseModel):
    label: str = Field(default="", max_length=80)


@router.post("/api/v1/auth/mcp-token")
def issue_mcp_token(request: Request, payload: McpTokenIn | None = None, db: Session = Depends(get_db), user: User = Depends(current_user)):
    """Mint a short-lived, read-only, revocable token for the MCP server. Needs an ordinary login token, so an MCP token cannot mint another."""
    if user.temporary_role is not None:
        raise HTTPException(403, "Temporary accounts cannot issue MCP tokens")
    token, token_id = issue_mcp_token_service(user, db, label=payload.label.strip() if payload else "")
    audit(db, user.username, "mcp_token_issued", token_id, request_id=request.state.request_id)
    return {"access_token": token, "token_type": "bearer", "scope": MCP_SCOPE, "expires_in_minutes": get_settings().mcp_token_minutes, "token_id": token_id}


def _utc_iso(value: datetime | None) -> str | None:
    """Naive UTC columns get an explicit UTC marker so browsers do not read them as local time."""
    return value.replace(tzinfo=timezone.utc).isoformat() if value else None


@router.get("/api/v1/auth/mcp-tokens")
def list_issued_mcp_tokens(db: Session = Depends(get_db), user: User = Depends(current_user)):
    """List this user's MCP tokens, including revoked and expired ones. The token strings themselves are never returned again."""
    return {"tokens": [{"id": row.id, "label": row.label, "created_at": _utc_iso(row.created_at), "expires_at": _utc_iso(row.expires_at), "revoked_at": _utc_iso(row.revoked_at), "active": token_is_active(row)} for row in list_mcp_tokens(db, user)]}


@router.delete("/api/v1/auth/mcp-tokens/{token_id}")
def revoke_issued_mcp_token(token_id: str, request: Request, db: Session = Depends(get_db), user: User = Depends(current_user)):
    """Revoke one MCP token before its expiry."""
    if not revoke_mcp_token(db, user, token_id):
        raise HTTPException(404, "MCP token not found or already revoked")
    audit(db, user.username, "mcp_token_revoked", token_id, request_id=request.state.request_id)
    return {"revoked": token_id}
