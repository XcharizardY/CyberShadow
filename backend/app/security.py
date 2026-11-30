"""Authentication and authorization are enforced before retrieval, never by an LLM."""
import base64
import hashlib
import hmac
import os
import uuid
from datetime import datetime, timedelta, timezone
import jwt
from fastapi import Depends, HTTPException, Request, Response, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session
from .config import WorkspaceType, get_settings
from .db import get_db
from .models import McpToken, RevokedToken, User
from .services.authorization import can_read_document as _can_read_document, role_allows
from .services.accounts import is_user_active

bearer = HTTPBearer(auto_error=False)
_DUMMY_HASH: str | None = None

# Scoped tokens for the MCP server (ADR-004). They are audience-bound, so they are useless on the HTTP API, and the MCP server
# refuses ordinary login tokens, so a leaked MCP client config cannot be replayed against the web API or kept for a workday.
MCP_AUDIENCE = "cybershadow-mcp"
MCP_SCOPE = "knowledge:read"


# Stored format: "pbkdf2_sha256$<iterations>$<salt b64>$<digest b64>". The iteration count travels with the hash, so the work factor can be
# raised later and old hashes are upgraded on the next successful login. Hashes written before this format existed are bare
# base64(salt + digest) at a fixed 310,000 iterations; they keep verifying and are rehashed on login (see needs_rehash).
PASSWORD_SCHEME = "pbkdf2_sha256"
PASSWORD_ITERATIONS = 600_000
LEGACY_PASSWORD_ITERATIONS = 310_000
MAX_PASSWORD_ITERATIONS = 5_000_000  # a corrupted or tampered count must not turn one login into minutes of CPU


def hash_password(password: str, salt: bytes | None = None, iterations: int = PASSWORD_ITERATIONS) -> str:
    salt = salt or os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
    return "$".join((PASSWORD_SCHEME, str(iterations), base64.b64encode(salt).decode(), base64.b64encode(digest).decode()))


def _parse_password_hash(encoded: str) -> tuple[bool, int, bytes, bytes] | None:
    """Return (is_current_format, iterations, salt, digest), or None when the stored value is malformed."""
    if encoded.startswith(PASSWORD_SCHEME + "$"):
        try:
            _, iterations_text, salt_text, digest_text = encoded.split("$")
            iterations = int(iterations_text)
            salt = base64.b64decode(salt_text, validate=True)
            digest = base64.b64decode(digest_text, validate=True)
        except ValueError:  # also covers binascii.Error and a wrong number of fields
            return None
        if not 1 <= iterations <= MAX_PASSWORD_ITERATIONS or len(salt) < 8 or not digest:
            return None
        return True, iterations, salt, digest
    try:
        raw = base64.b64decode(encoded)
    except ValueError:
        return None
    if len(raw) <= 16:
        return None
    return False, LEGACY_PASSWORD_ITERATIONS, raw[:16], raw[16:]


def verify_password(password: str, encoded: str) -> bool:
    parsed = _parse_password_hash(encoded)
    if parsed is None:  # a malformed stored hash counts as a failed login, not a 500
        return False
    _, iterations, salt, digest = parsed
    return hmac.compare_digest(digest, hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations, dklen=len(digest)))


def needs_rehash(encoded: str) -> bool:
    """True for a well-formed hash in the legacy format or with fewer iterations than the current setting."""
    parsed = _parse_password_hash(encoded)
    return parsed is not None and (not parsed[0] or parsed[1] < PASSWORD_ITERATIONS)


def verify_login(user: User | None, password: str) -> bool:
    """Always spend one PBKDF2 round so unknown usernames cannot be told apart by response time.

    While legacy (310k) hashes remain, an unknown name costs the current 600k and a not-yet-upgraded user 310k, so the
    difference narrows to nothing as users sign in and are rehashed."""
    global _DUMMY_HASH
    if user is None:
        _DUMMY_HASH = _DUMMY_HASH or hash_password("timing-equalisation-only")
        verify_password(password, _DUMMY_HASH)
        return False
    return verify_password(password, user.password_hash)


def token_for(user: User, session_started_at: datetime | None = None) -> str:
    settings = get_settings()
    now = datetime.now(timezone.utc)
    payload = {
        "sub": str(user.id),
        "role": user.role,
        "ver": user.session_version,
        "jti": str(uuid.uuid4()),  # addressable for early revocation (logout, incident response)
        "iat": now,
        "sst": int((session_started_at or now).timestamp()),  # pinned across renewals so the absolute cap cannot slide
        "exp": now + timedelta(minutes=settings.access_token_minutes),
    }
    return jwt.encode(payload, settings.jwt_secret, algorithm=settings.jwt_algorithm)


def set_session_cookie(response: Response, token: str) -> None:
    """Set the browser session cookie with the same lifetime as the token it carries."""
    settings = get_settings()
    response.set_cookie(
        key=settings.session_cookie_name,
        value=token,
        max_age=settings.access_token_minutes * 60,
        httponly=True,
        secure=settings.cookie_secure,
        samesite="none" if settings.effective_workspace_type.value == "COMPANY" else "lax",
        path="/",
    )
    response.headers["Cache-Control"] = "no-store"


def _claim_time(claims: dict, key: str) -> datetime | None:
    value = claims.get(key)
    return datetime.fromtimestamp(value, timezone.utc) if isinstance(value, (int, float)) else None


def session_renewal_due(claims: dict) -> bool:
    """Renew a cookie session once it passes half its rolling lifetime, but never past the absolute cap."""
    issued = _claim_time(claims, "iat")
    if issued is None:
        return False
    started = _claim_time(claims, "sst") or issued
    settings = get_settings()
    now = datetime.now(timezone.utc)
    if now - started >= timedelta(minutes=settings.access_token_absolute_minutes):
        return False
    return now - issued >= timedelta(minutes=settings.access_token_minutes) / 2


def session_started_at(claims: dict) -> datetime:
    return _claim_time(claims, "sst") or _claim_time(claims, "iat") or datetime.now(timezone.utc)


def utcnow() -> datetime:
    """Naive UTC: the exact shape SQLite returns for these DateTime columns, so comparisons never mix aware and naive values."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def login_token_revoked(db: Session, jti: str) -> bool:
    row = db.get(RevokedToken, jti)
    return row is not None and row.expires_at > utcnow()


def revoke_login_token(db: Session, claims: dict) -> bool:
    """Deny one login token from now on. Returns False for legacy tokens that carry no `jti`."""
    jti = claims.get("jti")
    if not isinstance(jti, str) or not jti:
        return False
    expires_at = claims.get("exp")
    expiry = datetime.fromtimestamp(expires_at, timezone.utc).replace(tzinfo=None) if isinstance(expires_at, (int, float)) else utcnow()
    now = utcnow()
    db.query(RevokedToken).filter(RevokedToken.expires_at <= now).delete(synchronize_session=False)  # keep the denylist bounded
    if expiry > now and db.get(RevokedToken, jti) is None:
        db.add(RevokedToken(jti=jti, expires_at=expiry))
    db.commit()
    return True


def _mcp_claims(user: User, token_id: str, expires_at: datetime) -> dict:
    return {"sub": str(user.id), "jti": token_id, "aud": MCP_AUDIENCE, "scope": MCP_SCOPE, "exp": expires_at}


def issue_mcp_token(user: User, db: Session, label: str = "") -> tuple[str, str]:
    """Mint a revocable, short-lived MCP token. Returns (token, token_id)."""
    settings = get_settings()
    now = utcnow()
    expires_at = now + timedelta(minutes=settings.mcp_token_minutes)
    token_id = str(uuid.uuid4())
    db.add(McpToken(id=token_id, user_id=user.id, label=label[:80], created_at=now, expires_at=expires_at))
    db.commit()
    token = jwt.encode(_mcp_claims(user, token_id, expires_at), settings.jwt_secret, algorithm=settings.jwt_algorithm)
    return token, token_id


def revoke_mcp_token(db: Session, user: User, token_id: str) -> bool:
    row = db.get(McpToken, token_id)
    if row is None or row.user_id != user.id or row.revoked_at is not None:
        return False
    row.revoked_at = utcnow()
    db.commit()
    return True


def revoke_all_mcp_tokens(db: Session, user: User) -> int:
    """Revoke every issued token for an account after a password reset or security event."""
    return db.query(McpToken).filter(
        McpToken.user_id == user.id,
        McpToken.revoked_at.is_(None),
    ).update({McpToken.revoked_at: utcnow()}, synchronize_session=False)


def list_mcp_tokens(db: Session, user: User) -> list[McpToken]:
    return db.query(McpToken).filter_by(user_id=user.id).order_by(McpToken.created_at.desc()).all()


def token_is_active(row: McpToken) -> bool:
    """A token is usable while it is neither revoked nor expired. Both columns are naive UTC, like utcnow()."""
    return row.revoked_at is None and row.expires_at > utcnow()


def mcp_token_revoked(db: Session, token_id: str, user_id: int) -> bool:
    """Only tokens recorded by issue_mcp_token are accepted; an unknown id is treated as revoked."""
    row = db.get(McpToken, token_id)
    if row is None:
        return True
    return row.user_id != user_id or not token_is_active(row)


def current_user(request: Request, response: Response, credentials: HTTPAuthorizationCredentials | None = Depends(bearer), db: Session = Depends(get_db)) -> User:
    settings = get_settings()
    # Explicit bearer credentials keep working for MCP, CLI and test clients; browsers use the HttpOnly cookie.
    token = credentials.credentials if credentials else request.cookies.get(settings.session_cookie_name)
    if not token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required")
    try:
        # No audience is passed on purpose: PyJWT rejects any token carrying an aud claim, which is what keeps MCP tokens off this API.
        claims = jwt.decode(token, settings.jwt_secret, algorithms=[settings.jwt_algorithm], options={"require": ["exp", "sub"]})  # a signed token without an expiry must not be valid forever
        if "aud" in claims:  # fail closed explicitly even if a future PyJWT release relaxes the audience check
            raise jwt.InvalidTokenError("audience-bound tokens cannot authenticate the HTTP API")
        jti = claims.get("jti")
        if isinstance(jti, str) and jti and login_token_revoked(db, jti):
            raise jwt.InvalidTokenError("revoked")
        user = db.get(User, int(claims["sub"]))
        if user is not None and claims.get("ver", 0) != user.session_version:
            user = None
    except (jwt.PyJWTError, KeyError, ValueError):
        user = None
    if not is_user_active(user) or (user.temporary_role is not None and settings.effective_workspace_type != WorkspaceType.COMPANY):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or inactive credentials")
    request.state.auth_claims = claims
    request.state.auth_token = token
    if credentials is None and session_renewal_due(claims):
        set_session_cookie(response, token_for(user, session_started_at(claims)))
    return user


def require_role(*roles: str):
    def check(user: User = Depends(current_user)) -> User:
        if user.role not in roles:
            raise HTTPException(status_code=403, detail="Insufficient role")
        return user
    return check


def can_read(user: User, allowed_roles: str) -> bool:
    return role_allows(user.role, allowed_roles)


def can_read_document(db: Session, user: User, document) -> bool:
    """Deny ACLs win; direct/group grants supplement role grants. Delegates to the canonical service."""
    return _can_read_document(db, user, document)
