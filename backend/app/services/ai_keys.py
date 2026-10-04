"""Bring-your-own-key: per-user hosted-model settings, with the API key encrypted at rest.

An interface-neutral service (it raises ValueError for bad input and never sees an HTTP request). The plaintext key exists only inside
provider_for() while one request is being served: it is never returned, logged or written to the audit trail, and the browser only ever
learns the last four characters.
"""
import base64
import hashlib
import hmac
import re

from cryptography.fernet import Fernet, InvalidToken
from sqlalchemy.orm import Session

from ..config import Settings
from ..llm import AI_PROVIDER_PRESETS, LLMProvider, OpenAICompatibleLLMProvider
from ..models import User, UserAISetting

MODEL_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,99}$")
KEY_PATTERN = re.compile(r"^[\x21-\x7e]{8,400}$")  # visible ASCII only: no spaces, newlines or control characters
MIN_KEY_LENGTH_FOR_HINT = 16  # a hint from a short key would reveal too much of it


def _fernet(settings: Settings) -> Fernet:
    """Domain-separated key derived from the deployment secret, so the JWT signing key is never used directly for encryption."""
    derived = hmac.new(settings.key_secret.encode(), b"cybershadow:user-ai-key:v1", hashlib.sha256).digest()
    return Fernet(base64.urlsafe_b64encode(derived))


def encrypt_key(settings: Settings, api_key: str) -> str:
    return _fernet(settings).encrypt(api_key.encode()).decode()


def decrypt_key(settings: Settings, token: str) -> str | None:
    """None when the ciphertext was made under a different secret (for example after the JWT secret was rotated)."""
    try:
        return _fernet(settings).decrypt(token.encode()).decode()
    except InvalidToken:
        return None


def describe(row: UserAISetting | None) -> dict | None:
    """What the browser may see about a saved setting. Never the key."""
    if row is None:
        return None
    preset = AI_PROVIDER_PRESETS.get(row.provider, {})
    return {"provider": row.provider, "provider_label": preset.get("label", row.provider), "model": row.model, "key_hint": row.key_hint, "active": row.active, "updated_at": row.updated_at.isoformat() if row.updated_at else None}


def save_setting(db: Session, settings: Settings, user: User, *, provider: str, model: str, api_key: str | None, active: bool) -> UserAISetting:
    if provider not in AI_PROVIDER_PRESETS:
        raise ValueError("Choose one of the listed providers")
    model = model.strip()
    if not MODEL_PATTERN.match(model):
        raise ValueError("The model name may contain only letters, digits and . _ : / -")
    api_key = (api_key or "").strip() or None
    row = db.get(UserAISetting, user.id)
    if api_key:
        if not KEY_PATTERN.match(api_key):
            raise ValueError("The API key looks malformed: use 8 to 400 visible characters with no spaces")
        encrypted, hint = encrypt_key(settings, api_key), (api_key[-4:] if len(api_key) >= MIN_KEY_LENGTH_FOR_HINT else "")
    elif row is None:
        raise ValueError("Enter your API key")
    elif row.provider != provider:  # a saved key must never be sent to a provider it was not issued for
        raise ValueError("Enter your API key for the new provider")
    else:
        encrypted, hint = row.api_key_encrypted, row.key_hint
    if row is None:
        row = UserAISetting(user_id=user.id)
        db.add(row)
    row.provider, row.model, row.api_key_encrypted, row.key_hint, row.active = provider, model, encrypted, hint, active
    db.commit()
    db.refresh(row)
    return row


def delete_setting(db: Session, user: User) -> bool:
    row = db.get(UserAISetting, user.id)
    if row is None:
        return False
    db.delete(row)
    db.commit()
    return True


def provider_for(db: Session, user: User, settings: Settings, *, require_active: bool = True) -> LLMProvider | None:
    """The user's own hosted model, or None when the feature is off, nothing is saved, or they switched it off.

    Returns before touching the database when the deployment has not enabled personal keys."""
    if not settings.user_ai_keys_enabled:
        return None
    row = db.get(UserAISetting, user.id)
    if row is None or (require_active and not row.active):
        return None
    preset = AI_PROVIDER_PRESETS.get(row.provider)
    if preset is None:
        raise ValueError("Your saved provider is no longer supported; please choose another")
    key = decrypt_key(settings, row.api_key_encrypted)
    if key is None:
        raise ValueError("Your saved API key can no longer be decrypted; please enter it again")
    return OpenAICompatibleLLMProvider(preset["label"], preset["base_url"], key, row.model, settings.model_timeout_seconds)
