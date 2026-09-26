"""Authenticated encryption for company document data stored in SQLite.

Ciphertext is bound to both its column domain and a stable row identifier, so a value copied into another row (or
another column) fails authentication instead of decrypting as valid data. Version 1 ciphertext, which only bound the
domain, is still readable so an existing database can be migrated in place.
"""
import base64
import hashlib
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .config import Settings, get_settings

_PREFIX_V1 = "enc:v1:"
_PREFIX_V2 = "enc:v2:"
_AAD_V1 = "CyberShadow/company-storage/v1/"
_AAD_V2 = "CyberShadow/company-storage/v2/"
PLAINTEXT_REJECTED_MESSAGE = "Stored company data is not encrypted although storage encryption is enabled; restore it from a matching backup or run the migrations"


def ciphertext_version(value: str | None) -> int | None:
    """Return 1 or 2 for a marker-prefixed value, or None for plaintext/unrelated text."""
    if value is None:
        return None
    if value.startswith(_PREFIX_V1):
        return 1
    if value.startswith(_PREFIX_V2):
        return 2
    return None


def _key(settings: Settings) -> bytes:
    if len(settings.storage_encryption_secret) < 32:
        raise RuntimeError("Company data encryption is enabled but its separate storage key is missing or too short")
    return hashlib.sha256(b"CyberShadow/company-storage/v1\0" + settings.storage_encryption_secret.encode("utf-8")).digest()


def _aad(version: int, domain: str, binding: str | None) -> bytes:
    if version == 1:
        return (_AAD_V1 + domain).encode("utf-8")
    if not binding:
        raise RuntimeError("Row-bound encrypted data requires an explicit row binding")
    return (_AAD_V2 + domain + "/" + binding).encode("utf-8")


def encrypt_text(
    value: str | None,
    domain: str,
    binding: str | None = None,
    *,
    settings: Settings | None = None,
) -> str | None:
    if value is None:
        return value
    settings = settings or get_settings()
    if not settings.storage_encryption_enabled and not settings.storage_encryption_secret:
        return value
    nonce = os.urandom(12)
    ciphertext = AESGCM(_key(settings)).encrypt(nonce, value.encode("utf-8"), _aad(2, domain, binding))
    return _PREFIX_V2 + base64.urlsafe_b64encode(nonce + ciphertext).decode("ascii").rstrip("=")


def decrypt_text(
    value: str | None,
    domain: str,
    binding: str | None = None,
    *,
    settings: Settings | None = None,
    strict: bool = False,
) -> str | None:
    """Decrypt a stored value.

    With strict=True and CYBERSHADOW_STORAGE_ENCRYPTION_ENABLED on, a non-empty value without a ciphertext marker is refused
    instead of returned as plaintext. Startup migrations encrypt every existing row before the app serves requests, so
    plaintext in an encrypted column means someone with database write access injected it (or a restore skipped the
    migration); accepting it would let them feed forged content into search and answers. Callers that legitimately read
    mixed data (migrations, tooling) keep the default of passing plaintext through.
    """
    version = ciphertext_version(value)
    if value is None:
        return value
    settings = settings or get_settings()
    if version is None:
        if strict and settings.storage_encryption_enabled and value != "":
            raise RuntimeError(PLAINTEXT_REJECTED_MESSAGE)
        return value
    if not settings.storage_encryption_enabled and not settings.storage_encryption_secret:
        return value
    prefix = _PREFIX_V1 if version == 1 else _PREFIX_V2
    encoded = value[len(prefix):]
    try:
        raw = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
        nonce, ciphertext = raw[:12], raw[12:]
        return AESGCM(_key(settings)).decrypt(nonce, ciphertext, _aad(version, domain, binding)).decode("utf-8")
    except (InvalidTag, ValueError, UnicodeDecodeError) as exc:
        raise RuntimeError("Stored company data cannot be decrypted; verify the storage key and restore it from the matching backup") from exc


def is_encrypted_text(
    value: str,
    domain: str,
    binding: str | None = None,
    *,
    settings: Settings | None = None,
) -> bool:
    """Return whether a marker-prefixed value is valid ciphertext; short marker collisions are plaintext."""
    version = ciphertext_version(value)
    if version is None:
        return False
    prefix = _PREFIX_V1 if version == 1 else _PREFIX_V2
    encoded = value[len(prefix):]
    try:
        raw = base64.b64decode(encoded + "=" * (-len(encoded) % 4), altchars=b"-_", validate=True)
    except (ValueError, base64.binascii.Error):
        return False
    # AES-GCM ciphertext includes a 12-byte nonce and a 16-byte authentication tag.
    if len(raw) < 28:
        return False
    decrypt_text(value, domain, binding, settings=settings)  # Auth failures indicate wrong key/binding or corruption; fail closed.
    return True
