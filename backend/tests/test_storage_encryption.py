"""Tests for encrypting and decrypting persisted document content."""

import base64
import hashlib
import os

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session

from app.config import ConfigurationError, Settings, get_settings
from app.db import Base
from app.migrations import _encrypt_existing_content, _row_bind_existing_content
from app.models import Chunk, Document, Source
from app.storage_crypto import ciphertext_version, decrypt_text, encrypt_text

LEGACY_DOMAIN = "documents.text"
SECRET = "storage-encryption-test-key-" + "x" * 40


def _legacy_encrypt(value: str, domain: str, secret: str) -> str:
    """Produce v1 ciphertext exactly as pre-row-binding releases stored it, for upgrade tests."""
    key = hashlib.sha256(b"CyberShadow/company-storage/v1\0" + secret.encode("utf-8")).digest()
    nonce = os.urandom(12)
    aad = ("CyberShadow/company-storage/v1/" + domain).encode("utf-8")
    ciphertext = AESGCM(key).encrypt(nonce, value.encode("utf-8"), aad)
    return "enc:v1:" + base64.urlsafe_b64encode(nonce + ciphertext).decode("ascii").rstrip("=")


@pytest.fixture()
def encrypted_settings():
    return get_settings().model_copy(update={"storage_encryption_enabled": True, "storage_encryption_secret": SECRET})


def test_storage_encryption_requires_a_separate_recovery_key(monkeypatch):
    # Isolate this configuration validation from container/host encryption settings.
    monkeypatch.delenv("CYBERSHADOW_STORAGE_ENCRYPTION_ENABLED", raising=False)
    monkeypatch.delenv("CYBERSHADOW_STORAGE_ENCRYPTION_SECRET", raising=False)
    with pytest.raises(ConfigurationError):
        Settings(storage_encryption_enabled=True).validate_for_runtime()

    with pytest.raises(ConfigurationError):
        Settings(storage_encryption_enabled=True, storage_encryption_secret="x" * 32, jwt_secret="x" * 32).validate_for_runtime()


def test_nonlocal_sqlite_mode_requires_whole_database_encryption():
    with pytest.raises(ConfigurationError, match="SQLITE_ENCRYPTION_ENABLED"):
        Settings(mode="ON_PREMISES", jwt_secret="j" * 40, agent_tools_enabled=False).validate_for_runtime()

    Settings(mode="ON_PREMISES", jwt_secret="j" * 40, agent_tools_enabled=False,
             sqlite_encryption_enabled=True, sqlite_encryption_secret="d" * 40).validate_for_runtime()


def test_storage_encryption_authenticates_content_domain_and_row(encrypted_settings):
    encrypted = encrypt_text("quarterly payroll", LEGACY_DOMAIN, "17", settings=encrypted_settings)

    assert encrypted.startswith("enc:v2:")
    assert "quarterly payroll" not in encrypted
    assert decrypt_text(encrypted, LEGACY_DOMAIN, "17", settings=encrypted_settings) == "quarterly payroll"
    with pytest.raises(RuntimeError):
        decrypt_text(encrypted, "chunks.text", "17", settings=encrypted_settings)
    with pytest.raises(RuntimeError):
        decrypt_text(encrypted, LEGACY_DOMAIN, "18", settings=encrypted_settings)  # copied into another row

    wrong_key = encrypted_settings.model_copy(update={"storage_encryption_secret": "another-storage-test-key-" + "y" * 40})
    with pytest.raises(RuntimeError):
        decrypt_text(encrypted, LEGACY_DOMAIN, "17", settings=wrong_key)


def test_v1_ciphertext_remains_readable_for_upgrade(encrypted_settings):
    legacy = _legacy_encrypt("quarterly payroll", LEGACY_DOMAIN, SECRET)

    assert ciphertext_version(legacy) == 1
    assert decrypt_text(legacy, LEGACY_DOMAIN, settings=encrypted_settings) == "quarterly payroll"


def test_orm_properties_reject_ciphertext_moved_between_rows(monkeypatch):
    settings = get_settings()
    monkeypatch.setattr(settings, "storage_encryption_enabled", True)
    monkeypatch.setattr(settings, "storage_encryption_secret", SECRET)
    engine = create_engine("sqlite:///:memory:")
    db = Session(bind=engine)
    try:
        Base.metadata.create_all(engine)
        source = Source(name="S")
        db.add(source)
        db.flush()
        first = Document(source_id=source.id, filename="a.md", content_type="text/markdown",
                         content_hash="a" * 64, text_encrypted="")
        second = Document(source_id=source.id, filename="b.md", content_type="text/markdown",
                          content_hash="b" * 64, text_encrypted="")
        db.add_all([first, second])
        db.flush()
        first.text = "alpha payroll"
        second.text = "beta payroll"
        first_chunk = Chunk(document_id=first.id, ordinal=0, text_encrypted="", embedding_encrypted="")
        second_chunk = Chunk(document_id=second.id, ordinal=0, text_encrypted="", embedding_encrypted="")
        db.add_all([first_chunk, second_chunk])
        db.flush()
        first_chunk.text = "alpha chunk"
        first_chunk.embedding = "[0.1,0.2]"
        second_chunk.text = "beta chunk"
        second_chunk.embedding = "[0.3,0.4]"
        db.commit()

        # Raw column assignment simulates an attacker or a bug copying ciphertext between records.
        stolen_text, stolen_chunk, stolen_embedding = first.text_encrypted, first_chunk.text_encrypted, first_chunk.embedding_encrypted
        second.text_encrypted = stolen_text
        second_chunk.text_encrypted = stolen_chunk
        second_chunk.embedding_encrypted = stolen_embedding
        db.commit()
        db.expire_all()

        with pytest.raises(RuntimeError, match="cannot be decrypted"):
            _ = second.text
        with pytest.raises(RuntimeError, match="cannot be decrypted"):
            _ = second_chunk.text
        with pytest.raises(RuntimeError, match="cannot be decrypted"):
            _ = second_chunk.embedding
    finally:
        db.close()
        engine.dispose()


def test_marker_prefixed_plaintext_is_encrypted_as_plaintext(encrypted_settings):
    original = "enc:v1:company document literally starts with the marker"

    encrypted = encrypt_text(original, LEGACY_DOMAIN, "3", settings=encrypted_settings)

    assert encrypted != original
    assert decrypt_text(encrypted, LEGACY_DOMAIN, "3", settings=encrypted_settings) == original


def test_legacy_content_migration_encrypts_all_content_columns(monkeypatch):
    monkeypatch.setenv("CYBERSHADOW_STORAGE_ENCRYPTION_ENABLED", "1")
    monkeypatch.setenv("CYBERSHADOW_STORAGE_ENCRYPTION_SECRET", SECRET)
    get_settings.cache_clear()
    engine = create_engine("sqlite:///:memory:")
    try:
        with engine.begin() as connection:
            connection.execute(text("CREATE TABLE documents (id INTEGER PRIMARY KEY, text TEXT)"))
            connection.execute(text("CREATE TABLE chunks (id INTEGER PRIMARY KEY, document_id INTEGER, ordinal INTEGER, text TEXT, embedding TEXT)"))
            connection.execute(text("CREATE TABLE user_files (id INTEGER PRIMARY KEY, content TEXT)"))
            connection.execute(text("INSERT INTO documents VALUES (1, 'document body')"))
            connection.execute(text("INSERT INTO documents VALUES (2, 'enc:v1:legacy plaintext marker collision')"))
            connection.execute(text("INSERT INTO chunks VALUES (1, 1, 0, 'chunk body', '[0.1,0.2]')"))
            connection.execute(text("INSERT INTO user_files VALUES (1, 'approved output')"))

            _encrypt_existing_content(connection)

            collision = connection.execute(text("SELECT text FROM documents WHERE id=2")).scalar_one()

            values = {
                "documents.text": connection.execute(text("SELECT text FROM documents WHERE id=1")).scalar_one(),
                "chunks.text": connection.execute(text("SELECT text FROM chunks WHERE id=1")).scalar_one(),
                "chunks.embedding": connection.execute(text("SELECT embedding FROM chunks WHERE id=1")).scalar_one(),
                "user_files.content": connection.execute(text("SELECT content FROM user_files WHERE id=1")).scalar_one(),
            }

        settings = get_settings()
        assert all(value.startswith("enc:v2:") for value in values.values())
        assert decrypt_text(values["documents.text"], "documents.text", "1", settings=settings) == "document body"
        assert decrypt_text(values["chunks.text"], "chunks.text", "1:0", settings=settings) == "chunk body"
        assert decrypt_text(values["chunks.embedding"], "chunks.embedding", "1:0", settings=settings) == "[0.1,0.2]"
        assert decrypt_text(values["user_files.content"], "user_files.content", "1", settings=settings) == "approved output"
        assert decrypt_text(collision, "documents.text", "2", settings=settings) == "enc:v1:legacy plaintext marker collision"
    finally:
        engine.dispose()
        get_settings.cache_clear()


def test_row_binding_migration_upgrades_v1_and_chat_and_is_idempotent(monkeypatch):
    monkeypatch.setenv("CYBERSHADOW_STORAGE_ENCRYPTION_ENABLED", "1")
    monkeypatch.setenv("CYBERSHADOW_STORAGE_ENCRYPTION_SECRET", SECRET)
    get_settings.cache_clear()
    engine = create_engine("sqlite:///:memory:")
    try:
        with engine.begin() as connection:
            connection.execute(text("CREATE TABLE documents (id INTEGER PRIMARY KEY, text TEXT)"))
            connection.execute(text("CREATE TABLE chunks (id INTEGER PRIMARY KEY, document_id INTEGER, ordinal INTEGER, text TEXT, embedding TEXT)"))
            connection.execute(text("CREATE TABLE user_files (id INTEGER PRIMARY KEY, content TEXT)"))
            connection.execute(text("CREATE TABLE chat_messages (id INTEGER PRIMARY KEY, chat_id INTEGER, body TEXT)"))
            connection.execute(text("CREATE TABLE direct_chat_messages (id INTEGER PRIMARY KEY, chat_id INTEGER, body TEXT)"))
            connection.execute(text("INSERT INTO documents VALUES (1, :value)"),
                               {"value": _legacy_encrypt("document body", "documents.text", SECRET)})
            connection.execute(text("INSERT INTO chat_messages VALUES (1, 9, 'group message')"))
            connection.execute(text("INSERT INTO direct_chat_messages VALUES (1, 4, 'direct message')"))

            _row_bind_existing_content(connection)
            first = {
                "document": connection.execute(text("SELECT text FROM documents WHERE id=1")).scalar_one(),
                "chat": connection.execute(text("SELECT body FROM chat_messages WHERE id=1")).scalar_one(),
                "direct": connection.execute(text("SELECT body FROM direct_chat_messages WHERE id=1")).scalar_one(),
            }
            _row_bind_existing_content(connection)
            second = {
                "document": connection.execute(text("SELECT text FROM documents WHERE id=1")).scalar_one(),
                "chat": connection.execute(text("SELECT body FROM chat_messages WHERE id=1")).scalar_one(),
                "direct": connection.execute(text("SELECT body FROM direct_chat_messages WHERE id=1")).scalar_one(),
            }

        settings = get_settings()
        assert first == second  # re-running the migration is a no-op
        assert all(value.startswith("enc:v2:") for value in first.values())
        assert decrypt_text(first["document"], "documents.text", "1", settings=settings) == "document body"
        assert decrypt_text(first["chat"], "chat_messages.body", "9:1", settings=settings) == "group message"
        assert decrypt_text(first["direct"], "direct_chat_messages.body", "4:1", settings=settings) == "direct message"
    finally:
        engine.dispose()
        get_settings.cache_clear()
