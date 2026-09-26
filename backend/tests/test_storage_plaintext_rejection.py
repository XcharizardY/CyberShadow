"""With storage encryption on, plaintext in an encrypted column is rejected instead of being served as valid content.

Someone with database write access could otherwise overwrite a ciphertext column with attacker-chosen text and have it
returned by search, document reads, chat and MCP. Migrations encrypt every existing row at startup, so a non-empty
unprefixed value in an encrypted column is never legitimate once encryption is enabled.
"""
import pytest
from sqlalchemy import create_engine, text as sql_text
from sqlalchemy.orm import Session

from app.config import get_settings
from app.db import Base
from app.models import Chunk, Document, Source, UserFile, User
from app.services import retrieval as retrieval_service
from app.storage_crypto import PLAINTEXT_REJECTED_MESSAGE, decrypt_text, encrypt_text

SECRET = "plaintext-rejection-test-key-" + "p" * 40
DOMAIN = "documents.text"


@pytest.fixture()
def enabled():
    return get_settings().model_copy(update={"storage_encryption_enabled": True, "storage_encryption_secret": SECRET})


@pytest.fixture()
def disabled():
    return get_settings().model_copy(update={"storage_encryption_enabled": False, "storage_encryption_secret": ""})


def test_strict_decrypt_rejects_plaintext_when_encryption_is_enabled(enabled):
    with pytest.raises(RuntimeError, match="not encrypted"):
        decrypt_text("forged company policy", DOMAIN, "7", settings=enabled, strict=True)
    assert PLAINTEXT_REJECTED_MESSAGE.startswith("Stored company data is not encrypted")


def test_strict_decrypt_still_reads_valid_ciphertext_and_empty_placeholders(enabled):
    stored = encrypt_text("real policy", DOMAIN, "7", settings=enabled)
    assert decrypt_text(stored, DOMAIN, "7", settings=enabled, strict=True) == "real policy"
    assert decrypt_text("", DOMAIN, "7", settings=enabled, strict=True) == ""  # a not-yet-written placeholder carries no content
    assert decrypt_text(None, DOMAIN, "7", settings=enabled, strict=True) is None


def test_strict_decrypt_passes_plaintext_through_when_encryption_is_off(disabled):
    assert decrypt_text("plain text", DOMAIN, "7", settings=disabled, strict=True) == "plain text"


def test_default_decrypt_keeps_passing_plaintext_through_for_migrations_and_tooling(enabled):
    assert decrypt_text("legacy plaintext", DOMAIN, "7", settings=enabled) == "legacy plaintext"


def test_a_plaintext_marker_collision_is_still_stored_encrypted_and_readable(enabled):
    original = "enc:v2:this is real document text that happens to start with the marker"
    stored = encrypt_text(original, DOMAIN, "9", settings=enabled)
    assert stored != original
    assert decrypt_text(stored, DOMAIN, "9", settings=enabled, strict=True) == original


@pytest.fixture()
def encrypted_db(monkeypatch):
    settings = get_settings()
    monkeypatch.setattr(settings, "storage_encryption_enabled", True)
    monkeypatch.setattr(settings, "storage_encryption_secret", SECRET)
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = Session(bind=engine)
    try:
        yield session
    finally:
        session.close()
        engine.dispose()


def _document_with_chunk(db: Session) -> tuple[Document, Chunk]:
    source = Source(name="S")
    db.add(source)
    db.flush()
    document = Document(source_id=source.id, filename="a.md", content_type="text/markdown", content_hash="a" * 64, text_encrypted="")
    db.add(document)
    db.flush()
    document.text = "genuine document"
    chunk = Chunk(document_id=document.id, ordinal=0, text_encrypted="", embedding_encrypted="")
    db.add(chunk)
    db.flush()
    chunk.text = "genuine chunk"
    chunk.embedding = "[0.1,0.2]"
    db.commit()
    return document, chunk


def test_orm_properties_reject_injected_plaintext_but_read_genuine_content(encrypted_db):
    document, chunk = _document_with_chunk(encrypted_db)
    assert (document.text, chunk.text, chunk.embedding) == ("genuine document", "genuine chunk", "[0.1,0.2]")

    # Raw SQL simulates an attacker (or a bad restore) overwriting the stored columns with plaintext.
    encrypted_db.execute(sql_text("UPDATE documents SET text = 'forged policy' WHERE id = :id"), {"id": document.id})
    encrypted_db.execute(sql_text("UPDATE chunks SET text = 'forged chunk', embedding = '[9,9]' WHERE id = :id"), {"id": chunk.id})
    encrypted_db.commit()
    encrypted_db.expire_all()

    with pytest.raises(RuntimeError, match="not encrypted"):
        _ = document.text
    with pytest.raises(RuntimeError, match="not encrypted"):
        _ = chunk.text
    with pytest.raises(RuntimeError, match="not encrypted"):
        _ = chunk.embedding


def test_user_file_content_rejects_injected_plaintext(encrypted_db):
    user = User(username="u", password_hash="not-used", role="employee")
    encrypted_db.add(user)
    encrypted_db.flush()
    row = UserFile(user_id=user.id, filename="n.txt", content_encrypted="", size_bytes=5)
    encrypted_db.add(row)
    encrypted_db.flush()
    row.content = "hello"
    encrypted_db.commit()
    assert row.content == "hello"

    encrypted_db.execute(sql_text("UPDATE user_files SET content = 'forged' WHERE id = :id"), {"id": row.id})
    encrypted_db.commit()
    encrypted_db.expire_all()

    with pytest.raises(RuntimeError, match="not encrypted"):
        _ = row.content


def test_retrieval_refuses_an_injected_plaintext_vector(encrypted_db):
    retrieval_service.clear_vector_cache()
    with pytest.raises(RuntimeError, match="not encrypted"):
        retrieval_service._parse_vector(1, 1, 0, "[0.1,0.2]")
    retrieval_service.clear_vector_cache()
