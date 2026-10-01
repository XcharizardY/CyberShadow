"""Retrieval cost controls (ADR-020) must not change what is retrieved, and must not weaken the authorization-first order.

Covered: lexical scoring is numerically identical to the original formula; streaming rows in small batches ranks exactly like
one large batch; per-clause scores match a per-chunk reference; a warm vector cache skips vector decryption; chunks the caller may
not read are never decrypted; and encrypted storage ranks like plaintext and still fails loudly on corrupt ciphertext.
"""
import re

import pytest
from sqlalchemy import Text, create_engine, select, text as sql_text, type_coerce
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import get_settings
from app.db import Base
from app.embeddings import DeterministicEmbeddingProvider, embed_query
from app.ingestion import index_upload
from app.models import CHUNK_EMBEDDING_DOMAIN, CHUNK_TEXT_DOMAIN, Chunk, User
from app.rag import Retrieved, deserialize, hybrid_score, lexical_score, preprocess_query, similarity
from app.services import retrieval as retrieval_service

PROVIDER = DeterministicEmbeddingProvider()
DOCUMENTS = {
    "vacation.md": "Employees receive twenty paid vacation days per year.",
    "remote.md": "Remote work is allowed three days each week with manager approval.",
    "expenses.md": "Receipts are required for every expense above twenty five dollars.",
    "security.md": "Passwords must be stored in the approved credential manager.",
    "travel.md": "Business class travel requires approval from a vice president.",
    "office.md": "Visitors must be accompanied by an employee at all times.",
    "sick.md": "A medical certificate is required after three consecutive sick days.",
    "deploy.md": "Production deployments are not allowed on Thursdays.",
}
QUERY = "how many paid vacation days and remote work days"


def original_lexical_score(query: str, text: str) -> float:
    """The formula as it was before the token sets were shared: kept here so a future edit cannot change scores unnoticed."""
    left, right = set(re.findall(r"[\w'-]+", query.lower())), set(re.findall(r"[\w'-]+", text.lower()))
    return len(left & right) / len(left | right) if left and right else 0.0


@pytest.mark.parametrize("query,text", [
    ("remote work days", "Remote work is allowed three days each week."),
    ("", "anything"),
    ("anything", ""),
    ("a b c", "a b c"),
    ("a b c", "d e f"),
    ("it's well-known", "It's well-known that, it's fine."),
    ("Ünïcode wörds", "ünïcode WÖRDS here"),
    ("one two three four five", "five six seven eight nine ten one"),
])
def test_lexical_and_hybrid_scoring_match_the_original_formula(query, text):
    assert lexical_score(query, text) == original_lexical_score(query, text)
    assert hybrid_score(query, 0.4321, text) == 0.75 * 0.4321 + 0.25 * original_lexical_score(query, text)


@pytest.fixture()
def db():
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    yield session
    session.close()
    engine.dispose()


@pytest.fixture(autouse=True)
def deterministic_retrieval(monkeypatch):
    retrieval_service.clear_vector_cache()
    monkeypatch.setattr(retrieval_service, "get_embedding_provider", lambda _settings: DeterministicEmbeddingProvider())
    yield
    retrieval_service.clear_vector_cache()


@pytest.fixture()
def encrypted_storage(monkeypatch) -> None:
    settings = get_settings()
    monkeypatch.setattr(settings, "storage_encryption_enabled", True)
    monkeypatch.setattr(settings, "storage_encryption_secret", "retrieval-cost-test-key-" + "k" * 40)


@pytest.fixture(params=[False, True], ids=["plaintext", "encrypted"])
def storage(request) -> bool:
    """Run the test once with plaintext chunks and once with chunk text and vectors encrypted at rest."""
    if request.param:
        request.getfixturevalue("encrypted_storage")
    return request.param


@pytest.fixture()
def admin(db: Session) -> User:
    user = User(username="root", password_hash="not-used", role="admin")
    db.add(user)
    db.commit()
    for name, text in DOCUMENTS.items():
        index_upload(db, name, "text/markdown", text.encode(), "S", ["employee"], PROVIDER)
    return user


class Decryptions:
    """Every (domain, stored value) the retrieval service decrypts."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str | None]] = []

    def domains(self) -> list[str]:
        return [domain for domain, _ in self.calls]

    def values(self) -> set[str | None]:
        return {value for _, value in self.calls}


@pytest.fixture()
def decryptions(monkeypatch) -> Decryptions:
    log = Decryptions()
    real = retrieval_service.decrypt_text

    def recording(value, domain, binding=None, *, settings=None, strict=False):
        log.calls.append((domain, value))
        return real(value, domain, binding, settings=settings, strict=strict)

    monkeypatch.setattr(retrieval_service, "decrypt_text", recording)
    return log


def reference(db: Session, query: str, limit: int) -> list[Retrieved]:
    """One pure-Python dot product and one full lexical score per chunk, as the original implementation did."""
    prepared = preprocess_query(query)
    query_vector = embed_query(PROVIDER, prepared)
    found = []
    for chunk in db.query(Chunk):
        score = hybrid_score(prepared, similarity(query_vector, deserialize(chunk.embedding)), chunk.text)
        found.append(Retrieved(chunk.document_id, "", chunk.id, chunk.text, score, "", chunk.ordinal))
    return sorted(found, key=lambda item: (-item.score, item.document_id, item.ordinal, item.chunk_id))[:limit]


def assert_matches_reference(db: Session, user: User, query: str = QUERY, limit: int = 20) -> None:
    actual = retrieval_service.retrieve(db, user, query, limit)
    expected = reference(db, query, limit)
    assert [item.chunk_id for item in actual] == [item.chunk_id for item in expected]
    assert [item.score for item in actual] == pytest.approx([item.score for item in expected], abs=1e-12)


def test_ranking_matches_the_reference_whether_or_not_storage_is_encrypted(storage, db, admin):
    if storage:
        stored = db.execute(select(type_coerce(Chunk.text_encrypted, Text), type_coerce(Chunk.embedding_encrypted, Text))).first()
        assert stored is not None and all(value.startswith("enc:v2:") for value in stored)  # the encrypted path really ran
    assert_matches_reference(db, admin)
    assert_matches_reference(db, admin, "credential manager passwords", limit=3)


def test_small_row_batches_rank_exactly_like_one_large_batch(db, admin, monkeypatch):
    expected = [(item.chunk_id, item.score) for item in retrieval_service.retrieve(db, admin, QUERY, 20)]
    monkeypatch.setattr(retrieval_service, "ROW_BATCH_SIZE", 3)  # eight chunks arrive as three batches
    retrieval_service.clear_vector_cache()

    assert [(item.chunk_id, item.score) for item in retrieval_service.retrieve(db, admin, QUERY, 20)] == expected
    assert_matches_reference(db, admin)


def test_batch_scoring_keeps_only_the_requested_window(db, admin, monkeypatch):
    """The top-K pruning between batches must not change the winners, their order or their scores."""
    expected = [(item.chunk_id, item.score) for item in retrieval_service.retrieve(db, admin, QUERY, 3)]
    monkeypatch.setattr(retrieval_service, "ROW_BATCH_SIZE", 1)  # one chunk per batch, so pruning runs after every row
    retrieval_service.clear_vector_cache()

    actual = retrieval_service.retrieve(db, admin, QUERY, 3)

    assert [(item.chunk_id, item.score) for item in actual] == expected
    assert_matches_reference(db, admin, limit=3)


def test_streaming_validates_rows_beyond_the_requested_window(db, admin, monkeypatch):
    """A corrupt vector must fail closed even when it belongs to a row that could never win the requested top-1."""
    monkeypatch.setattr(retrieval_service, "ROW_BATCH_SIZE", 1)
    last_chunk_id = db.query(Chunk.id).order_by(Chunk.id.desc()).first()[0]  # not a vacation/remote winner
    db.execute(sql_text("UPDATE chunks SET embedding = 'not json' WHERE id = :id"), {"id": last_chunk_id})
    db.commit()

    with pytest.raises(retrieval_service.RetrievalError, match="unreadable"):
        retrieval_service.retrieve(db, admin, QUERY, 1)


def test_per_clause_scores_match_the_reference(db, admin, monkeypatch):
    parts = ("paid vacation days", "remote work days")
    monkeypatch.setattr(retrieval_service, "decompose_question", lambda _question: parts)

    found = retrieval_service.retrieve(db, admin, QUERY, 20)

    assert len(found) == len(DOCUMENTS) and all(len(item.part_scores) == 2 for item in found)
    for item in found:
        chunk = db.get(Chunk, item.chunk_id)
        expected = tuple(
            hybrid_score(preprocess_query(part), similarity(embed_query(PROVIDER, preprocess_query(part)), deserialize(chunk.embedding)), chunk.text)
            for part in parts
        )
        assert item.part_scores == pytest.approx(expected, abs=1e-12)
        assert item.score == max(item.part_scores)


def test_a_warm_cache_decrypts_text_but_not_vectors(storage, db, admin, decryptions):
    chunks = db.query(Chunk).count()

    retrieval_service.retrieve(db, admin, QUERY, 5)
    assert decryptions.domains().count(CHUNK_EMBEDDING_DOMAIN) == chunks  # cold: each vector is decrypted once

    decryptions.calls.clear()
    retrieval_service.retrieve(db, admin, QUERY, 5)
    assert CHUNK_EMBEDDING_DOMAIN not in decryptions.domains()  # warm: the cache key is the stored value, so nothing is decrypted
    assert decryptions.domains().count(CHUNK_TEXT_DOMAIN) == chunks  # text is still needed for lexical scoring


def test_chunks_the_caller_cannot_read_are_never_decrypted(storage, db, decryptions, monkeypatch):
    employee = User(username="emp-decrypt", password_hash="not-used", role="employee")
    db.add(employee)
    db.commit()
    index_upload(db, "open.md", "text/markdown", b"Open vacation policy.", "S", ["employee"], PROVIDER)
    secret = index_upload(db, "secret.md", "text/markdown", b"Secret board vacation policy.", "S", ["admin"], PROVIDER)[0]
    secret_chunk = db.query(Chunk).filter_by(document_id=secret.id).one()
    stored = db.execute(select(type_coerce(Chunk.text_encrypted, Text), type_coerce(Chunk.embedding_encrypted, Text)).where(Chunk.id == secret_chunk.id)).one()
    monkeypatch.setattr(retrieval_service, "SQL_FILTER_LIMIT", 0)  # leave the Python guard as the only filter

    found = retrieval_service.retrieve(db, employee, QUERY, 20)

    assert [item.filename for item in found] == ["open.md"]
    assert decryptions.calls  # the authorized chunk was decrypted, so this test is not vacuous
    assert not set(stored) & decryptions.values()


def test_corrupt_ciphertext_still_fails_loudly(encrypted_storage, db, admin):
    chunk_id = db.query(Chunk.id).first()[0]
    db.execute(sql_text("UPDATE chunks SET embedding = 'enc:v2:AAAA' WHERE id = :id"), {"id": chunk_id})  # raw SQL: bypasses the ORM property
    db.commit()

    with pytest.raises(RuntimeError, match="cannot be decrypted"):
        retrieval_service.retrieve(db, admin, QUERY, 5)
