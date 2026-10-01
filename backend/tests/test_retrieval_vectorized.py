"""Vectorised retrieval must rank exactly like the straightforward per-chunk loop, and its vector cache must never serve stale data.

The authorization test goes one step further than the ranking tests: it disables the SQL pre-filter so the
Python guard is the only thing protecting an unreadable chunk's unparseable embedding.
"""
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.db import Base
from app.embeddings import DeterministicEmbeddingProvider, embed_query
from app.ingestion import index_upload
from app.models import Chunk, Document, User
from app.rag import Retrieved, context_window, deserialize, hybrid_score, preprocess_query, serialize, similarity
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
def admin(db: Session) -> User:
    user = User(username="root", password_hash="not-used", role="admin")
    db.add(user)
    db.commit()
    for name, text in DOCUMENTS.items():
        index_upload(db, name, "text/markdown", text.encode(), "S", ["employee"], PROVIDER)
    return user


def reference(db: Session, query: str, limit: int) -> list[Retrieved]:
    """The original implementation: one pure-Python dot product per chunk."""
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


def test_ranking_and_scores_match_the_reference_loop(db, admin):
    assert_matches_reference(db, admin)
    assert_matches_reference(db, admin, "credential manager passwords", limit=3)
    assert_matches_reference(db, admin, "quantum xylophone zeppelin", limit=5)


def test_limit_is_respected_and_zero_returns_nothing(db, admin):
    assert len(retrieval_service.retrieve(db, admin, QUERY, 3)) == 3
    assert retrieval_service.retrieve(db, admin, QUERY, 0) == []


def test_a_second_call_reuses_parsed_vectors(db, admin, monkeypatch):
    retrieval_service.retrieve(db, admin, QUERY, 5)
    calls: list[int] = []

    def counting(embedding: str):
        calls.append(1)
        return deserialize(embedding)

    monkeypatch.setattr(retrieval_service, "deserialize", counting)
    retrieval_service.retrieve(db, admin, QUERY, 5)
    assert calls == []


def test_changed_vector_content_is_never_served_from_the_cache(db, admin):
    retrieval_service.retrieve(db, admin, QUERY, 5)  # warms the cache
    chunk = db.query(Chunk).first()
    chunk.embedding = serialize(PROVIDER.embed(["completely different replacement wording"])[0])  # same chunk id, new content
    db.commit()
    assert_matches_reference(db, admin)


def test_unreadable_and_mismatched_vectors_fail_loudly(db, admin):
    chunk = db.query(Chunk).first()
    chunk.embedding = "not json"
    db.commit()
    with pytest.raises(retrieval_service.RetrievalError, match="unreadable") as unreadable:
        retrieval_service.retrieve(db, admin, QUERY, 5)
    assert unreadable.value.status_code == 409
    chunk.embedding = serialize([0.1, 0.2])
    db.commit()
    with pytest.raises(retrieval_service.RetrievalError, match="dimension") as mismatch:
        retrieval_service.retrieve(db, admin, QUERY, 5)
    assert mismatch.value.status_code == 409
    chunk.embedding = str(10**400)  # valid JSON number, but it overflows float64
    db.commit()
    with pytest.raises(retrieval_service.RetrievalError, match="unreadable") as overflow:
        retrieval_service.retrieve(db, admin, QUERY, 5)
    assert overflow.value.status_code == 409


def test_restricted_documents_never_enter_the_cache_scan(db, admin):
    employee = User(username="emp", password_hash="not-used", role="employee")
    db.add(employee)
    db.commit()
    index_upload(db, "board.md", "text/markdown", b"Board remote work days CANARY-BOARD-1.", "S", ["admin"], PROVIDER)
    found = retrieval_service.retrieve(db, employee, QUERY, 20)
    assert "board.md" not in {item.filename for item in found}
    assert all("CANARY-BOARD-1" not in item.text for item in found)


def test_authorization_precedes_vector_parsing(db, monkeypatch):
    employee = User(username="emp-parse", password_hash="not-used", role="employee")
    db.add(employee)
    db.commit()
    index_upload(db, "open.md", "text/markdown", b"Open vacation policy.", "S", ["employee"], PROVIDER)
    secret = index_upload(db, "secret.md", "text/markdown", b"Secret board vacation policy.", "S", ["admin"], PROVIDER)[0]
    chunk = db.query(Chunk).filter_by(document_id=secret.id).one()
    chunk.embedding = "not json"
    db.commit()
    # Force the Python guard to do the filtering instead of the SQL pre-filter, so a parse-before-authorize
    # regression cannot hide behind the query optimization.
    monkeypatch.setattr(retrieval_service, "SQL_FILTER_LIMIT", 0)

    found = retrieval_service.retrieve(db, employee, QUERY, 20)

    assert [item.filename for item in found] == ["open.md"]


def test_vector_cache_respects_its_byte_budget(db, admin, monkeypatch):
    retrieval_service.retrieve(db, admin, QUERY, 20)  # warm the cache
    monkeypatch.setattr(retrieval_service, "VECTOR_CACHE_MAX_BYTES", 1)
    retrieval_service.clear_vector_cache()

    retrieval_service.retrieve(db, admin, QUERY, 20)

    assert retrieval_service._vector_cache_bytes <= 1
    assert len(retrieval_service._vector_cache) == 0


def test_equal_scores_keep_the_deterministic_order(db, admin):
    document = db.query(Document).filter_by(filename="vacation.md").one()
    chunk = db.query(Chunk).filter_by(document_id=document.id).one()
    for ordinal in (2, 1):
        db.add(Chunk(document_id=document.id, ordinal=ordinal, text=chunk.text, embedding=chunk.embedding, embedding_model=chunk.embedding_model))
    db.commit()

    found = [item for item in retrieval_service.retrieve(db, admin, QUERY, 20) if item.document_id == document.id]

    assert len(found) == 3
    assert [(item.ordinal, item.chunk_id) for item in found] == sorted((item.ordinal, item.chunk_id) for item in found)


def test_parallel_same_preposition_query_retrieves_and_selects_both_sources(db, admin):
    index_upload(
        db,
        "privacy-requests.md",
        "text/markdown",
        b"A data subject access request must be answered within 30 days.",
        "S",
        ["admin"],
        PROVIDER,
    )
    index_upload(
        db,
        "records-retention.md",
        "text/markdown",
        b"Employment records are retained for 7 years after employment ends.",
        "S",
        ["admin"],
        PROVIDER,
    )
    index_upload(
        db,
        "data-classification.md",
        "text/markdown",
        b"Customer personal data is Confidential.",
        "S",
        ["admin"],
        PROVIDER,
    )
    question = "What deadlines apply to a data subject access request and to employment records?"

    found = retrieval_service.retrieve(db, admin, question, 3)
    visible = context_window(found, 1, question)

    assert {item.filename for item in visible} == {"privacy-requests.md", "records-retention.md"}
    assert all(len(item.part_scores) == 2 for item in found)


def test_users_with_no_readable_documents_get_nothing(db):
    nobody = User(username="nobody", password_hash="not-used", role="employee")
    db.add(nobody)
    db.commit()
    assert retrieval_service.retrieve(db, nobody, QUERY, 5) == []
