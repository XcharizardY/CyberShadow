"""nomic-embed-text task prefixes: applied per task when enabled, off by default, and never silently mixed with old vectors.

Vectors built with and without prefixes are not comparable, so each provider reports an `identity` that is stored with
every chunk and checked at query time. A mismatch is a loud 409 ("re-index documents"), not a quietly worse ranking.
"""
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app import embeddings
from app.config import Settings
from app.embeddings import DeterministicEmbeddingProvider, OllamaEmbeddingProvider, embed_documents, embed_query, get_embedding_provider, identity_of
from app.ingestion import index_upload
from app.migrations import apply_migrations
from app.models import Chunk, User
from app.security import hash_password
from app.services.retrieval import RetrievalError, retrieve


class FakeResponse:
    def __init__(self, count): self.count = count
    def raise_for_status(self): pass
    def json(self): return {"embeddings": [[0.1, 0.2, 0.3]] * self.count}


@pytest.fixture()
def sent(monkeypatch):
    """Every `input` list the provider sends to Ollama, in order."""
    calls = []

    def fake_post(url, json=None, timeout=None):
        calls.append(json["input"])
        return FakeResponse(len(json["input"]))

    monkeypatch.setattr(embeddings.httpx, "post", fake_post)
    return calls


def test_prefixes_are_applied_per_task_when_enabled(sent):
    provider = OllamaEmbeddingProvider("http://127.0.0.1:11434", "nomic-embed-text", 30, True)
    provider.embed_query("hello")
    provider.embed_documents(["a", "b"])
    provider.embed(["raw"])  # the raw method is unchanged, for diagnostics
    assert sent == [["search_query: hello"], ["search_document: a", "search_document: b"], ["raw"]]
    assert provider.identity == "nomic-embed-text+taskprefix1"


def test_nothing_is_prefixed_by_default(sent):
    provider = OllamaEmbeddingProvider("http://127.0.0.1:11434", "nomic-embed-text")
    provider.embed_query("hello")
    provider.embed_documents(["a", "b"])
    assert sent == [["hello"], ["a", "b"]]
    assert provider.identity == "nomic-embed-text"


def test_a_tagged_model_name_still_matches():
    provider = OllamaEmbeddingProvider("http://127.0.0.1:11434", "nomic-embed-text:latest", 30, True)
    assert provider.task_prefixes and provider.identity == "nomic-embed-text:latest+taskprefix1"


def test_models_without_known_prefixes_are_left_alone(sent):
    provider = OllamaEmbeddingProvider("http://127.0.0.1:11434", "mxbai-embed-large", 30, True)
    provider.embed_query("hello")
    assert sent == [["hello"]] and provider.identity == "mxbai-embed-large" and not provider.task_prefixes


def test_providers_written_against_the_old_interface_still_work():
    class Old:
        model = "old"
        def embed(self, texts): return [[1.0, 0.0]] * len(texts)

    assert embed_documents(Old(), ["a", "b"]) == [[1.0, 0.0], [1.0, 0.0]]
    assert embed_query(Old(), "a") == [1.0, 0.0]
    assert identity_of(Old()) == "old"


def test_the_setting_is_off_by_default_and_reaches_the_provider(monkeypatch):
    monkeypatch.delenv("CYBERSHADOW_EMBEDDING_TASK_PREFIXES", raising=False)
    assert Settings(_env_file=None).embedding_task_prefixes is False
    monkeypatch.setenv("CYBERSHADOW_EMBEDDING_TASK_PREFIXES", "true")
    settings = Settings(_env_file=None, embedding_provider="ollama", ollama_url="http://127.0.0.1:11434")
    assert settings.embedding_task_prefixes is True
    assert get_embedding_provider(settings).task_prefixes is True


class TaggedDeterministic(DeterministicEmbeddingProvider):
    @property
    def identity(self) -> str:
        return "hashing-256+taskprefix1"


@pytest.fixture()
def db():
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    apply_migrations(engine)
    session = sessionmaker(bind=engine)()
    session.add(User(username="root", password_hash=hash_password("admin-password-1234"), role="admin"))
    session.commit()
    yield session
    session.close()
    engine.dispose()


def test_vectors_built_without_prefixes_are_refused_once_prefixes_are_on(db, monkeypatch):
    admin = db.query(User).one()
    index_upload(db, "a.md", "text/markdown", b"remote work policy", "HR", ["admin"], DeterministicEmbeddingProvider())
    monkeypatch.setattr("app.services.retrieval.get_embedding_provider", lambda settings: TaggedDeterministic())
    with pytest.raises(RetrievalError) as error:
        retrieve(db, admin, "remote work", 3)
    assert error.value.status_code == 409 and "re-index" in str(error.value)


def test_matching_identities_retrieve_normally_and_the_identity_is_stored(db, monkeypatch):
    admin = db.query(User).one()
    index_upload(db, "a.md", "text/markdown", b"remote work policy", "HR", ["admin"], TaggedDeterministic())
    assert db.query(Chunk).one().embedding_model == "hashing-256+taskprefix1"
    monkeypatch.setattr("app.services.retrieval.get_embedding_provider", lambda settings: TaggedDeterministic())
    assert [item.filename for item in retrieve(db, admin, "remote work", 3)] == ["a.md"]
