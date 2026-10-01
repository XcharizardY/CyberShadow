"""Ollama embedding requests are bounded batches: a large document is never one huge request, and order is preserved."""
import pytest

from app import embeddings
from app.embeddings import EMBED_BATCH_SIZE, EmbeddingProviderError, OllamaEmbeddingProvider


class FakeResponse:
    def __init__(self, vectors):
        self.vectors = vectors

    def raise_for_status(self):
        pass

    def json(self):
        return {"embeddings": self.vectors}


@pytest.fixture()
def sent(monkeypatch):
    """Every `input` list sent to Ollama, in order. Each returned vector carries its text's number so order is checkable."""
    calls = []

    def fake_post(url, json=None, timeout=None):
        calls.append(list(json["input"]))
        return FakeResponse([[float(text)] for text in json["input"]])

    monkeypatch.setattr(embeddings.httpx, "post", fake_post)
    return calls


def provider() -> OllamaEmbeddingProvider:
    return OllamaEmbeddingProvider("http://127.0.0.1:11434", "nomic-embed-text")


def test_large_inputs_are_split_into_bounded_requests_and_stay_in_order(sent):
    texts = [str(index) for index in range(EMBED_BATCH_SIZE * 2 + 7)]

    vectors = provider().embed(texts)

    assert [len(batch) for batch in sent] == [EMBED_BATCH_SIZE, EMBED_BATCH_SIZE, 7]
    assert [vector[0] for vector in vectors] == [float(index) for index in range(len(texts))]


def test_inputs_within_one_batch_still_use_a_single_request(sent):
    assert provider().embed(["1", "2"]) == [[1.0], [2.0]]
    assert sent == [["1", "2"]]


def test_an_empty_input_makes_no_request(sent):
    assert provider().embed([]) == []
    assert sent == []


def test_the_task_prefix_is_applied_to_every_batch(monkeypatch):
    calls = []

    def fake_post(url, json=None, timeout=None):
        calls.append(list(json["input"]))
        return FakeResponse([[1.0] for _ in json["input"]])

    monkeypatch.setattr(embeddings.httpx, "post", fake_post)
    prefixed = OllamaEmbeddingProvider("http://127.0.0.1:11434", "nomic-embed-text", 30, True)

    vectors = prefixed.embed_documents([str(index) for index in range(EMBED_BATCH_SIZE + 1)])

    assert len(vectors) == EMBED_BATCH_SIZE + 1
    assert [len(batch) for batch in calls] == [EMBED_BATCH_SIZE, 1]
    assert all(text.startswith("search_document: ") for batch in calls for text in batch)


def test_a_failing_batch_fails_the_whole_call(monkeypatch):
    def fake_post(url, json=None, timeout=None):
        if "70" in json["input"]:
            raise embeddings.httpx.ConnectError("down")
        return FakeResponse([[1.0] for _ in json["input"]])

    monkeypatch.setattr(embeddings.httpx, "post", fake_post)

    with pytest.raises(EmbeddingProviderError, match="request failed"):
        provider().embed([str(index) for index in range(100)])
