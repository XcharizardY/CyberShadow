"""Tests for embedding cache keys, reuse, and isolation."""

from app.embeddings import (
    OllamaEmbeddingProvider,
    clear_query_embedding_cache,
    embed_queries,
)


def test_ollama_query_embeddings_are_cached_by_model_and_query(monkeypatch):
    clear_query_embedding_cache()
    calls = []

    def fake_embed(self, texts):
        calls.append((self.identity, list(texts)))
        return [[float(len(text)), 1.0] for text in texts]

    monkeypatch.setattr(OllamaEmbeddingProvider, "embed", fake_embed)
    provider = OllamaEmbeddingProvider("http://127.0.0.1:11434", "nomic-embed-text")

    first = embed_queries(provider, ["same query", "another query"])
    first[0][0] = -100.0  # Callers receive copies, not mutable cache storage.
    second = embed_queries(provider, ["same query", "another query"])

    assert calls == [("nomic-embed-text", ["same query", "another query"])]
    assert second == [[10.0, 1.0], [13.0, 1.0]]


def test_ollama_query_cache_separates_task_prefix_identity(monkeypatch):
    clear_query_embedding_cache()
    calls = []

    def fake_embed(self, texts):
        calls.append(list(texts))
        return [[float(len(text)), 1.0] for text in texts]

    monkeypatch.setattr(OllamaEmbeddingProvider, "embed", fake_embed)
    plain = OllamaEmbeddingProvider("http://127.0.0.1:11434", "nomic-embed-text")
    prefixed = OllamaEmbeddingProvider("http://127.0.0.1:11434", "nomic-embed-text", task_prefixes=True)
    other_endpoint = OllamaEmbeddingProvider("http://127.0.0.2:11434", "nomic-embed-text")

    assert embed_queries(plain, ["privacy deadline"])[0][0] == len("privacy deadline")
    assert embed_queries(prefixed, ["privacy deadline"])[0][0] == len("search_query: privacy deadline")
    assert embed_queries(other_endpoint, ["privacy deadline"])[0][0] == len("privacy deadline")
    assert calls == [["privacy deadline"], ["search_query: privacy deadline"], ["privacy deadline"]]


def test_ollama_query_cache_is_scoped_between_users(monkeypatch):
    clear_query_embedding_cache()
    calls = []

    def fake_embed(self, texts):
        calls.append(list(texts))
        return [[float(len(text)), 1.0] for text in texts]

    monkeypatch.setattr(OllamaEmbeddingProvider, "embed", fake_embed)
    provider = OllamaEmbeddingProvider("http://127.0.0.1:11434", "nomic-embed-text")

    embed_queries(provider, ["same query"], cache_scope=7)
    embed_queries(provider, ["same query"], cache_scope=7)
    embed_queries(provider, ["same query"], cache_scope=8)

    assert calls == [["same query"], ["same query"]]


def test_ollama_query_cache_respects_byte_budget(monkeypatch):
    clear_query_embedding_cache()
    monkeypatch.setattr("app.embeddings.QUERY_EMBEDDING_CACHE_MAX_BYTES", 1)
    monkeypatch.setattr(OllamaEmbeddingProvider, "embed", lambda _self, _texts: [[1.0, 2.0]])
    provider = OllamaEmbeddingProvider("http://127.0.0.1:11434", "cache-budget-model")

    embed_queries(provider, ["unique query"])

    from app import embeddings

    assert embeddings._query_embedding_cache == {}
    assert embeddings._query_embedding_cache_bytes == 0


def teardown_function():
    clear_query_embedding_cache()
