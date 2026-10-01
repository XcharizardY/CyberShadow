"""Pluggable, local-only embedding providers.

The Ollama provider calls only a configured local/on-prem runtime. It never
downloads a model or falls back to a cloud API; operators provision models first.
"""
from __future__ import annotations
from abc import ABC, abstractmethod
from collections import OrderedDict
import hashlib
import sys
import threading
from urllib.parse import urlparse
import httpx
from .config import DeploymentMode, Settings
from .rag import embed as deterministic_embed


class EmbeddingProviderError(RuntimeError): pass


# Models trained with task prefixes: (query prefix, document prefix). Applied only when CYBERSHADOW_EMBEDDING_TASK_PREFIXES is on.
TASK_PREFIXES = {"nomic-embed-text": ("search_query: ", "search_document: ")}
EMBED_BATCH_SIZE = 64  # texts per /api/embed request: bounds request size, response size and per-request time for large documents
QUERY_EMBEDDING_CACHE_MAX_BYTES = 16 * 1024 * 1024
QUERY_EMBEDDING_CACHE_MAX_ENTRIES = 2048
_query_embedding_cache: OrderedDict[tuple[str, str, int | str | None, bytes], tuple[float, ...]] = OrderedDict()
_query_embedding_cache_bytes = 0
_query_embedding_cache_lock = threading.Lock()


def model_is_available(configured: str, available: set[str]) -> bool:
    """Ollama treats an omitted tag as `:latest`; diagnostics must do the same."""
    canonical = configured if ":" in configured else f"{configured}:latest"
    return configured in available or canonical in available


class EmbeddingProvider(ABC):
    name: str
    model: str
    @abstractmethod
    def embed(self, texts: list[str]) -> list[list[float]]: ...
    def availability(self) -> dict[str, object]: return {"available": True, "detail": "ready"}
    @property
    def identity(self) -> str:
        """Stored with every vector and compared at query time: vectors are only comparable within one identity."""
        return self.model
    def embed_query(self, text: str) -> list[float]: return self.embed([text])[0]
    def embed_queries(self, texts: list[str]) -> list[list[float]]: return [self.embed_query(text) for text in texts]
    def embed_documents(self, texts: list[str]) -> list[list[float]]: return self.embed(texts)


class DeterministicEmbeddingProvider(EmbeddingProvider):
    name, model = "deterministic-test", "hashing-256"
    def embed(self, texts: list[str]) -> list[list[float]]: return [deterministic_embed(text) for text in texts]


class OllamaEmbeddingProvider(EmbeddingProvider):
    name = "ollama"
    def __init__(self, endpoint: str, model: str, timeout_seconds: float = 30, task_prefixes: bool = False):
        self.endpoint, self.model, self.timeout_seconds = endpoint.rstrip("/"), model, timeout_seconds
        prefixes = TASK_PREFIXES.get(model.split(":")[0]) if task_prefixes else None  # unknown models are left untouched
        self.query_prefix, self.document_prefix = prefixes or ("", "")
        self.task_prefixes = prefixes is not None
        if not model: raise EmbeddingProviderError("CYBERSHADOW_EMBEDDING_MODEL must name an installed Ollama embedding model")
    def embed(self, texts: list[str]) -> list[list[float]]:
        """Embed `texts` in order, at most EMBED_BATCH_SIZE per request, so a large document is never one huge request and response."""
        vectors: list[list[float]] = []
        for start in range(0, len(texts), EMBED_BATCH_SIZE):
            vectors.extend(self._embed_batch(texts[start:start + EMBED_BATCH_SIZE]))
        return vectors
    def _embed_batch(self, texts: list[str]) -> list[list[float]]:
        try:
            response = httpx.post(f"{self.endpoint}/api/embed", json={"model": self.model, "input": texts}, timeout=self.timeout_seconds)
            response.raise_for_status(); vectors = response.json().get("embeddings")
        except httpx.HTTPError as exc:
            raise EmbeddingProviderError(f"Ollama embedding request failed: {exc}") from exc
        if not isinstance(vectors, list) or len(vectors) != len(texts) or not all(isinstance(v, list) and v for v in vectors):
            raise EmbeddingProviderError("Ollama returned an invalid embedding response")
        return [[float(item) for item in vector] for vector in vectors]
    @property
    def identity(self) -> str: return f"{self.model}+taskprefix1" if self.task_prefixes else self.model
    def embed_query(self, text: str) -> list[float]: return self.embed([self.query_prefix + text])[0]
    def embed_queries(self, texts: list[str]) -> list[list[float]]: return self.embed([self.query_prefix + text for text in texts])
    def embed_documents(self, texts: list[str]) -> list[list[float]]: return self.embed([self.document_prefix + text for text in texts])
    def availability(self) -> dict[str, object]:
        try:
            response = httpx.get(f"{self.endpoint}/api/tags", timeout=3); response.raise_for_status()
            names = {m.get("name") for m in response.json().get("models", [])}
            ready = model_is_available(self.model, names)
            return {"available": ready, "detail": "ready" if ready else f"model '{self.model}' is not installed"}
        except httpx.HTTPError as exc: return {"available": False, "detail": f"Ollama unavailable: {exc}"}


def local_endpoint_or_raise(settings: Settings) -> None:
    host = urlparse(settings.ollama_url).hostname
    if settings.mode == DeploymentMode.LOCAL and host not in settings.model_host_allowlist:
        raise EmbeddingProviderError("LOCAL mode permits only allow-listed model hosts (CYBERSHADOW_ALLOWED_MODEL_HOSTS; default is loopback)")


def get_embedding_provider(settings: Settings) -> EmbeddingProvider:
    if settings.embedding_provider == "deterministic": return DeterministicEmbeddingProvider()
    if settings.embedding_provider == "ollama":
        local_endpoint_or_raise(settings); return OllamaEmbeddingProvider(settings.ollama_url, settings.embedding_model, settings.model_timeout_seconds, settings.embedding_task_prefixes)
    raise EmbeddingProviderError(f"Unsupported embedding provider: {settings.embedding_provider}")


def embed_documents(provider, texts: list[str]) -> list[list[float]]:
    """Providers written against the older interface (embed only) keep working."""
    method = getattr(provider, "embed_documents", None)
    return method(texts) if method else provider.embed(texts)


def embed_query(provider, text: str) -> list[float]:
    method = getattr(provider, "embed_query", None)
    return method(text) if method else provider.embed([text])[0]


def embed_queries(
    provider,
    texts: list[str],
    *,
    cache_scope: int | str | None = None,
) -> list[list[float]]:
    """Embed query clauses together, caching bounded Ollama query vectors by content hash."""
    method = getattr(provider, "embed_queries", None)
    if not method:
        return [embed_query(provider, text) for text in texts]
    if not isinstance(provider, OllamaEmbeddingProvider) or not texts:
        return method(texts)

    global _query_embedding_cache_bytes
    keys = [
        (provider.identity, provider.endpoint, cache_scope, hashlib.sha256(text.encode("utf-8")).digest())
        for text in texts
    ]
    vectors: list[list[float] | None] = [None] * len(texts)
    missing_positions: list[int] = []
    with _query_embedding_cache_lock:
        for position, key in enumerate(keys):
            cached = _query_embedding_cache.get(key)
            if cached is None:
                missing_positions.append(position)
                continue
            _query_embedding_cache.move_to_end(key)
            vectors[position] = list(cached)

    if missing_positions:
        embedded = method([texts[position] for position in missing_positions])
        for position, vector in zip(missing_positions, embedded):
            stored = tuple(float(value) for value in vector)
            vectors[position] = list(stored)
            item_bytes = sys.getsizeof(stored) + sum(sys.getsizeof(value) for value in stored)
            with _query_embedding_cache_lock:
                previous = _query_embedding_cache.pop(keys[position], None)
                if previous is not None:
                    _query_embedding_cache_bytes -= sys.getsizeof(previous) + sum(sys.getsizeof(value) for value in previous)
                if item_bytes <= QUERY_EMBEDDING_CACHE_MAX_BYTES:
                    _query_embedding_cache[keys[position]] = stored
                    _query_embedding_cache_bytes += item_bytes
                while (
                    _query_embedding_cache
                    and (
                        _query_embedding_cache_bytes > QUERY_EMBEDDING_CACHE_MAX_BYTES
                        or len(_query_embedding_cache) > QUERY_EMBEDDING_CACHE_MAX_ENTRIES
                    )
                ):
                    _, evicted = _query_embedding_cache.popitem(last=False)
                    _query_embedding_cache_bytes -= sys.getsizeof(evicted) + sum(sys.getsizeof(value) for value in evicted)

    return [vector or [] for vector in vectors]


def clear_query_embedding_cache() -> None:
    """Clear the process-local query-vector cache (used by tests and maintenance)."""
    global _query_embedding_cache_bytes
    with _query_embedding_cache_lock:
        _query_embedding_cache.clear()
        _query_embedding_cache_bytes = 0


def identity_of(provider) -> str:
    return getattr(provider, "identity", None) or provider.model
