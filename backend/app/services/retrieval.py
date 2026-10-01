"""Authorization-first retrieval shared by HTTP search/chat, and MCP.

Order of operations is the security boundary: the caller's readable document set is computed first;
chunks from any other document are skipped before their text is decrypted, their vectors are parsed,
or anything is scored, so restricted text can never reach ranking, prompts, or citations.

The optional security scope is additive: `security_only` (or an explicit `security_kinds` filter) keeps only
documents classified as advisory/playbook/runbook. It is applied alongside, never instead of, the
authorization predicate, and it is checked before decryption and scoring just like authorization.

Scoring is vectorised: each authorized batch is stacked into one matrix and scored with a single
matrix-vector product. Within a security scope, a chunk that contains an exact CVE, patch or finding identifier
from the query sorts ahead of chunks that only share common words, because the identifier is the stronger signal.
Parsed vectors are kept in a bounded in-process cache keyed by chunk id, document id,
ordinal and a SHA-256 hash of the stored string, so replacing a chunk's content, moving it to another document, or
re-indexing can never serve a stale vector even if SQLite reuses a row id. The cache only ever holds vectors, never
text, and is consulted only after the authorization check.

Cost (ADR-020): rows are streamed in bounded batches instead of being buffered whole; each batch is scored at once and
only the top results are retained, so plaintext and score arrays scale with the batch size and requested limit, not the corpus. The text and vector
columns are read exactly as stored. With storage encryption on, text is decrypted only for authorized chunks and a
vector only on a cache miss. The cache key hashes the stored (still encrypted) value, which changes whenever the row
is rewritten, so the staleness guarantee above is unchanged.
"""
import hashlib
import heapq
import re
import threading
from collections import OrderedDict
from collections.abc import Callable, Iterable

import numpy as np
from sqlalchemy import Text, type_coerce
from sqlalchemy.orm import Session

from ..config import get_settings
from ..embeddings import EmbeddingProviderError, embed_queries, get_embedding_provider, identity_of
from ..evidence import decompose_question
from ..models import CHUNK_EMBEDDING_DOMAIN, CHUNK_TEXT_DOMAIN, Chunk, Document, Source, User
from ..rag import Retrieved, deserialize, fuse_scores, preprocess_query, token_overlap, tokenize
from ..storage_crypto import decrypt_text
from .authorization import readable_document_ids
from .security_documents import SECURITY_DOCUMENT_KINDS, SecurityDocumentError, normalize_security_kinds


SQL_FILTER_LIMIT = 900  # stay under SQLite's historical 999 bound-variable limit; above it the Python check alone applies
VECTOR_CACHE_MAX_BYTES = 256 * 1024 * 1024  # parsed vectors only; a scan larger than this simply re-parses (no correctness impact)
ROW_BATCH_SIZE = 512  # rows scored at once: bounds stored vector strings (about 16 KB each at 768 dimensions), decrypted text and score arrays

# An exact CVE, patch, or finding identifier is stronger evidence than the words around it. Security questions often
# name one, and a short advisory that contains it can otherwise lose to a longer document that only shares common
# words such as "version", "fixes", or "advisory".
_IDENTIFIER_TOKEN = re.compile(
    r"^(?:CVE-\d{4}-\d{4,}|SYN-(?:KB|SA)-\d{4}-\d{3,}|F-\d{4})$",
    re.IGNORECASE,
)


def _security_identifiers(text: str) -> frozenset[str]:
    """The exact identifiers in `text`; empty for ordinary prose."""
    return frozenset(token for token in tokenize(text) if _IDENTIFIER_TOKEN.match(token))


_CacheKey = tuple[int, int, int, bytes]
_vector_cache: "OrderedDict[_CacheKey, np.ndarray]" = OrderedDict()
_vector_cache_bytes = 0
_vector_cache_lock = threading.Lock()


class RetrievalError(RuntimeError):
    """Interface-neutral failure; the HTTP layer maps status_code, MCP maps the message."""

    def __init__(self, message: str, status_code: int = 500):
        super().__init__(message)
        self.status_code = status_code


def clear_vector_cache() -> None:
    """Drop every cached vector (tests, and any maintenance path that rewrites embeddings in bulk)."""
    global _vector_cache_bytes
    with _vector_cache_lock:
        _vector_cache.clear()
        _vector_cache_bytes = 0


def _row_batches(rows, size: int):
    """Yield at most `size` rows at a time so scoring and plaintext stay bounded while the query streams."""
    batch: list = []
    limit = max(1, size)
    for row in rows:
        batch.append(row)
        if len(batch) >= limit:
            yield batch
            batch = []
    if batch:
        yield batch


def _parse_vector(chunk_id: int, document_id: int, ordinal: int, stored: str) -> np.ndarray | None:
    """The chunk's vector as a read-only float64 array, or None when the stored value is unreadable.

    `stored` is the column exactly as written (ciphertext when storage encryption is on). The cache key includes the
    chunk's id, document id and ordinal plus a hash of the stored value, and decryption happens only on a miss, so a warm
    cache costs one hash per chunk rather than a decryption and a JSON parse.
    """
    global _vector_cache_bytes
    key: _CacheKey = (chunk_id, document_id, ordinal, hashlib.sha256(stored.encode()).digest())
    with _vector_cache_lock:
        cached = _vector_cache.get(key)
        if cached is not None:
            _vector_cache.move_to_end(key)
            return cached
    # Decryption is bound to the row: a vector copied from another chunk/document fails authentication.
    embedding = decrypt_text(stored, CHUNK_EMBEDDING_DOMAIN, f"{document_id}:{ordinal}", strict=True)
    try:
        vector = np.asarray(deserialize(embedding or ""), dtype=np.float64)
    except (ValueError, TypeError, OverflowError):  # json.JSONDecodeError is a ValueError; huge JSON numbers overflow float64
        return None
    if vector.ndim != 1 or vector.size == 0 or not np.isfinite(vector).all():
        return None
    vector.setflags(write=False)
    with _vector_cache_lock:
        cached = _vector_cache.get(key)
        if cached is not None:  # another thread parsed the same key while this one was outside the lock
            _vector_cache.move_to_end(key)
            return cached
        _vector_cache[key] = vector
        _vector_cache_bytes += vector.nbytes
        _vector_cache.move_to_end(key)
        while _vector_cache_bytes > VECTOR_CACHE_MAX_BYTES and _vector_cache:
            _, evicted = _vector_cache.popitem(last=False)
            _vector_cache_bytes -= evicted.nbytes
    return vector


def retrieve(
    db: Session,
    user: User,
    query: str,
    limit: int,
    *,
    source: str | None = None,
    include_superseded: bool = False,
    on_admin_scope: Callable[[], None] | None = None,
    security_only: bool = False,
    security_kinds: Iterable[str] | None = None,
) -> list[Retrieved]:
    try:
        requested_kinds = normalize_security_kinds(security_kinds)
    except SecurityDocumentError as exc:
        raise RetrievalError(str(exc), 422) from exc
    scope = requested_kinds if requested_kinds is not None else (SECURITY_DOCUMENT_KINDS if security_only else None)
    scope_set = frozenset(scope) if scope is not None else None
    identifiers = _security_identifiers(query) if scope_set is not None else frozenset()
    allowed = readable_document_ids(db, user)
    if user.role == "admin" and on_admin_scope:
        on_admin_scope()  # administrator bypass is auditable, not silent
    if not allowed:
        return []
    query_parts = decompose_question(query)
    prepared_parts = tuple(preprocess_query(part) for part in (query_parts or (query,)))
    try:
        provider = get_embedding_provider(get_settings())
        query_vectors = embed_queries(provider, list(prepared_parts), cache_scope=user.id)
    except EmbeddingProviderError as exc:
        raise RetrievalError(str(exc), 503) from exc
    query_matrix = np.asarray(query_vectors, dtype=np.float64)
    query_tokens = [tokenize(part) for part in prepared_parts]
    expected_identity = identity_of(provider)
    rows = (
        db.query(
            Chunk.id, Chunk.document_id, Chunk.ordinal,
            type_coerce(Chunk.text_encrypted, Text), type_coerce(Chunk.embedding_encrypted, Text),  # as stored: decrypted below, and only for authorized chunks
            Chunk.embedding_model, Document.filename, Source.name, Document.lifecycle, Document.security_kind,
        )
        .join(Document, Chunk.document_id == Document.id)
        .join(Source, Document.source_id == Source.id)
    )
    if source:
        rows = rows.filter(Source.name == source)
    if not include_superseded:  # authority, not security: a retired policy must not compete with its replacement
        rows = rows.filter(Document.lifecycle == "current")
    if scope is not None:  # security narrative scope; never a substitute for the authorization predicate above
        rows = rows.filter(Document.security_kind.in_(scope))
    if len(allowed) <= SQL_FILTER_LIMIT:  # keep unreadable rows out of memory entirely; the Python check below remains as a second guard
        rows = rows.filter(Chunk.document_id.in_(sorted(allowed)))
    keep = max(limit, 0)
    ranked: list[tuple[tuple[bool, float, int, int, int], Retrieved]] = []
    for batch in _row_batches(rows.yield_per(ROW_BATCH_SIZE), ROW_BATCH_SIZE):
        vectors: list[np.ndarray] = []
        batch_rows: list[tuple[int, int, int, str, str, str, tuple[float, ...], str, str, bool]] = []
        for chunk_id, document_id, ordinal, stored_text, stored_embedding, embedding_model, filename, source_name, lifecycle, security_kind in batch:
            if document_id not in allowed:
                continue  # authorization precedes decryption, vector parsing, scoring, and context creation
            if scope_set is not None and (security_kind or "") not in scope_set:
                continue  # scope also precedes decryption: an out-of-scope document is never materialized
            if embedding_model and embedding_model != expected_identity:
                raise RetrievalError(f"Stored vectors were created with '{embedding_model}' but the active embedding model is '{expected_identity}'; re-index documents", 409)
            vector = _parse_vector(chunk_id, document_id, ordinal, stored_embedding)
            if vector is None:
                raise RetrievalError("Stored vector is unreadable; re-index documents", 409)
            if vector.shape[0] != query_matrix.shape[1]:
                raise RetrievalError("Stored vector dimension does not match active embedding model; re-index documents", 409)
            text = decrypt_text(stored_text, CHUNK_TEXT_DOMAIN, f"{document_id}:{ordinal}", strict=True) or ""
            chunk_tokens = tokenize(text)  # once per chunk, however many query parts there are
            overlap = tuple(token_overlap(part_tokens, chunk_tokens) for part_tokens in query_tokens)
            identifier_hit = bool(identifiers and identifiers & chunk_tokens)
            vectors.append(vector)
            batch_rows.append((chunk_id, document_id, ordinal, text, filename, source_name, overlap, lifecycle, security_kind or "", identifier_hit))
        if not batch_rows:
            continue  # the SQL pre-filter can leave a batch empty when the Python authorization guard is the only filter
        # einsum is used instead of `@` because it reduces in a fixed order: scores cannot change with the batch size.
        similarities = np.einsum("ij,kj->ik", np.vstack(vectors), query_matrix).tolist()
        for (chunk_id, document_id, ordinal, text, filename, source_name, overlaps, lifecycle, security_kind, identifier_hit), row_scores in zip(batch_rows, similarities):
            part_scores = tuple(fuse_scores(similarity, overlap) for similarity, overlap in zip(row_scores, overlaps))
            best = max(part_scores)
            ranked.append((
                # Exact identifier first, then score, document, ordinal and chunk id. The identifier flag is a
                # ranking key only; `Retrieved.score` stays the comparable hybrid score.
                (not identifier_hit, -best, document_id, ordinal, chunk_id),
                Retrieved(document_id, filename, chunk_id, text, best, source_name, ordinal,
                          part_scores=part_scores if query_parts else (), lifecycle=lifecycle,
                          security_kind=security_kind),
            ))
        if len(ranked) > keep:  # bounded by the requested window plus one batch, never the whole corpus
            ranked = heapq.nsmallest(keep, ranked, key=lambda item: item[0])
    ranked.sort(key=lambda item: item[0])
    return [item for _, item in ranked]
