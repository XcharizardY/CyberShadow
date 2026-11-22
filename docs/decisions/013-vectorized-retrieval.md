# ADR-013: Vectorized exact retrieval with a bounded vector cache

**Status:** Accepted (implemented)
**Date:** 2026-10-22
**Deciders:** Said

## Context

ADR-002 deliberately kept retrieval as an authorization-first exact scan: compute the caller's readable document ids, skip every other chunk, then score the survivors. The implementation parsed each stored JSON vector and computed the dot product in Python, one chunk at a time. That is correct but repeats JSON parsing and interpreter-level arithmetic on every query, even when the same chunk is retrieved again unchanged.

The corpus is still expected to be small enough for an exact scan; the problem is the per-row work, not the scan strategy. An ANN index cannot be added before the authorization filter without weakening the boundary, and a filtered ANN still needs a recall check. The next step is therefore to make the existing exact scan cheaper without changing which chunks are eligible.

## Options

### A: Keep per-row Python parsing and dot products
No new dependency, but every query pays JSON parsing and Python loop overhead for every authorized chunk. A repeated query gains nothing from the previous one.

### B: NumPy matrix scoring plus a bounded, authorization-aware vector cache (chosen)
Stack the already-authorized vectors into one matrix and score them with a single matrix-vector product. Cache parsed vectors in-process, keyed by chunk id and a SHA-256 hash of the stored string, so a changed vector can never be served from a stale entry. Keep the exact scan and the existing hybrid lexical fusion.

### C: Approximate nearest-neighbour index
Best for large corpora, but it either scores unauthorized chunks before filtering or needs a filtered index with a recall guarantee. Neither is justified by the current corpus size, and both add an operational dependency.

## Decision

- `services/retrieval.py` still computes `readable_document_ids` first and checks `document_id in allowed` before touching an embedding. The SQL pre-filter below the bound-variable limit remains a second guard, not the security boundary.
- Authorized vectors are stacked into one `numpy` matrix and scored with one matrix-vector product. `hybrid_score` still combines that vector score with lexical overlap, and `heapq.nsmallest` keeps the existing `(-score, document_id, ordinal, chunk_id)` tie-break.
- Parsed vectors live in a module-level LRU bounded by `VECTOR_CACHE_MAX_BYTES` (256 MiB). The key is `(chunk_id, sha256(stored_embedding))`; the value is only the read-only numeric array. A changed stored string produces a different key, so re-indexing, content replacement or SQLite row-id reuse cannot serve a stale vector. The cache is locked for thread safety and is consulted only after the authorization and embedding-identity checks.
- `clear_vector_cache()` is available for tests and re-index runs. Correctness never depends on the cache.
- The active embedding identity and stored vector dimension are still checked; a mismatch remains a 409 that asks the operator to re-index. Unparseable, empty, non-finite or non-1-D stored vectors are refused as a 409 instead of surfacing as an internal error.
- `backend/requirements.txt` declares `numpy>=1.26,<3`.

## Result

- The vector stage performs one matrix-vector product per query instead of one Python dot product per chunk; repeated queries skip JSON parsing for unchanged chunks.
- Authorization is unchanged: an unauthorized chunk is skipped before its vector is parsed, cached or scored.
- Cache entries are bounded and process-local. A cache miss is always safe; it only costs a parse.

## Consequences

- `numpy` becomes a backend runtime dependency (it was already present in the development environment but was not declared).
- The cache is bounded by bytes, not entries: at a 256 MiB budget a 768-dimensional float64 vector is about 6 KiB, so a full cache holds roughly 40,000 vectors per worker. The budget can be lowered if a deployment needs a tighter memory ceiling.
- Each worker has its own cold cache; the cache is an optimization, not shared state. Re-indexing needs no explicit invalidation because the content hash is part of the key, though `clear_vector_cache()` can release memory.
- Lexical scoring and SQLite scanning still scale with the authorized corpus. This ADR does not replace the pgvector/ANN work; it makes the exact-scan baseline cheaper until measured p95 justifies that move.

## Action items

- [x] Matrix scoring, deterministic top-k ordering and equivalence tests
- [x] Bounded, thread-safe, content-hashed vector cache with `clear_vector_cache()`
- [x] Authorization-before-parse regression test with the SQL pre-filter disabled
- [x] Cache reuse, invalidation, byte bound, unreadable-vector and dimension-mismatch tests
- [x] Declare `numpy` in `backend/requirements.txt`
- [x] Measure p95 on a 2,000-chunk synthetic corpus (ADR-020): 1.40 s warm p95 at the 512-row default
- [ ] Measure p95 on a representative production corpus; the 10,000-chunk probe (~5.85 s warm p50) shows the exact scan will not meet the 200k design target, so the Phase 5 pgvector migration is required
- [ ] If ANN is introduced, verify filtered-ANN recall against the exact authorization-first path
