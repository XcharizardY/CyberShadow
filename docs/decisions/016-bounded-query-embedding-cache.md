# ADR-016: Bounded cache for repeated query embeddings

**Status:** Accepted (implemented)  
**Date:** 2026-10-23  
**Deciders:** Said

## Context

The 2026-10-23 company_v4 report measured mean retrieval time at 2.37 seconds, compared with 0.26 seconds in the 2026-10-20 report. A direct local Ollama probe showed warm embedding requests taking about 2.1–2.3 seconds; vector scoring over the small corpus was not the bottleneck. Many users repeat the same query while refining or revisiting an answer, and the query vector is identical for an exact query under the same model identity.

## Options

### A: Leave repeated requests uncached
Simple and keeps every request independent, but pays the local model's embedding latency again for an identical query.

### B: Cache query vectors in the application process (chosen)
Avoid repeated inference for the same query and model, with a strict memory cap, hashed query keys and per-user isolation in production. Unique queries retain their normal model latency.

### C: Cache raw queries or persist vectors
Could retain cache hits across restarts, but stores more sensitive content, adds invalidation and persistence concerns, and is unnecessary for the demonstrated same-process reuse.

## Decision

- Cache only Ollama query embeddings, not document embeddings or retrieval results. Key by embedding identity (including the task-prefix mode), configured endpoint, `cache_scope`, and SHA-256 of the exact prepared query text. The cache key never stores the raw query.
- Production retrieval passes the authenticated user's id as `cache_scope`, so one user's query vector is not reused for another user. Benchmark and non-user-scoped helper callers may use the default scope.
- Keep the cache in process memory with a 16 MiB vector-payload budget and a 2,048-entry ceiling. Return copies so caller mutation cannot change cached values. Cache misses and eviction are always correctness-neutral.
- Provide `clear_query_embedding_cache()` for tests and maintenance. Restarting the worker clears the cache.

## Measurement

A real local Ollama measurement on this host recorded **2,753.95 ms** for the first request for one query, then **0.03 ms**, **0.01 ms**, **0.01 ms**, and **0.01 ms** for four identical repeats served from cache. The full company_v4 benchmark contains unique queries, so this cache does not explain or improve its per-query aggregate latency; unique query inference remains model-bound. The 10/23 report's retrieval and generation latency difference from 10/20 remains unisolated and should be repeated under comparable conditions.

Focused verification: 23 query-cache, task-prefix and retrieval tests passed. Full backend suite after this change: 490 passed, 2 skipped.

## Consequences

- Repeating the same prepared query as the same authenticated user avoids a local embedding-model call.
- Unique queries and queries from a different user still call Ollama. There is no claim of lower first-query latency.
- Query vectors remain in process memory until eviction, explicit clearing or worker restart; no raw query text is retained by this cache.
- Cache size is bounded per worker. Multi-worker deployments can have independent copies and cold starts.

## Action items

- [x] Add bounded, thread-safe Ollama query-vector LRU keyed by model/task identity, endpoint, scope and hashed query
- [x] Scope production cache reuse by authenticated user
- [x] Test cache hits, returned-vector immutability, task-prefix isolation, user isolation and byte-budget eviction
- [x] Measure cold and repeated real-model query embedding latency
- [ ] Repeat full retrieval latency measurements under comparable host/model conditions
