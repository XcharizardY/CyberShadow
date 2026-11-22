# ADR-002: One authorization service, enforced before retrieval

**Status:** Accepted (implemented in `backend/app/services/`)
**Date:** 2026-09-30
**Deciders:** Said

## Context

`retrieve()` lived in `main.py` and the MCP server imported it from there, which pulled the whole FastAPI app into the MCP process. It raised `HTTPException` outside HTTP, ran one ACL query per chunk, and gave the admin bypass no audit trail. Roadmap Phase 9 (P0) requires one authorization layer for HTTP, UI, chat, search and MCP, and the MVP requires MCP to use it.

## Options

### A: Keep Python-side filtering in `main.py`
| Dimension | Assessment |
|---|---|
| Complexity | Low |
| Drift risk | High: two callers, one of them importing an app module |
| Scale | Poor: per-chunk queries |

### B: Service layer, authorize first, exact scan (chosen now)
| Dimension | Assessment |
|---|---|
| Complexity | Low-medium |
| Drift risk | Low: one predicate, one retrieval path |
| Scale | Fine for SMB corpora; three queries per request |

### C: ANN top-K then ACL post-filter
| Dimension | Assessment |
|---|---|
| Complexity | Medium |
| "Authorize before retrieval" | **Violated**: restricted chunks are scored and can starve recall |
| Scale | Best |

## Decision

Option B. `services/authorization.py` owns the rules (admin bypass, deny wins, allow grants, role fallback) with a single-document check and a bulk `readable_document_ids`. `services/retrieval.py` computes the readable set first and skips any other document's chunks before their vectors are parsed or scored. Failures raise an interface-neutral `RetrievalError`. Admin bypass invokes an audit callback.

## Consequences

- HTTP and MCP now share one path; `security.can_read_document` and `main.retrieve` are thin adapters.
- A test asserts a restricted chunk never reaches results or the prompt.
- Each chunk records the embedding model that produced it; mixed models fail loudly (409) instead of ranking garbage.
- Still an exact full scan, now scored as one NumPy matrix-vector product with a bounded, content-hashed vector cache (ADR-013). When moving to Postgres (ADR to follow with Phase 5), express the same rules as an SQL predicate joined to an exact `pgvector` scan; add an ANN index only when measured p95 requires it, and verify filtered-ANN recall first.

## Action items
- [x] Extract services; add bulk predicate and tests
- [x] Persist `embedding_model` per chunk (migration 003)
- [ ] Express the predicate in SQL for the pgvector store (Phase 5)
