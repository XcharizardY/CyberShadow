# System design: CyberShadow 0.7 knowledge infrastructure

Status: proposed. Scope: roadmap Phases 4-7 (ingestion, PostgreSQL/pgvector, source management, durable indexing). Numbers below are estimates for sizing, not measurements; replace them with benchmark results (roadmap Phase 24).

## 1. Requirements

**Functional**
- Ask / search over documents the caller may read, with citations and an audit trail.
- Admin ingests from local folders (later shares, wiki, Git), with versions and safe delete/reindex.
- MCP and HTTP share one authorization and retrieval path (ADR-002).

**Non-functional**
- Correctness: unauthorized content never reaches ranking, prompts or citations. No partial index states (ADR-003).
- Privacy: all model calls stay on an allow-listed local/on-prem host.
- Operability: a single node, restart-safe, restorable from one backup.

**Constraints:** small team; local models (a 3B-class LLM, `nomic-embed-text`); SMB deployment; no distributed infrastructure before measured need (roadmap section 12).

## 2. Capacity estimate (assumptions)

| Quantity | Assumption | Result |
|---|---|---|
| Employees | 500 | |
| Questions | 20 per person per day | ~10,000/day, low single-digit QPS at peak |
| Corpus | 10,000 documents x ~20 chunks | ~200,000 chunks |
| Vector storage | 768 dims x 4 bytes | ~0.6 GB raw, before index overhead |
| Exact scan | measured 2k and 10k; 200k design target | 2k: ~1.0 s warm p50; 10k: ~5.9 s warm p50; 200k is not viable on this path |
| Generation | local 3B model | seconds; dominates end-to-end latency at the current corpus size |

Conclusion: retrieval is not the bottleneck at the current 2,000-chunk corpus, but the measured exact scan does not meet
the 200k sizing assumption: a linear extrapolation from 10k is at least ~117 s warm p50 before vector-cache misses
(ADR-020). Keep the exact scan for now; the Phase 5 pgvector migration is required before the authorized corpus reaches
roughly 5k-10k chunks, with an ANN/HNSW index only after filtered-recall validation and a production p95. These are
synthetic, single-host measurements, not a production trace.

## 3. High-level design

```
Desktop app / MCP client
        |
   FastAPI (TLS via reverse proxy)
        |-- Identity (local now; OIDC later) --> User, Groups
        |-- AuthorizationService  (services/authorization.py)
        |-- RetrievalService      (services/retrieval.py)  --> PostgreSQL + pgvector
        |-- Chat: context_window -> Ollama (allow-listed host) -> citations from same window
        |-- Audit                                             --> PostgreSQL
        |
   Indexing worker (separate process) <-- job queue table (Postgres)
        |-- parse -> chunk -> embed (Ollama) -> transactional swap
        |
   Sources: local folder scanner (first), then shares/wiki/Git
```

Single authorization boundary: everything that returns document content calls the service; nothing else reads chunks.

## 4. Data model (PostgreSQL)

```sql
sources(id, name unique, kind, config jsonb, last_scan_at, status)
documents(id, source_id, filename, content_hash, version int, is_current bool,
          allowed_roles text[], text, status, created_at,
          unique (source_id, filename, content_hash))
document_acls(id, document_id, user_id null, group_id null, effect check in ('allow','deny'))
chunks(id, document_id, ordinal, text, embedding vector(768), embedding_model text)
index_jobs(id, source_id, filename, status, attempts, run_after, error, created_at)
audit_events(id, actor, action, target, outcome, request_id, created_at)
```

Retrieval predicate (deny wins, then allow, then role), joined to an exact scan:

```sql
SELECT c.id, c.text, 1 - (c.embedding <=> :q) AS vscore
FROM chunks c JOIN documents d ON d.id = c.document_id
WHERE d.is_current
  AND NOT EXISTS (SELECT 1 FROM document_acls a WHERE a.document_id = d.id AND a.effect = 'deny'
                  AND (a.user_id = :uid OR a.group_id = ANY(:gids)))
  AND (:role = 'admin'
       OR EXISTS (SELECT 1 FROM document_acls a WHERE a.document_id = d.id AND a.effect = 'allow'
                  AND (a.user_id = :uid OR a.group_id = ANY(:gids)))
       OR :role = ANY(d.allowed_roles))
ORDER BY c.embedding <=> :q LIMIT :k;
```

The dimension is fixed per deployment and stored with `embedding_model`; changing the model requires a full reindex, which the 409 in `retrieve()` already enforces.

## 5. Key decisions and trade-offs

| Decision | Chosen | Alternative | Why |
|---|---|---|---|
| Vector store | PostgreSQL + pgvector | Dedicated vector DB | One system to back up and authorize against; enough for ~10^5-10^6 chunks |
| Index | Exact scan first | HNSW now | Filtered ANN can under-return; measure first |
| Job queue | Postgres table with `SELECT ... FOR UPDATE SKIP LOCKED` | Redis/Celery | No new infrastructure; restart-safe, idempotent by content hash |
| Versioning | `is_current` + version history | Delete-and-replace | Stale-knowledge tests and freshness warnings (Phases 4, 20) |
| Hybrid ranking | Add BM25 (Postgres full-text) fused with vector score | Jaccard | Jaccard against long chunks contributes almost nothing; requires a new benchmark version |

## 6. Failure modes (Phase 22 seeds)

| Failure | Required behavior |
|---|---|
| Embedding service down during index | Job retries with backoff; previous revision stays live |
| Embedding service down during query | 503 with clear message; no partial results |
| Worker crash mid-job | Job returns to queue after lease expiry; swap is transactional so no partial state |
| Permission revoked | Effective on the next query (no cached authorization) |
| Source scan finds deleted file | Document marked deleted; chunks removed in the same transaction |
| Database down | Health check fails; API returns 503; nothing served from cache |
| Model changed without reindex | 409 on retrieval until reindexed |

## 7. What to revisit

- Chunk size and overlap once a larger corpus exists.
- ANN index and reranking, only if benchmark evidence shows retrieval is the limiting factor.
- Multi-node workers, only if measured indexing volume exceeds one node.
- Tenant isolation, only if a real deployment requires it.
