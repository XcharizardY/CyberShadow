# ADR-020: Bound embedding and retrieval cost per request

**Status:** Accepted (implemented)
**Date:** 2026-11-04
**Deciders:** Said

## Context

ADR-013 made repeated chunks cheaper by caching parsed vectors and scoring authorized vectors with one NumPy matrix
product. Two costs still scaled with the size of an upload or the whole corpus:

- Ingestion sent every chunk of a document to Ollama in one `/api/embed` request. A large document produced a large
  request, a large JSON response and a long single request that could time out as a unit.
- Retrieval parsed the ORM `EncryptedText` columns for every selected row before the authorization check could skip it,
  then buffered every authorized chunk's text, vector, lexical overlap and score until the final ranking. The
  `yield_per` fetch did not bound memory because the caller retained every row anyway.

The SQL pre-filter usually keeps unauthorized rows out of the query, but when the readable set exceeds
`SQL_FILTER_LIMIT` the Python authorization guard is the only filter. Reading the plaintext columns through the ORM in
that case decrypted content before authorization. The storage format also needs to remain readable exactly as written so
the vector cache can hash ciphertext and skip decryption on a hit.

## Options

### A: Keep one large embedding request and buffer the whole corpus
No new code, but a large document is one failure domain, and retrieval memory grows with every authorized chunk. On a
large corpus or with content encryption enabled, this retains decrypted text for chunks that cannot reach the result.

### B: Batch embeddings, stream retrieval, and keep only top-k (chosen)
Bound the Ollama request size and the retrieval working set. Preserve the exact-scan authorization boundary and the
existing scores and tie-break, so this is a cost change only.

### C: Add an ANN/vector index now
Premature: the current corpus is small, an ANN trained before authorization either scores restricted rows or needs a
filtered recall guarantee, and the measured bottleneck is not yet the scan itself (ADR-002, ADR-013).

## Decision

- `OllamaEmbeddingProvider.embed` splits input into requests of at most `EMBED_BATCH_SIZE` (64) texts, concatenates the
  responses in order, and fails the whole call if any batch fails. The task prefix is applied to every batch. Empty
  input makes no request. Query batching and the query-vector cache from ADR-016 are unchanged.
- Retrieval consumes `rows.yield_per(ROW_BATCH_SIZE)` (512) in bounded batches. Each batch is scored with
  `np.einsum("ij,kj->ik", batch_vectors, query_matrix)`, then fused with lexical overlap and pruned to the requested
  `limit` with `heapq.nsmallest`. The `(-score, document_id, ordinal, chunk_id)` tie-break is unchanged.
- `einsum` is deliberate: `@` uses BLAS blocking whose reduction order can change with matrix height, which would make
  scores depend on the batch size. `einsum` reduces each output in a fixed order, so a batch of one and a batch of the
  whole corpus produce identical scores and rankings.
- `Chunk.text` and `Chunk.embedding` are selected with `type_coerce(..., Text)` so retrieval reads the stored value.
  Authorization still runs first. Text is decrypted only after `document_id in allowed`; the vector is hashed as stored,
  and decrypted only on a vector-cache miss with the `chunks.embedding` domain. The cache key remains
  `(chunk_id, sha256(stored_value))`, so any rewrite still produces a miss.
- Every authorized row is parsed, decrypted, validated and scored, including rows after the winning batch. The
  streaming loop must not hide a corrupt vector, a model-identity mismatch or a dimension mismatch behind an early
  top-k stop.
- Plaintext is retained only for the current batch plus the winning results. The requested window bounds retained
  `Retrieved` objects; the batch constant bounds the rest.

## Measurement

`evaluation/retrieval_benchmark.py` runs the real retrieval service against a disposable on-disk SQLite corpus. The
whole-corpus row uses the same code with `ROW_BATCH_SIZE == chunks`, reproducing the old buffering behaviour. The
default synthetic provider isolates retrieval cost from model latency; `--provider ollama` embeds the same corpus with
the configured local model, so cold rows also include one real query embedding. Reports:
`evaluation/reports/retrieval_cost_20261104.json` (synthetic) and
`evaluation/reports/retrieval_cost_ollama_20261104.json` (configured model).

Configuration: 2,000 chunks, 768 dimensions, top 5, two repeats, both plaintext and encrypted storage. `tracemalloc`
adds tracing overhead to the timings; compare rows within each report, not against production latency.

| Storage | Batch | Retention | Cold peak | Warm peak | Cold median | Warm median |
|---|---:|---|---:|---:|---:|---:|
| plaintext | 64 | streamed | 15.0 MiB | 3.0 MiB | 6,312 ms | 3,714 ms |
| plaintext | 512 | streamed | 32.1 MiB | 23.6 MiB | 6,493 ms | 3,792 ms |
| plaintext | 2,000 | whole corpus | 70.6 MiB | 58.3 MiB | 6,292 ms | 3,884 ms |
| encrypted | 64 | streamed | 16.3 MiB | 4.4 MiB | 6,976 ms | 3,950 ms |
| encrypted | 512 | streamed | 43.0 MiB | 35.0 MiB | 7,041 ms | 3,931 ms |
| encrypted | 2,000 | whole corpus | 99.8 MiB | 87.6 MiB | 7,411 ms | 4,081 ms |

The synthetic batch-size comparison is the claim: at 64 rows the cold peak is 79% lower than the whole-corpus path in
plaintext and 84% lower with encrypted storage, with no meaningful latency difference under tracing. The whole-corpus
row is not a production setting; it is the control.

### Real-model validation

The same 2,000-text corpus was then embedded with the configured local `nomic-embed-text` model (`--provider ollama`).
The corpus is embedded once and reused across storage modes, so model setup is excluded from the table; cold rows clear
the vector and query-embedding caches and include one real query embedding, while warm rows reuse both caches. Report:
`evaluation/reports/retrieval_cost_ollama_20261104.json`.

| Storage | Batch | Retention | Cold peak | Warm peak | Cold median | Warm median |
|---|---:|---|---:|---:|---:|---:|
| plaintext | 64 | streamed | 14.2 MiB | 2.2 MiB | 11,981 ms | 4,697 ms |
| plaintext | 512 | streamed | 25.9 MiB | 17.1 MiB | 10,343 ms | 4,828 ms |
| plaintext | 2,000 | whole corpus | 57.8 MiB | 45.5 MiB | 10,325 ms | 4,476 ms |
| encrypted | 64 | streamed | 15.2 MiB | 3.4 MiB | 11,125 ms | 5,725 ms |
| encrypted | 512 | streamed | 34.7 MiB | 26.3 MiB | 10,497 ms | 5,917 ms |
| encrypted | 2,000 | whole corpus | 82.8 MiB | 70.5 MiB | 9,482 ms | 4,411 ms |

All six rows returned the same top-5 chunk ids (`1, 1901, 1601, 161, 1011`), so real vectors did not introduce a
batch-size-dependent ranking. At 64 rows the real-vector cold peak is 75% lower in plaintext and 82% lower with
encryption, and the warm peak is 95% lower in both modes; the configured 512-row batch still cuts the cold peak by 55%
and 58%. Cold medians at 64 rows were 16-17% above the whole-corpus control, while at 512 rows they were within 0-11%.
Warm medians were noisier (5-34% above the control, with encrypted 512-row samples spanning 4.1-7.7 s). With two
repeats these latency differences are descriptive, not a p95 or a claim that smaller batches are faster; the memory
reduction is the measured claim. The full run took about an hour on this host's 2 GB GPU, dominated by corpus embedding
(~1.2 s per chunk); embedding is excluded from the table.

### p95 latency

The memory runs above use `tracemalloc`, which inflates latency. A separate 50-sample run disables tracing
(`--latency-only`) and reports p50/p95 for the same 2,000-chunk corpus and synthetic provider. Report:
`evaluation/reports/retrieval_cost_p95_20261105.json`. Cold rows still clear the vector cache; with the synthetic
provider the query embedding is negligible, so these numbers isolate the exact-scan path. A real unique query adds the
configured model's query-embedding cost on top (about 2.5 s on this host, ADR-016).

| Storage | Batch | Cold p50 | Cold p95 | Warm p50 | Warm p95 |
|---|---:|---:|---:|---:|---:|
| plaintext | 64 | 2,658 ms | 4,026 ms | 1,867 ms | 2,735 ms |
| plaintext | 512 | 1,771 ms | 2,094 ms | 980 ms | 1,402 ms |
| plaintext | 2,000 | 1,805 ms | 2,761 ms | 991 ms | 1,302 ms |
| encrypted | 64 | 2,185 ms | 3,235 ms | 1,167 ms | 1,921 ms |
| encrypted | 512 | 2,510 ms | 3,790 ms | 1,304 ms | 2,010 ms |
| encrypted | 2,000 | 2,616 ms | 3,405 ms | 1,371 ms | 2,273 ms |

All six rows again returned the same chunk ids. The 512-row default is the best plaintext latency point (warm p50
980 ms, p95 1.40 s) and is indistinguishable from the whole-corpus control within the observed noise (warm p50 991 ms,
p95 1.30 s), so streaming costs no meaningful throughput at this size. The 64-row row trades lower memory for a higher
plaintext cold tail (p95 4.03 s) and is not a latency win. Encrypted rows are 1.2-1.4 s warm p50; the encrypted
512-row cold p95 (3.79 s) is the highest tail in the table. Individual maxima ranged from 1.7 s to 5.3 s, so the p95
tail is dominated by occasional stalls rather than batch size. These remain single-host, synthetic-corpus numbers, not
a production SLO; a production trace with representative queries and the real model's query embedding is still needed
before an ANN decision.

### Scaling check

A 10,000-chunk plaintext probe (10 samples, latency-only, 512-row default plus the whole-corpus control) measured
**10,647 ms cold p50** and **5,850 ms warm p50** at 512 rows; the whole-corpus control was 10,423/5,940 ms, so streaming
again added no throughput cost. Report: `evaluation/reports/retrieval_cost_scaling_10k_20261105.json`. Against the
2,000-chunk p50 (1,771 ms cold, 980 ms warm), latency grew about 6x for 5x the corpus: linear to slightly superlinear.
A linear extrapolation to the architecture's 200,000-chunk target is at least **117 s warm** and **213 s cold** before
accounting for vector-cache misses. The 256 MiB cache holds only about 40,000 768-d float64 vectors, so a 200k corpus
would re-parse most vectors even on a warm run.

The exact scan remains appropriate for the current 2,000-chunk corpus, but it does not satisfy the 200k design
assumption. Plan the Phase 5 pgvector exact scan behind the SQL predicate before the authorized corpus reaches roughly
5,000-10,000 chunks (about 2.5-6 s warm p50 here); add an ANN/HNSW index only after a filtered-recall check and a
production p95 define the need.

## Consequences

- Peak retrieval memory now scales with `ROW_BATCH_SIZE + limit`, not the number of authorized chunks. A smaller limit
  also retains less plaintext after ranking.
- Text is still decrypted for every authorized chunk because lexical scoring needs it; only the winning text survives
  the batch. Vector decryption is skipped on a warm cache even with encryption enabled.
- The vector cache retains parsed vectors process-wide (ADR-013), so the cold/warm difference remains a cache property,
  not a streaming property.
- All reported runs use a synthetic corpus. The real-provider run validates the configured model path and 768-d
  vectors; the 10k scaling probe shows the exact scan does not meet the 200k design target, so the Phase 5 pgvector
  migration is required before the corpus approaches that scale. A production trace with representative queries is
  still needed to set the p95 target and the ANN trigger. `EMBED_BATCH_SIZE` and `ROW_BATCH_SIZE` are constants today;
  they can become settings if measurements show a deployment needs different values.
- Each retrieval now performs one matrix product per batch instead of one for the whole corpus. The synthetic run shows
  no latency regression at 512 rows. The real run shows the 64-row batch trading a 75-82% peak reduction for a 16-17%
  cold-median increase under tracing, while the 512-row default keeps a 55-58% peak reduction with 0-11% cold overhead;
  neither is a p95 claim.

## Action items

- [x] Split Ollama document embeddings into bounded, order-preserving batches
- [x] Stream retrieval rows and retain only the requested top-k plus the current batch
- [x] Read stored text/vector columns through `Text`, decrypting only after authorization and vectors only on a cache miss
- [x] Preserve exact batch-size-invariant scores with `einsum` and validate rows beyond the winning batch
- [x] Add synthetic benchmark and regression tests
- [x] Run the benchmark on a production-sized synthetic corpus with the configured embedding model and record cold/warm latency and peak memory (two repeats; min/median/max, not a p95)
- [x] Add a `--latency-only` p95 mode and collect 50 samples per row at 2,000 chunks
- [x] Keep the exact scan for the current 2,000-chunk corpus: the measured memory is bounded and the 50-sample p95 is 1.40 s warm at the 512-row default
- [x] Record the 10,000-chunk scaling probe and reject the 200k exact-scan assumption
- [ ] Repeat with a representative production corpus and enough samples for a p95
- [ ] Plan the Phase 5 pgvector exact scan before the authorized corpus reaches roughly 5,000-10,000 chunks; add ANN only after filtered-recall validation and a production p95

**Update (2026-11-07):** `EncryptedText` was replaced by plain `Text` columns with row-bound properties (`enc:v2:`). Retrieval still reads the stored columns through `Text`, and now supplies the `document_id:ordinal` binding when decrypting, so a chunk vector copied from another row fails authentication. The cache key still hashes the stored value and now also includes the chunk's document id and ordinal; the authorization-before-decryption order is unchanged.
