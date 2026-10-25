# ADR-028: Scale path for the security domain

**Status:** Proposed
**Date:** 2026-11-07
**Deciders:** Said
**Builds on:** ADR-013 (vectorized retrieval), ADR-020 (retrieval cost controls)
**Plan:** `docs/planning/security-assistant-implementation-plan.md` section 17.4

## Context

The prototype runs one API process on SQLite. ADR-020 measured the exact vector scan: about 1 second warm at 2,000
chunks and roughly 6 seconds warm at 10,000, linear to slightly worse, which does not meet the 200,000-chunk design
assumption. The 2026-11-05 review also found that rate limiting, login throttling, indexing jobs and file locks are
process-local, and that SQLite's rollback journal lets a long write block readers. The security domain adds import
batches and many more rows.

## Options

### A: Move to PostgreSQL and a vector database now
Solves scale before it is measured and adds operational cost.

### B: Stay on SQLite, measure, and move on defined triggers (chosen)

## Decision

- Keep SQLite with a single API worker (`--workers 1`) for the MVP and pilot, with the 30-second busy timeout that
  every connection already sets and WAL mode (opt-in through `CYBERSHADOW_SQLITE_WAL_ENABLED`, on in Docker). Structured security queries are relational and bounded by pagination (default 25, maximum 100).
- Target for the MVP: 1,000 assets, 10,000 findings, 500 vulnerabilities and 200 advisory documents. Measure import time
  and peak memory, database size, risk-queue p95, retrieval p95 and answer p95 on that data.
- Move retrieval to a PostgreSQL pgvector exact scan behind the SQL authorization predicate when the authorized corpus
  approaches 5,000-10,000 chunks (ADR-020), and add an approximate index only after a filtered-recall check and a
  production p95 show the need.
- Move to PostgreSQL when any of these holds: p95 retrieval exceeds 1 second at the pilot corpus size, an import blocks
  normal use, the database exceeds the agreed SQLite size limit, or more than one worker needs shared state for
  throttling, jobs or connector run claims.
- Do not adopt a distributed architecture before a measurement forces it.

## Consequences

- The MVP stays simple and honest about its single-process limit; documentation and deployment must keep enforcing it.
- The move to PostgreSQL will touch migrations, the encryption and SQLCipher layer, backups and the test fixtures, so
  keep the security tables free of SQLite-only constructs.

## Action items

- [ ] Benchmark at the MVP target size and record the p95 values
- [ ] Define the SQLite size limit with the operator
- [ ] Keep the single-worker requirement in the deployment checks
