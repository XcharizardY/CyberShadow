# ADR-010: Embedding task prefixes are supported but off by default

**Status:** Accepted as an experiment (feature implemented, disabled by default)
**Date:** 2026-10-10
**Deciders:** Said

## Context

`nomic-embed-text` is trained with task prefixes (`search_query: ` for queries, `search_document: ` for documents), and CyberShadow embedded raw text. Omitting them is a commonly cited cause of weaker retrieval, and two questions (`team-lunch`, `core-days`) were still ranked third.

## Decision

Implement the prefixes behind `CYBERSHADOW_EMBEDDING_TASK_PREFIXES` (default **off**), and measure before enabling.

- Providers expose `embed_query`, `embed_documents` and an `identity`. With prefixes on, the Ollama provider's identity is `nomic-embed-text+taskprefix1`.
- `identity` is what is stored with each chunk and compared at query time. Vectors built with and without prefixes are not comparable, so a mismatch fails loudly with the existing 409 "re-index documents" error instead of silently ranking worse. Unknown models are left untouched. Providers written against the old interface keep working through small helpers.

## Result (prefixes on vs off, same run conditions)

| Metric | Off | On |
|---|---|---|
| answer accuracy | 0.721 | 0.698 |
| recall@1 | 0.895 | 0.872 |
| MRR | 0.969 | 0.961 |
| model-visible recall | 0.953 | 0.919 |
| conflict accuracy | 0.75 | 1.00 |
| multi-document accuracy | 0.60 | 0.40 |

It fixed `core-days` but moved `p1-incident` and `outage-record` to the wrong document. Net: slightly worse overall. The prediction that it would help was wrong, so it stays off.

## Consequences

- The code is tested and harmless; it can be revisited on a larger question set, where one-question swings are less likely to dominate.
- Enabling it on an existing database requires re-indexing: `POST /api/v1/admin/reindex` (admin-only, audited) or `python scripts/database/reindex.py [--force]`. Each document is converted in its own transaction, so a failure keeps that document's old index; until the run finishes, retrieval returns the 409.
- With 43 answerable questions, differences of 1-3 questions are within noise; this ADR records the experiment, not a proof that prefixes never help.

## Action items
- [x] Provider support, identity guard, tests, `compare.ps1 -TaskPrefixes`
- [x] Re-index command
- [ ] Re-test on company_v4
