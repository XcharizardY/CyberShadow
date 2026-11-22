# ADR-005: Repository layout and architecture boundaries

**Status:** Accepted
**Date:** 2026-10-01
**Deciders:** Said

## Context

The repository grew by phases and now mixes concerns that change at different rates:

- `docs/` holds 13 flat files covering architecture, security, evaluation, operations and a log.
- `evaluation/` mixes runnable code, benchmark inputs and generated reports, and still carries pre-strategy artifacts (`latest.json`, `deterministic_latest.json`, `ollama_latest.json`, `synthetic_documents.json`, `known_answers.json`).
- `frontend/` keeps its source at the project root and a build artifact (`tsconfig.tsbuildinfo`) beside it.
- Tests need a manual `PYTHONPATH` on every run.
- The backend has a clear layering (config, db, models, providers, services, interfaces) that exists only in the author's head, so nothing stops it eroding.

## Options

### A: Leave the layout, add documentation
Cheapest, but the friction (PYTHONPATH, stale artifacts, undiscoverable docs) stays and the layering remains unenforced.

### B: Physically restructure `backend/app` into `api/`, `core/`, `domain/`, `store/` now
| Dimension | Assessment |
|---|---|
| Benefit | Layering visible in the folder tree |
| Cost | Every import changes; tests patch module paths such as `app.main.get_llm_provider`, so a shim at the old path would not intercept those patches |
| Risk | High, and the data layer is about to change anyway (Postgres/pgvector, roadmap Phase 5) |

### C: Reorganize everything around the backend now; enforce the layering with a test; restructure `app/` when Phase 5 reshapes it (chosen)
Low-risk moves with history kept and references rewritten by a script, plus an executable architecture rule.

## Decision

**Layout (after `scripts/reorganize.py --apply`)**

```
backend/            app/ (flat modules + services/), tests/, requirements.txt
frontend/           index.html, package.json, tsconfig.json, vite-env.d.ts, src/{main.tsx,style.css}
evaluation/         code (run.py, metrics.py, dataset_loader.py, runtime_check.py, integration_support.py)
                    datasets/ questions/ queries/   inputs, versioned (company_v1, company_v2)
                    reports/ (+ reports/legacy/)    generated output
                    legacy/                         pre-strategy inputs, kept for provenance
docs/               README.md index; architecture/ security/ operations/ evaluation/ decisions/ log/
scripts/            developer scripts (reorganize.py)
Dockerfile, docker-compose.yml, pytest.ini, README.md   at the root
```

**Principles**
1. Code, versioned inputs and generated output live in different folders; generated output is never hand-edited.
2. Docs are grouped by the question they answer, and decisions stay numbered and immutable.
3. Anything a tool needs to find by path (`app` package, `evaluation` package, `Dockerfile`, compose build context) stays where its tooling expects it.
4. `pytest.ini` sets `pythonpath = backend .` and `testpaths = backend/tests`, so tests run with no environment setup.

**Backend layers** (enforced by `backend/tests/test_architecture_boundaries.py`)

| Layer | Modules | May import |
|---|---|---|
| 0 | config | nothing in `app` |
| 1 | db | 0 |
| 2 | models | 0-1 |
| 3 | rag, embeddings, llm, pdf_worker | 0-3 (providers, extraction and prompt assembly) |
| 4 | services (authorization, retrieval, audit) | 0-4 |
| 5 | security, ingestion, migrations | 0-4 |
| 6 | indexing | 0-5 |
| 7 | admin, mcp_server | 0-6, never each other |
| 8 | main | everything below |

Additional rules: no web framework import below layer 5 (shared logic stays usable from MCP and tests); the `mcp` SDK only in `mcp_server`; nothing imports `app.main` except tests; nothing in `app` imports `evaluation` or `tests`; no import cycles. A new module must be assigned a layer in the test, so placement is a decision.

## Consequences

- History is preserved (`git mv`); the script rewrites markdown links and path mentions, and `--check` reports stale paths and broken links.
- Moves that code still depends on are skipped with a reason, not forced.
- The layering can no longer erode silently. Violations name the module, the import and the rule.
- `app/` stays flat until Phase 5. When Postgres lands, introduce `app/store/` (SQL access, the authorization predicate as a query) and `app/api/` (HTTP routers) as part of that change, updating the layer table in the same commit.
- Docker files are deliberately not moved: the compose build context and volume paths depend on them.

## Action items
- [x] `scripts/reorganize.py` (tested on a replica tree: git and non-git modes, dirty-tree refusal, guard skips, idempotent re-run)
- [x] Architecture fitness test
- [x] Run the script, then `--check`, `pytest`, and `npm run build` (70 passed, 2 local-model tests skipped on 2026-10-01); commit remains pending because the working tree contains broader in-progress changes.
- [ ] Move `data/cybershadow.db` out of the OneDrive-synced folder (set `CYBERSHADOW_DATABASE_URL` to a path under `%LOCALAPPDATA%`)
- [ ] Restructure `app/` with the Postgres store (Phase 5)
