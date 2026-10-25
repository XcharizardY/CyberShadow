# ADR-024: Read-only connector boundary and import pipeline

**Status:** Proposed
**Date:** 2026-11-07
**Deciders:** Said
**Builds on:** ADR-003 (transactional replacement), ADR-014 (read-only web fetching)
**Plan:** `docs/planning/security-assistant-implementation-plan.md` section 13

## Context

Security data arrives from scanners, CVE feeds and, later, SIEM/EDR tools. Each source has its own format and failure
modes, and a connector is the one place the system touches foreign data or foreign credentials. The assistant is
advisory: nothing here may write to a security tool.

## Options

### A: Let the model fetch or query sources through tools
Unbounded, and it makes model output a path to network requests and credentials. Rejected.

### B: Explicit, typed adapters behind one interface; file upload first (chosen)
Deterministic, testable, and file upload needs no network credentials for the MVP.

### C: Build network connectors now
Premature before one source is chosen and proven (plan Phase 4).

## Decision

- Adapters implement `validate_config`, `fetch(cursor)` and `normalize(record)` and return a batch carrying
  `complete_snapshot`. File adapters receive bytes from the upload endpoint; network adapters (Phase 4) use a cursor.
- MVP adapters: one scanner adapter (generic canonical CSV, with a JSON variant only if the same scanner offers it),
  one CVE adapter (NVD JSON plus KEV). Advisory and playbook documents use the existing document pipeline. Do not build
  other adapters speculatively.
- Import steps: authorize the administrator, validate type, size, row count and encoding, optionally dry-run (normalize
  and report with no domain writes), then upsert in batches of about 500 records, one transaction per batch, writing a
  source record and an observation for each input. Errors report row number and field name, never the raw row.
- **Closing rule:** only a run that declares `complete_snapshot` may close findings absent from it, and only `open` or
  `triaged` ones. A partial or failed run never closes anything and is recorded as `partial`.
- **Run serialization is stored in the database.** The review of 2026-11-05 showed that process-local locks reset on
  restart and split across workers, so a connector claims its run with a conditional update on `security_connectors.status`
  inside a transaction. An overlapping run is refused with 409. Imports still assume one API process until ADR-028 moves state out.
- Re-importing an older snapshot never overwrites newer `last_seen` values. A run can be rolled back by run id by an
  administrator, with audit rows kept.
- Network connectors (Phase 4) must use an allow-listed base URL, verified TLS, a secret held by reference (an
  environment variable or secret-manager key, never in `config_json`), bounded response size and timeout, bounded
  retries with backoff, and no redirects to unapproved hosts. They reuse the validation in `app.services.web` instead of
  a second SSRF implementation.
- Exports neutralise spreadsheet formula prefixes (`=`, `+`, `-`, `@`) and are served as attachments.

## Consequences

- Every source is boring and testable, and a bad import is reversible.
- Credentials never enter prompts, logs, audit rows or `config_json`.
- Parser libraries add attack surface; pin them and keep them in `pip-audit`.

## Action items

- [x] Advisory and playbook documents use the existing upload/indexing path with a validated `security_kind` and
  authorized security-only retrieval (SA1-5)
- [ ] Adapter protocol, scanner CSV adapter and CVE adapter against the synthetic corpus
- [ ] Idempotency, partial-import, full-snapshot, older-snapshot and rollback tests
- [ ] Database-backed run claim with a concurrency test
- [ ] Malformed-file, oversize and formula-injection tests
