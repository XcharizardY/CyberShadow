# ADR-022: Security domain data model and provenance

**Status:** Proposed
**Date:** 2026-11-07
**Deciders:** Said
**Builds on:** ADR-002 (canonical authorization), ADR-003 (transactional replacement), ADR-021 (revision history)
**Plan:** `docs/planning/security-assistant-implementation-plan.md` section 8

## Context

CyberShadow stores documents and chunks. The Security Assistant must answer questions whose correctness depends on
exact facts: a CVE ID, an asset name, a patch ID, a severity. Retrieved prose cannot guarantee those. The platform has
no assets, findings, vulnerabilities, advisories or patches, and no record of where an imported fact came from.

Assumptions this ADR is written under (defaults, to be confirmed): one scanner export format (a generic canonical CSV
matching plan Appendix B), one CVE source (NVD CVE JSON plus the CISA KEV list), no production data in development.

## Options

### A: Import scanner rows as documents and rely on RAG
No schema work, but facts become approximate, there is no per-asset authorization, no aggregation, and no way to detect
that the same finding was seen twice.

### B: Structured tables with provenance (chosen)
Deterministic facts live in tables; the model explains them and the server builds citations from the rows it read.

### C: A separate graph or analytics store
Premature. The prototype is SQLite and the first corpus is small (ADR-028).

## Decision

- Add the tables in plan section 8: assets and asset identifiers, vulnerabilities and their sources, advisories,
  patches with join tables to vulnerabilities and advisories, findings with an event history and per-run observations,
  connectors, connector runs, source records, risk scores, remediation tasks, feedback and answer traces.
- **Provenance is mandatory.** Every imported record writes a `security_source_records` row holding the SHA-256 of its
  canonical payload. `(connector_id, record_type, payload_hash)` is unique, which makes re-import idempotent while a
  changed payload still adds history. A finding also gets one `security_finding_observations` row per connector run, so
  a scan summary reports what that run saw instead of inferring from `last_seen`.
- **File imports are bounded and previewable.** `import_scanner_file` accepts UTF-8 CSV/JSON within the upload
  byte cap, rejects oversized row/column counts and required-column gaps, resolves a connector by name (creating a
  disabled file connector when needed), and takes column mappings from connector config or the upload. Rows are written
  in per-row savepoints so one bad row does not discard the batch. A dry run performs the same writes inside a
  savepoint, reports the counts, and rolls the savepoint back. Only a complete, error-free snapshot closes absent
  `open`/`triaged` findings; analyst-owned statuses and asset folder assignments are never changed by a re-import.
- **CVE metadata is imported, not inferred.** `import_cve_file` accepts a bare CVE array or an envelope with
  `vulnerabilities`/`cves`/`records` plus optional `patches`/`advisories`. A CVE row may embed metadata or reference
  patch/advisory ids; referenced records are upserted and linked through the join tables. A reference with no metadata
  creates an empty-vendor stub that a later snapshot enriches in place, and a later patch/advisory array can be
  imported on its own. Re-import is idempotent by payload hash; an older CVE payload still records provenance but does
  not overwrite metadata carrying a newer `modified_at`. CVE `complete_snapshot` never closes findings because a CVE
  feed does not describe which assets were scanned.
- **Narrative security documents are classified, not duplicated.** `documents.security_kind` is `advisory`,
  `playbook` or `runbook` (empty means a general document). Advisory, playbook and runbook files stay on the existing
  upload, chunking, encryption, revision and ACL path; classification never changes who may read a document. Security
  retrieval applies the readable-document predicate first, then the scope filter, and skips out-of-scope chunks before
  decryption or scoring. A replacement inherits the current revision's kind and cannot silently switch classes.
  `SecurityAdvisory.document_id` links an advisory record to a current advisory-scoped document through
  `app.services.security_documents`; the helper rejects non-advisory or superseded documents and a document already
  linked to another advisory.
- **Encryption follows the existing pattern, not a new column type.** Sensitive columns are plain `Text` columns named
  `*_encrypted`, read and written through model properties that call `encrypt_text` and `decrypt_text(..., strict=True)`
  with a row binding (for example the finding id). Encrypted: raw payloads, finding description and evidence, finding
  comments, feedback comments, answer traces, remediation recommendations. Not encrypted: fields used for filtering or
  sorting (`status`, `severity`, `last_seen`, `asset_id`, `vulnerability_id`). Each new column gets its own domain constant, defined next to the existing
  ones, so ciphertext cannot be moved between columns or rows.
- **Constraints and indexes are explicit.** SQLite does not add them to an existing database from ORM metadata, so the
  migration creates every unique constraint and every index on a foreign key or filter column, using the names
  SQLAlchemy generates for `index=True` (the approach migration `017_audit_and_token_indexes` established).
- Migration `018_security_domain` (016 and 017 are taken) is idempotent and tested from an empty database and from the
  pre-018 schema.
- Retention: raw payloads are nulled after 90 days (hash and provenance row stay), answer traces after 30 days,
  feedback and finding comments after 90 days; all configurable. Audit events stay and never contain content.
- Deleting an asset cascades to its identifiers, findings, events, scores and tasks; audit rows remain.

## Consequences

- More tables and more migration surface, and every new module must be placed in the layer map (ADR-005).
- Re-importing never duplicates data, and any fact can be traced to the file and run that produced it.
- Encrypted columns cannot be queried; anything the planner must filter on stays plaintext and is therefore
  protected by the SQLCipher layer only. Do not put secrets in a plaintext column.
- An unknown or missing row binding must fail closed; tests must cover moving ciphertext between findings.

## Action items

- [ ] Confirm the scanner format and CVE source assumptions
- [x] Models, domain constants and migration `018_security_domain`
- [x] Migration tests (empty, pre-018, idempotent) and an encrypted-column tamper test per table
- [x] Canonical scanner-row and CVE normalization/validation (`app.services.security_import`)
- [x] Scanner CSV/JSON importer with dry run, idempotent source records, per-run observations, full-snapshot closure and
  run history; audits `security_connector_created`, `security_import_started`, `security_import_completed` and
  `security_import_failed`
- [x] CVE/advisory JSON importer with bounded parsing, duplicate-key rejection, scanner-stub enrichment, patch/advisory
  metadata upsert and join-table linking, dry run, provenance and run history
- [x] Security document scope and authorized narrative retrieval (SA1-5): `documents.security_kind`, migration
  `019_security_document_scope`, upload/revision inheritance, and `SecurityAdvisory.document_id` linking
- [ ] Admin rollback by connector-run ID (plan section 13.4)
- [ ] Retention purge command and runbook entry
