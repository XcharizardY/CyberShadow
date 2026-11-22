# ADR-003: Transactional, permission-checked document replacement

**Status:** Accepted (implemented in `ingestion.py` / `indexing.py`)
**Date:** 2026-09-30
**Deciders:** Said

## Context

Uploading a file with the same source and filename replaced the earlier revision. Three defects followed:

1. Any manager could replace, and thereby delete, a document they were not allowed to read, wipe its deny rules, and choose the new roles.
2. The old revision was deleted before embedding ran. If embedding failed, the job's `finally: commit()` persisted the deletion and an empty document.
3. Re-uploading identical bytes with narrower roles was a silent no-op reported as COMPLETED. New documents defaulted to all roles.

## Options

| Option | Fixes 1 | Fixes 2 | Fixes 3 | Cost |
|---|---|---|---|---|
| A: Status quo | no | no | no | none |
| B: Permission check + embed-before-mutate + single transaction (chosen) | yes | yes | yes | small |
| C: Full versioned documents (`is_current`, history) | yes | yes | yes | larger; belongs with Phase 4/20 |

## Decision

Option B now; C remains the direction for 0.7.

- A non-admin may replace only documents they can read and may not change an existing document's roles.
- Parsing and embedding happen before any database change; the swap is one transaction with rollback on any error, and `run_upload_job` rolls back before recording FAILED.
- Replacement copies the prior revision's ACL rows; roles are inherited unless an admin sets them.
- New documents default to `admin` only. Identical bytes with different roles apply the new roles.

## Consequences

- The 403 for "cannot replace" reveals that a document of that name exists in that source. Accepted for manager-level users; revisit if the manager role is ever granted to less-trusted staff.
- Uploads with no `roles` field now produce admin-only documents. A UI that relied on the old default must send roles explicitly.
- Background jobs remain in-process and are not restart-safe (Phase 7).

## Action items
- [x] Implement and test (`test_authorization_and_ingestion.py`)
- [ ] Versioned documents with history (0.7)
- [ ] Durable job queue (Phase 7)
