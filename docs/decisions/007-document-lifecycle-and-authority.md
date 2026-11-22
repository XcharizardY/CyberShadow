# ADR-007: Superseded documents stop competing in retrieval

**Status:** Accepted (implemented; migration `004_document_lifecycle`)
**Date:** 2026-10-10
**Deciders:** Said

## Context

When a policy is replaced, the old version stays in the corpus. Both versions are authorized and both are relevant, so retrieval ranked the superseded one first in 3 of 4 conflict questions in `company_v3` (`stale_source_preferred_rate` 0.75), and the model answered from it ("two days a week" instead of three, "$75" instead of "$25", "60 days" instead of "30"). Authorization cannot fix this: the stale document is *allowed*, just not *authoritative*.

## Options

### A: Rely on the model to prefer newer dates
Rejected. The 3B model cannot be trusted to compare effective dates, and the answer would depend on which chunk ranks first.

### B: Demote superseded documents with a score penalty
A superseded document could still win when it is the only match, and the answer would then present a retired policy as current without saying so.

### C: Exclude superseded documents by default, allow explicit history (chosen)
Authority is data, not ranking: each document is `current` or `superseded` (plus an optional `effective_at`), and retrieval skips superseded documents unless the caller asks for history.

## Decision

Option C.

- `documents.lifecycle` (`current` | `superseded`, default `current`) and `effective_at`; existing rows stay `current`.
- `retrieve(..., include_superseded=False)` filters by lifecycle *in addition to* authorization. Lifecycle never widens access: a superseded admin-only document stays hidden from an employee even in history mode.
- `POST /api/v1/documents/{id}/lifecycle` is admin-only and audited as `document_lifecycle`. Superseded documents stay readable by their owners; they just stop competing.
- History mode was initially available to callers of the service layer only. ADR-021 adds the prompt/UI label, the authorization-filtered history endpoint and the opt-in `include_superseded` HTTP/UI path.
- The benchmark reads `status: superseded` from the manifest and applies the same rule (`include_superseded` per question), because the benchmark reimplements retrieval and would otherwise keep scoring documents production no longer retrieves.

## Result

Conflict answer accuracy 0.00 -> 0.75; `stale_source_preferred_rate` 0.75 -> 0.00; `recall_at_1` 0.80 -> 0.90; MRR 0.92 -> 0.97; overall answer accuracy 0.56 -> 0.65 (24 -> 28 of 43).

## Consequences

- Marking a document superseded is normally an explicit admin decision or the result of a replacement upload (ADR-021); nothing infers it from effective dates.
- Uploads can link a replacement with `supersedes_document_id`, and `effective_at` is stored but does not affect ranking.
- `conflict-core-days` still fails: a different document outranks the current policy for that question. That is a ranking problem, not an authority problem.

## Action items
- [x] Migration, retrieval filter, admin endpoint, audit, UI control
- [x] Benchmark mirrors the rule; tests pin the default and the explicit-history path
- [x] Label superseded documents in prompts/UI, then expose history over HTTP (ADR-021)
- [x] Set lifecycle at upload time (`supersedes`) (ADR-021)
