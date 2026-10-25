# ADR-023: Asset authorization reuses folder ACLs

**Status:** Proposed
**Date:** 2026-11-07
**Deciders:** Said
**Builds on:** ADR-002 (canonical authorization and retrieval), ADR-017 (local company library and folder ACLs)
**Plan:** `docs/planning/security-assistant-implementation-plan.md` sections 6, 8.6 and 15.2

## Context

Findings and asset names are sensitive: a list of unpatched hosts is an attack map. The platform already has one
authorization engine for documents (folders, group and user grants, deny-wins, administrator bypass), computed before
retrieval. The security domain needs the same guarantee for assets, findings, counts, citations and tool output.

## Options

### A: A second, security-specific ACL model
Allows per-asset rules immediately, but two engines can disagree, and every future change has to be made twice.

### B: Assets belong to folders; reuse the folder ACL engine (chosen)
One engine, one set of tests. Per-asset exceptions can be added later if the pilot proves folders insufficient.

### C: Role-only access (a new `security_analyst` role)
Coarse, and cannot express "this team's servers only".

## Decision

- `security_assets.folder_id` is the authorization boundary. Findings inherit their asset's folder. An asset with
  `folder_id IS NULL` is administrator-only; null never means unrestricted.
- A new `app.services.security_authorization` (layer 4) computes the set of readable asset ids in bulk for each request,
  mirroring `readable_document_ids`. It never calls `can_read_folder` once per finding. Findings, vulnerabilities'
  affected-asset lists, scan summaries, risk queues, tool outputs and citations are all filtered through it.
- Authorization runs before querying, ranking, prompting or building citations, and is never cached across requests, so
  revoking access takes effect on the next call.
- An asset or finding the caller cannot read returns 404, indistinguishable from absent.
- Counts and lists are computed over readable assets only. Responses carry an explicit completeness flag (for example
  `affected_assets_complete=false`) when anything was filtered, and never a global total that leaks restricted records.
  Public vulnerability metadata may be shown even when no readable asset is affected.
- Triage and remediation approval require folder manager or administrator. Import and connector management are
  administrator-only. Anyone who can read an answer may give feedback on it.
- No `security_analyst` role in the MVP. Revisit at the Phase 2 gate with pilot evidence.
- MCP security tools use the same helper and return the same filtered results as the HTTP API.

## Consequences

- Reuses and extends tested code, but misconfigured folders still grant access; an administrator review step belongs in
  the runbook.
- A user may infer that restricted assets exist from context they already have. The design avoids confirming it; it
  cannot remove all inference.
- Per-asset exceptions are deferred; if needed they must be added inside the same helper, not beside it.

## Action items

- [x] `security_authorization` with bulk readable-asset computation and unit tests for deny, group, user and null-folder cases
- [x] Read-only security tools and the deterministic planner reuse the bulk readable predicates; a restricted asset name resolves to nothing, and tool audits record only name and outcome
- [x] Answer composer builds citations only from authorized evidence and withholds a draft naming a value absent from it (SA1-8)
- [x] Security read/ask endpoints and the eight MCP security wrappers reuse the same readable-asset predicates; unreadable assets/findings return the same 404 or not-found payload as absent ones (SA1-9)
- [x] Authorization tests exercise every SA1-9 endpoint and tool with administrator, folder-manager, employee and no-access callers
- [x] Restricted-asset canary tests cover answers, counts, citations, errors and MCP
- [x] Advisory document link/unlink is administrator-only and reuses the classification/current-revision checks (SA1-9)
- [x] Architecture map entry for the new modules
