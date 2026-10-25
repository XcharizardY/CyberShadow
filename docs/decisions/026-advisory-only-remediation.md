# ADR-026: Advisory-only remediation with human approval

**Status:** Proposed
**Date:** 2026-11-07
**Deciders:** Said
**Builds on:** ADR-008 (prompt-injection layering), the assistant approval token in `docs/security/security.md`
**Plan:** `docs/planning/security-assistant-implementation-plan.md` section 12

## Context

A wrong patch ID or target is operationally dangerous, and advisory and scanner text is untrusted input that can carry
instructions. The assistant already has one writing surface, `create_file`, which cannot execute on model authority.

## Options

### A: Let the model apply or schedule remediations
Out of scope and unsafe.

### B: Draft recommendations from cited records and let a human approve exports (chosen)
Matches the existing gate and keeps the model out of the write path.

## Decision

- A recommendation has structured fields (action, target, patch id, prerequisites, validation, rollback, confidence,
  citations). The structured fields come from source records; the model may only draft wording.
- A recommendation must cite a patch or advisory record or an approved internal playbook. With no patch imported it says
  "no patch in imported data" and proposes containment only when an approved playbook supports it.
- Nothing is executed and no ticket is created without human approval. The only write is an export (CSV or JSON), shown
  in full before approval.
- Approval reuses the existing HMAC pattern with a new action type, `export_remediation`. The token binds the user, the
  finding, the hash of the exact recommendation and an expiry, is compared in constant time, and is revalidated by the
  server. Outside LOCAL mode it is signed with the approval secret that must differ from the JWT secret.
- Proposal, approval, export and dismissal are audited by id and outcome, never by content.
- Imported text never triggers a tool call. Answer validation withholds any answer containing a CVE, asset, patch,
  version or date that is absent from the evidence packet.

## Consequences

- Safe by construction, at the cost of analyst effort per export. Approval fatigue remains the residual risk.
- A ticketing integration can later sit behind the same approval boundary without changing the model's authority.

## Action items

- [ ] Recommendation schema and generator with citation requirement
- [ ] Approval token for `export_remediation`, with replay, cross-user and tampered-recommendation tests
- [ ] Injection tests with a hostile advisory attempting to change a recommendation
