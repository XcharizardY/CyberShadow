# ADR-004: MCP identity and tool contract

**Status:** Implemented
**Date:** 2026-09-30
**Deciders:** Said

## Context

The MCP server acts as one CyberShadow user, taken from `CYBERSHADOW_MCP_TOKEN`. It was an ordinary 8-hour user JWT, so it was not scoped to MCP, could not be revoked short of deactivating the user, and expired mid-session with an opaque error. Scoped MCP tokens (below) replaced it on 2026-10-16. The tools were unprefixed, unannotated, returned unbounded text, and were not audited.

## Decision

**Implemented now**
- Server `cybershadow_mcp` over stdio (private to the local client; no network listener).
- Tools `cybershadow_search_documents`, `cybershadow_read_document`, `cybershadow_get_document_metadata`, `cybershadow_list_documents`, `cybershadow_list_sources`. All read-only, annotated (`readOnlyHint`, `idempotentHint`, `openWorldHint: false`), with typed structured output.
- Search and list tools page with `offset` / `has_more` / `next_offset`. `cybershadow_read_document` returns bounded pages (`max_chars`, `truncated`, `next_offset`).
- Same `retrieve()` and `can_read_document()` as HTTP. Every call writes an audit event (never query text), including denied reads. Admin scope is audited.
- Nonexistent and forbidden documents produce the same message.
- Auth failures explain the fix: missing, expired, or invalid token.
- Scoped MCP tokens: a signed-in user calls `POST /api/v1/auth/mcp-token` (needs an ordinary login token, so an MCP token cannot mint another) and receives a token with `aud=cybershadow-mcp`, `scope=knowledge:read` and a 60-minute expiry (`CYBERSHADOW_MCP_TOKEN_MINUTES`). The MCP server accepts only that audience and scope and refuses ordinary login tokens; the HTTP API refuses any token carrying an audience. Issuing a token is audited (`mcp_token_issued`). The token carries no role: authorization still comes from the user's live role and ACLs.
- Tokens are recorded in `mcp_tokens` (id, optional label, created/expires/revoked times). `GET /api/v1/auth/mcp-tokens` lists a user's own tokens with an `active` flag; `DELETE /api/v1/auth/mcp-tokens/{token_id}` revokes one before expiry, and the MCP server refuses revoked or expired ids. Both operations are audited with the token id — never the token string — as the target.

**Proposed (not implemented)**
- Streamable HTTP with OAuth 2.1 only if a remote MCP deployment is needed; until then stdio.

## Consequences

- Clients get self-describing, bounded, auditable tools; downstream agents are told document text is untrusted.
- A leaked MCP token is read-only, short-lived and revocable, and carries no role; authorization still comes from the live user record and ACLs. Ordinary login tokens cannot be replayed against the MCP server, and MCP tokens cannot be replayed against the HTTP API.
- Search results carry `document_id`, so the model can chain search, read and metadata without guessing.

## Action items
- [x] Rework tools, add audit, error messages, tests
- [x] Draft 10 evaluation questions (`evaluation/mcp_eval.xml`)
- [x] Scoped MCP tokens and rejection of user tokens
- [x] Revocation before expiry (token id checked against a deny list) and per-token audit identity (`audit` target is the token id)
- [ ] Run the evaluation harness against a real client
