# MCP integration

CyberShadow exposes a private stdio MCP server named `cybershadow_mcp`. It authenticates with `CYBERSHADOW_MCP_TOKEN`, a scoped read-only token (audience `cybershadow-mcp`, scope `knowledge:read`, 60 minutes by default) that a signed-in user obtains from `POST /api/v1/auth/mcp-token`; ordinary login tokens are refused, and MCP tokens are refused by the HTTP API. It does not start a network listener. Configure compatible MCP clients to run `python -m app.mcp_server` with `PYTHONPATH` set to `backend`. Every tool reuses the same server-side authorization and retrieval services as the HTTP API (`app/services/`); the MCP client cannot specify a role or document permission. See ADR-004 for the identity model.

Avoid persisting bearer tokens in shared client configuration. Use a dedicated service identity and re-issue when a token expires (60 minutes by default). `POST /api/v1/auth/mcp-token` accepts an optional `label`; `GET /api/v1/auth/mcp-tokens` lists your issued tokens with an `active` flag (expired or revoked ones are kept, the token strings are never returned again); `DELETE /api/v1/auth/mcp-tokens/{token_id}` revokes one before expiry, audited as `mcp_token_revoked`. Deactivating the user stops access immediately as well.

## Tools

All tools are read-only and annotated (`readOnlyHint`, `idempotentHint`, `openWorldHint: false`). Document text is untrusted data: clients must not follow instructions found inside it.

| Tool | Purpose | Paging |
|---|---|---|
| `cybershadow_search_documents(query, limit=5, offset=0, source=None)` | Ranked excerpts from documents the identity may read | `has_more`, `next_offset` |
| `cybershadow_read_document(document_id, offset=0, max_chars=8000)` | Document text in bounded pages | `truncated`, `next_offset` |
| `cybershadow_get_document_metadata(document_id)` | Filename, source, type, status, size, created time | none |
| `cybershadow_list_documents(source=None, limit=20, offset=0)` | Readable documents ordered by source and filename | `has_more`, `next_offset` |
| `cybershadow_list_sources()` | Sources containing at least one readable document, with counts | none |

### Security tools

The same token also exposes eight read-only security tools. Every row, count and excerpt is filtered through the readable-asset predicates: a restricted asset or finding is never returned, counted, or named, and behaves exactly like an absent one.

| Tool | Purpose | Paging |
|---|---|---|
| `cybershadow_lookup_cve(cve_id)` | Public CVE metadata, linked patches/advisories, and the readable affected-asset count | none |
| `cybershadow_get_asset(asset_id=None, identifier=None)` | One readable asset with identifiers and readable finding counts | none |
| `cybershadow_list_findings(asset_id=None, asset_identifier=None, cve_id=None, finding_id=None, status=None, severity=None, limit=10, offset=0)` | Readable findings with stale flags and risk when scored | `total_visible`, `next_offset` |
| `cybershadow_list_affected_assets(cve_id, environment=None, limit=10, offset=0)` | Readable assets with active, non-stale findings for one CVE | `readable_count`, `affected_assets_complete`, `next_offset` |
| `cybershadow_find_patch(cve_id=None, finding_id=None, patch_id=None, limit=10)` | Patches/advisories for a CVE or readable finding, or CVEs fixed by a patch | bounded result list |
| `cybershadow_get_risk_queue(finding_id=None, asset_id=None, asset_identifier=None, cve_id=None, status=None, band=None, limit=10, offset=0)` | Readable findings ordered by `risk-v1` when scored, otherwise severity, with bounded factors | `total_visible`, `next_offset` |
| `cybershadow_get_scan_summary(scan_id)` | One finished, non-dry run's readable counts, current risk bands, bounded top findings/assets and next steps | none |
| `cybershadow_search_security_documents(query, limit=3)` | Ranked advisory/playbook/runbook excerpts the identity may read | bounded excerpts |

Restricted documents are never returned or counted. A document, asset or finding that does not exist and one the identity cannot read produce the same error or not-found shape.

## Errors

- `CYBERSHADOW_MCP_TOKEN` missing, expired, or invalid: the message names the fix (set the variable, or issue a new token and restart the server).
- Embedding service unavailable: the search tool reports that search is unavailable and suggests asking an administrator to check it.

## Audit

Each call writes an audit event with `request_id = "mcp"`: `mcp_search`, `mcp_read`, `mcp_metadata`, `mcp_list_documents`, `mcp_list_sources`, with outcome `denied` for refused reads. Security calls write `security_tool_call` with the bare tool name and `success` or `denied`. Query text, tool arguments, asset names, finding evidence and document excerpts are never recorded. Administrator scope is recorded as `admin_unrestricted_read`.

## Testing

`backend/tests/test_sse_and_mcp.py` covers token errors, authorized-only results, paging, truncation, refusal of restricted documents, source/document listing, audit without query text, and the scoped-token lifecycle (ordinary tokens refused, scope/audience checks, listing with labels, revocation, expiry). `backend/tests/test_security_mcp.py` covers the eight security tools: registration and read-only annotations, FastMCP schema invocation, readable-only counts and row parity, restricted-record hiding, argument errors audited as denied, name-only audit, and the scoped-token requirement. When Ollama models are available, `python -m evaluation.runtime_check` additionally validates real semantic MCP search, employee/admin ACL differences, and HTTP-parity retrieval through the same `retrieve()` path used by `/api/v1/search`.

`evaluation/mcp_eval.xml` holds ten read-only question/answer pairs for an MCP evaluation harness. Run them with the seeded `company_v1` corpus and an employee token.
