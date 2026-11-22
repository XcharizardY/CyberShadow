# ADR-012: Browser sessions, revocation and upload resource limits

**Status:** Accepted (implemented)
**Date:** 2026-10-22
**Deciders:** Said

## Context

The prototype authenticated every request with a bearer token that the React app stored in `localStorage`. Any script on the origin, including a dependency compromise or a stored-XSS bug in rendered document text, could read the token and replay it for up to eight hours. There was no logout endpoint and no way to revoke a login token early. The request limiter and login throttle also keyed on `request.client.host`, so behind a reverse proxy every client shared one bucket and one attacker could lock out everyone. PDF and DOCX parsing trusted the upload's compressed size; a small zip could expand without bound. The prompt sanitizer returned a removal count that every caller discarded, leaving ADR-008's follow-up open: an administrator could not find a poisoned document from the audit log. Finally, agent approval tokens were signed with the JWT secret (or the BYOK encryption secret), so forging one key broke two unrelated boundaries.

## Options

### A: Keep bearer tokens, shorten their lifetime
Cheap, but does not remove the `localStorage` exposure, and shortening the session punishes honest users without stopping a same-origin script.

### B: HttpOnly cookie sessions, keep bearer for non-browser clients (chosen)
The browser receives an HttpOnly, SameSite=Lax cookie. Page scripts cannot read it; the JSON token in the login response remains for MCP, CLI and evaluation clients, which never run untrusted page script. Logout deletes the cookie and denylists the token's `jti`. `X-Forwarded-For` is read only when the socket peer is an explicitly trusted proxy. Uploads gain page/entry/uncompressed-size caps. Sanitizer removals become audit events. Agent approvals use a separate secret outside LOCAL mode.

### C: Cookie plus a CSRF token in a second cookie
Defence in depth, but adds a second value for JavaScript to read and a second place to get wrong. With `SameSite=Lax` and an explicit CORS origin allow-list, cross-site form/fetch requests do not carry the session cookie. Revisit if the UI and API must live on different sites.

## Decision

- **Session cookie.** `POST /api/v1/auth/login` sets `CYBERSHADOW_SESSION_COOKIE_NAME` (default `cybershadow_session`) with `HttpOnly`, `SameSite=Lax`, `Path=/`, `Max-Age=access_token_minutes` (default 60), and `Secure` outside LOCAL mode (override with `CYBERSHADOW_SESSION_COOKIE_SECURE`). `current_user` accepts an explicit `Authorization: Bearer` first, then the cookie.
- **Lifetime and renewal (update 2026-11-07).** Login tokens default to a rolling 60 minutes (`CYBERSHADOW_ACCESS_TOKEN_MINUTES`). A cookie-authenticated request past half-life reissues the cookie with the same identity and session version; the `sst` claim carries the original session start across renewals, and renewal stops after `CYBERSHADOW_ACCESS_TOKEN_ABSOLUTE_MINUTES` (default 240). Bearer clients are never issued a cookie. A renewed token gets a fresh `jti`; the previous token remains valid only until its own rolling expiry, so logout still revokes exactly the presented token.
- **Revocation.** Every login token carries `jti` and `iat`. `POST /api/v1/auth/logout` inserts the `jti` into `revoked_tokens` with the token's expiry, clears the cookie and audits `authentication_logout`. `current_user` rejects a denylisted `jti`; expired rows are pruned on the next revocation. Tokens minted before this change have no `jti`, remain valid until expiry and cannot be revoked early (documented).
- **Client address.** `services/client_ip.py` parses IPv4/IPv6, brackets and ports. `X-Forwarded-For` is ignored unless the socket peer is in `CYBERSHADOW_TRUSTED_PROXIES`; the header is walked right-to-left and the first untrusted hop wins, so a client-prepended address is discarded. The limiter and the login throttle share this resolver.
- **Upload limits.** PDFs are capped at `CYBERSHADOW_MAX_PDF_PAGES` and `CYBERSHADOW_MAX_EXTRACTED_CHARS`. DOCX archives are rejected before `python-docx` sees them when the zip central directory declares more than `CYBERSHADOW_MAX_DOCX_UNCOMPRESSED_BYTES` or `CYBERSHADOW_MAX_ARCHIVE_ENTRIES`. All extracted text is capped by `CYBERSHADOW_MAX_EXTRACTED_CHARS`. Extraction refusals are 413 and parse failures are 422; the web upload is asynchronous (202), so the same refusal becomes the indexing job's failure message for an administrator to see.
- **Sanitizer audit.** After evidence selection, `audit_quarantined()` runs the sanitizer over the exact window the model will see and writes one `content_quarantined` event per document, with target `document_id:filename:removed_count`. Agent search results use the same event. Removed sentences are never copied into the audit log.
- **Agent secret.** Approval tokens use `CYBERSHADOW_AGENT_APPROVAL_SECRET` via `Settings.agent_secret`. Outside LOCAL mode, validation refuses a missing, short or JWT-equal value whenever agent tools are enabled. LOCAL mode falls back with a startup warning so the zero-configuration demo still runs.
- **Response headers.** API responses add `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, a restrictive `Permissions-Policy`, and `Content-Security-Policy: default-src 'none'`. The frontend document carries a script CSP that allows only same-origin scripts.

## Result

- A token copied from browser storage no longer exists; the cookie is unreadable to JavaScript. Logout takes effect immediately for new tokens.
- An unused copied cookie now expires within the rolling hour instead of eight hours; an actively used one cannot be renewed past the four-hour absolute cap.
- A client behind a trusted proxy gets its own rate-limit and login-throttle bucket; an untrusted client cannot choose it.
- A DOCX that declares 5,000 bytes but inflates far beyond the configured cap is refused before parsing (test), as is a PDF over the page cap.
- Poisoned documents now leave a queryable audit event even when the model's answer looked normal.
- Rotating the JWT secret no longer invalidates outstanding approval tokens, and a forged login token cannot sign an approval.

## Consequences

- The UI and API must be same-site (for example both `localhost`, or both behind one reverse proxy). A cross-site API would need `SameSite=None; Secure` and a CSRF token.
- The denylist is a database lookup per authenticated request while the token is valid; it is a primary-key read and is pruned by expiry. A multi-worker deployment shares it through the same database, unlike the in-process limiter and job queue.
- `python-docx` still parses the archive after the declared-size check; a malicious zip that lies about its sizes fails its own CRC/read and becomes a 422.
- Upload limits bound resource use, not content safety. Malware scanning is still not implemented.
- The old `localStorage` token and agent-run keys are removed on sign-out; the agent run is now in-memory only and is lost on reload.

## Action items

- [x] HttpOnly cookie login, cookie-aware `current_user`, logout endpoint
- [x] `jti` + `revoked_tokens` denylist and migration `008_revoked_tokens`
- [x] Trusted-proxy `X-Forwarded-For` for rate limiting and login throttling
- [x] PDF/DOCX/text extraction limits and tests
- [x] `content_quarantined` audit event (closes ADR-008 follow-up)
- [x] Separate `CYBERSHADOW_AGENT_APPROVAL_SECRET` outside LOCAL mode
- [x] API security headers and frontend CSP
- [ ] Cross-site deployment mode (`SameSite=None` + CSRF token) if the UI and API must be split
- [ ] Redis-backed limits and durable job queue for more than one worker
- [ ] Malware scanning for uploaded archives
