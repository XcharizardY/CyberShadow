# ADR-033: Offline-only assistant boundary

**Status:** Accepted (implemented)
**Date:** 2026-12-03
**Deciders:** Said

## Context

The assistant originally offered Company-only public web search and bounded page reading (ADR-014 and ADR-030). Those tools added outbound DNS, TLS, redirect and content-parsing surfaces, and they required the product to explain when a question or document passage could leave the app. The product direction is now stricter: keep the assistant, but never use a website or a browser. Its tools may only use the app's own authorized data, exact calculation or a file a person approves.

## Decision

- Remove `search_web` and `read_url` from the assistant tool set. The remaining tools are `search_documents`, `calculate` and the approval-gated `create_file`.
- Remove `backend/app/services/web.py` and its tests. There is no web-search endpoint, page fetcher, DNS pinning, redirect policy or public-content sanitizer to configure or audit.
- Remove `CYBERSHADOW_WEB_*` settings, the `web_access_enabled` status field and every web-access label or notice in the interface.
- The assistant must not open a browser, navigate to a public page, fetch a URL, submit a form or use browser credentials, cookies or downloads. This is a product boundary, not a per-user toggle.
- The desktop app owns the UI. The bundled React assets are served only to the Electron shell over its loopback service and are not a separately operated website; a backend started on its own exposes API routes only. Company mode keeps the UI in the installed app and connects to the Company API.
- Network traffic remains limited to the configured model provider and the configured Company API. Host and network egress controls remain independent defenses.

## Consequences

- The assistant can no longer answer from public pages or current web results. Users must supply any external text as a document if they want it searched.
- The product has no web configuration to misconfigure and no public-fetch SSRF or untrusted-web-content path to defend.
- Company and Personal workspaces behave the same way for assistant tools; workspace type still controls accounts, sharing and the Company API connection.
- Documentation, status output and UI copy must not promise web access.

## Action items

- [x] Remove `search_web` and `read_url` tool definitions, execution and provenance handling
- [x] Delete `backend/app/services/web.py` and `backend/tests/test_web_read.py`
- [x] Remove web settings, status field, UI labels and assistant tests
- [x] Update README, product, privacy, security, threat-model, architecture and roadmap documents
- [x] Verify the remaining tool set, status output and frontend build
