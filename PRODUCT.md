# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

Personal users need offline answers from local files. Company employees need shared files, chat and an internet-enabled assistant on their LAN. Administrators manage users, folders, document lifecycle, security connectors and firewall telemetry. Both audiences are first-class: the knowledge workspace should stay calm and answer-first, while administrative and security screens should stay dense, precise and scan-friendly.

## Product Purpose

CyberShadow offers two installation-level workspace types. A Personal workspace runs offline and lets its user work with local files. A Company workspace serves accounts on a company LAN with shared files and chat, plus an agent that can search and read the public web. Retrieval is filtered by role and folder permissions before answer construction, answers carry chunk-derived citations, and security-relevant activity is recorded.

## Positioning

Personal workspaces keep AI access to local files and do not use internet tools. Company workspaces keep the application and local model on the LAN by default. When web access is enabled, the agent sends the current user message (up to 500 characters) to the configured search service and reads public pages through bounded server-side requests. Company network egress is governed by the host or network firewall. A shared permission boundary serves browser, HTTP API and MCP clients.

## Operating Context

Used on a desktop browser at work, and on a phone or narrow window for quick checks. The application runs on the operator's own machine or internal network, usually with local models and no external CDN, so fonts, icons and scripts must remain self-contained. Administrators import documents and security data, review connector and indexing health, and inspect global firewall telemetry. The interface is operated repeatedly rather than visited once: scanability, predictable navigation, keyboard access and readable data tables matter more than spectacle.

## Capabilities and Constraints

- Tabs: Ask, Chat, Assistant, Documents, Security, Firewall (administrators), Settings, Admin.
- Workspace type is chosen once per installation as Personal or Company. New configurations select Personal. Legacy configurations infer Personal from LOCAL mode and Company from ON_PREMISES/CLOUD until the workspace type is set explicitly. It is distinct from runtime deployment mode and user roles.
- Authentication uses an HttpOnly session cookie; the UI and API must share a site.
- Retrieval and every read are authorized server-side before data reaches the interface; the client never decides access.
- Security and firewall imports are administrator-only; firewall telemetry is global and administrator-only in this slice.
- Light and dark themes are both required and persisted per browser.
- No third-party scripts, hosted font stylesheets or CDN dependencies; system font stacks and local assets only.
- The interface must remain usable offline and respect reduced-motion preferences.
- Uploads, table pages and query results are bounded by the server; the interface must present those limits honestly.
- Company web search may disclose the current message to the configured search service. The interface must say this before use, and the application must not attach retrieved company-file content to search requests.

## Brand Commitments

- Product name: CyberShadow.
- Primary color: `#7F0002`. It is the sole identity, primary-action and data-mark color; the user has made it binding for this rework.
- The user has opened the neutral palette and typographic voice for the remake. The earlier warm-stone / deep-ink direction is no longer binding; the replacement world is chosen in the direction round.
- The existing CyberShadow mark and name remain.

## Evidence on Hand

- Real application source and working workflows in `backend/` and `frontend/`.
- Real API behavior and seeded demonstration data in the test suite and local database.
- No testimonials, customer logos, commercial benchmarks, pricing or deployment claims exist; future work must not invent them.

## Product Principles

1. Evidence before assertion: every answer exposes the sources that support it.
2. Authorization is invisible until it matters: scoped results feel normal, and excluded material is never teased.
3. Calm for readers, precision for operators: the same system changes density by task, not by fashion.
4. Local-first is a product feature, not an implementation detail.
5. Every state is designed: empty, loading, error, denied, partial and overlong content are part of the interface.

## Accessibility & Inclusion

Keyboard navigation, visible focus, semantic landmarks, reduced-motion support, and contrast that meets WCAG AA for body and control text in both themes.
