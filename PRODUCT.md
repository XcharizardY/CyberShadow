# Product

<!-- impeccable:product-schema 1 -->

## Platform

Windows desktop app

## Users

Personal users need offline answers from local files. Company owners need employee accounts, shared files, and chat that their team can use from other computers. Administrators manage users, folders, document lifecycle, security connectors, and firewall telemetry.

## Product Purpose

CyberShadow is a Windows desktop app with Personal and Company workspaces. A Personal workspace runs on one computer and can work offline. A Company workspace connects to a central HTTPS server so authorized employees can share accounts, files, and chat across computers. Retrieval is filtered by role and folder permissions before answer construction, answers carry chunk-derived citations, and security-relevant activity is recorded.

## Positioning

Personal workspaces keep AI access to local files and do not use internet tools. In a Company workspace, the server stores and processes shared data and runs the configured AI service. Neither workspace searches the public web or reads web pages; the assistant's tools are limited to authorized files, exact calculation and files a person approves. A shared permission boundary protects the desktop UI, API, and MCP clients.

## Operating Context

Used as a Windows desktop app. Personal data stays on the current computer; Company data stays on the configured server. The app uses local UI assets and does not require a third-party CDN. Administrators import documents and security data, review connector and indexing health, and inspect global firewall telemetry. The interface is operated repeatedly: scanability, predictable navigation, keyboard access and readable data tables matter more than spectacle.

## Capabilities and Constraints

- Tabs: Ask, Chat, Assistant, Documents, Security, Firewall (administrators), Settings, Admin.
- Workspace type is selected as Personal or Company. A Company desktop app connects to a central Company server; workspace type is distinct from runtime deployment mode and user roles.
- Authentication uses an HttpOnly session cookie on the selected local or HTTPS origin.
- Retrieval and every read are authorized server-side before data reaches the interface; the client never decides access.
- Security and firewall imports are administrator-only; firewall telemetry is global and administrator-only in this slice.
- Light and dark themes are both required and persisted for the local user.
- No third-party scripts, hosted font stylesheets or CDN dependencies; system font stacks and local assets only.
- The interface must remain usable offline and respect reduced-motion preferences.
- Uploads, table pages and query results are bounded by the server; the interface must present those limits honestly.
- The assistant has no web-search or page-reading tools. It must never open a browser, fetch a public page or send company content to a search service.
- In Personal workspaces with local folder access enabled, the assistant can touch only folders explicitly granted through the native folder picker; it cannot run shell commands or create, delete or rename files, and Company workspaces have no local filesystem tools. Local edits always show a complete diff and require one-time approval.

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
