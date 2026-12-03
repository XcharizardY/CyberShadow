# ADR-032: Shared Company server with desktop clients

**Status:** Accepted
**Date:** 2026-11-27
**Deciders:** Said

## Context

The desktop app currently starts a local API and a separate SQLite database for each Windows profile. That is suitable for Personal use, but employees on other computers cannot share Company accounts, documents, or chats. The product should stay a desktop app while a Company workspace is reachable over the internet.

## Decision

- Keep Personal workspaces local to the desktop installation.
- Run one central Company server with HTTPS, a persistent encrypted database, and the Company API. The server also serves the React assets that the Electron client displays, keeping the UI and API on the same origin.
- Add a desktop connection screen that accepts only an HTTPS server origin, except loopback HTTP for local testing. The app checks that the server reports `COMPANY` before storing the address.
- Store the selected server origin in the user's CyberShadow profile. The Electron window loads only that origin with Node integration disabled, context isolation enabled, a sandbox, and cross-origin navigation denied.
- Publish only Caddy's ports 80 and 443. Keep the API and Ollama service inside the Compose network.
- Make Company employee account creation invitation-only. Administrators set the username and groups in the desktop app, then privately share a one-time code; employees choose their password in the app. Codes expire after seven days and admins can revoke unused codes. SSO remains an operator-configured option.
- Preserve the local Personal database and provide a menu action to switch back to it.

## Consequences

- Employees need the CyberShadow desktop app, the HTTPS Company server address, and a valid invitation code from an administrator.
- Company documents, authentication, and AI inference are processed by the central server. The server owner is responsible for host security, backups, and keeping encryption secrets recoverable.
- The first implementation uses one API process and SQLite/WAL on persistent storage; it is a small-team deployment and not highly available.
- The Company server serves the React assets required by the desktop shell; there is no separately operated browser-client product in this setup.
- A user who changes the Company server address intentionally changes the account/data source for that desktop app; the previous Personal data stays on that computer.

## Verification

- Validate URL parsing and the allowed HTTPS/loopback boundary with desktop unit tests.
- Verify that public sign-up stays disabled and invitation redemption is one-use with backend API tests.
- Build the frontend and inspect the native desktop connection screen.
- Validate the Company Compose configuration and perform an end-to-end deployment only on a server with the required DNS and secret values.

**Update 2026-12-03:** the desktop shell serves its bundled interface from the `cybershadow://app` protocol and calls the Company API; the Company server does not host the React assets. The server exposes API routes only.
