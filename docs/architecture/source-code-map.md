# Source code map

This guide describes the responsibilities and boundaries in the application. Source files have a short module comment or docstring; function-level comments call out security, lifecycle, and data-flow decisions where the behavior is not obvious from the code.

## Backend

`backend/app/` is the FastAPI application. `main.py` composes routers, middleware, startup work, and the desktop static UI. `auth_api.py` owns sign-in, account setup, password changes, OIDC, and MCP-token HTTP routes; the other `*_api.py` modules adapt their domains to services. `admin.py` owns company account and group administration; `chat.py` owns shared conversations; `security.py` enforces sign-in and access checks; `config.py` validates deployment settings; `db.py`, `models.py`, and `migrations.py` own persistence; `ingestion.py`, `indexing.py`, `rag.py`, and `evidence.py` implement document ingestion and cited answers.

`backend/app/services/` holds interface-independent business rules. The modules cover accounts and login throttling, audit and caller identity, authorization and retrieval, document-change approvals, AI keys, agents and their tools, local folder grants and text edits (`local_folders.py`, `text_edits.py`), user files, provider status, and the security/firewall domains. HTTP routes and the MCP server call these services rather than reimplementing their policy.

`backend/app/desktop_server.py` is the frozen Windows app entry point. It binds Uvicorn to IPv4 loopback, uses the Electron-provided port, and serves the packaged UI from the same origin as the API.

## Frontend

`frontend/src/main.tsx` mounts the React app and applies the user’s theme. `App.tsx` owns the signed-in workspace shell and session restoration. `api.ts` centralizes same-origin API access and the request/response types. `components/` contains the sign-in, navigation, file library, assistant, chat, administration, settings, security, and firewall screens. `*Types.ts` files describe structured API payloads; `*.css` files provide the local design system and responsive layouts.

The UI does not decide file access. The backend returns only records the current user may read, and cited answer evidence comes from the API.

## Windows desktop packaging

`frontend/desktop/main.cjs` starts the local API child, waits for a private startup handshake, then opens a sandboxed Electron window. It stores the local session-signing key using Windows-backed Electron safe storage and places the database under the current user’s app data. `scripts/build_desktop.ps1` freezes the Python service and combines it with the frontend; `scripts/install_desktop.ps1` installs the output for the current Windows user and adds shortcuts. The packaging command writes generated output under `dist/desktop/`.

## Tests and evaluation

`backend/tests/` exercises externally visible API behavior, persistence, authorization, migrations, and security boundaries. Each test module has a short description of the behavior it covers. `evaluation/` contains the frozen security benchmark, its fixture provider, and runtime checks; benchmark fixtures and the held-out split are data contracts and should not be casually edited.
