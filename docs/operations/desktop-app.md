# Windows desktop app

The Windows desktop build bundles the React interface in Electron. A Personal workspace starts a local FastAPI service on a randomly selected `127.0.0.1` port and stores its database under `%APPDATA%\CyberShadow`. A Company workspace keeps the interface in the installed app and connects to a central HTTPS API; all Company accounts, files, and chat live on that server. The Company server does not host an app website.

## Build prerequisites

- Windows 10 or later, Node.js, and npm.
- A Python environment with the runtime dependencies from `backend/requirements.lock` and the pinned build tools from `backend/requirements-desktop.txt`. Set `CYBERSHADOW_PYTHON` to that interpreter if it is not the default `python`.
- Build the frontend dependencies with `npm ci` from `frontend/`.

## Build and install

From `frontend/`, run `npm run desktop:package`. This first downloads the official Electron runtime, then builds the frontend, freezes the API service, and writes an unpacked Windows app under `dist/desktop/CyberShadow-win32-x64/`. Run `scripts/install_desktop.ps1` from the repository root to install it in the current Windows user’s Programs folder and add Start menu and desktop shortcuts. The install script is not an installer wizard and does not require administrator privileges.

For local development, `npm run desktop:dev` starts Electron and the Python service from the checkout. The local API dependencies must already be installed and the command uses `CYBERSHADOW_PYTHON` or `python`.

On a new installation, choose **Use Personal workspace on this computer** to create a local Personal account, or enter the HTTPS address your company administrator shared. In an existing installation, choose **Workspace → Connect to a Company server…**. The app shows the Connect, Sign in, and Ready steps and checks that the server identifies as a Company workspace before saving its address. If the check fails, the address remains available to correct and retry. Each employee signs in with a username and password created by the Company administrator; account recovery also goes through the administrator. Public Company self-sign-up is disabled by default. After successful sign-in, the app opens the workspace. Choose **Workspace → Use local workspace on this computer** to return to that installation's Personal data.

For a shared server, follow [Shared Company workspace](company-server.md). The app itself does not expose a LAN port, and it never opens an external browser. Company sign-in uses a secure HttpOnly cookie between the desktop app and the HTTPS API, with a fixed app-origin allowlist and origin checks on cookie-authenticated writes. The Company server does not enable interactive web docs or serve the React interface; the installed app renders its own bundled interface.

## Personal local folders

In a **Personal** workspace the desktop app enables the assistant's local-folder feature (`CYBERSHADOW_AGENT_LOCAL_FOLDERS_ENABLED=1` for the bundled local service only). The Assistant panel shows **Local folders** with **Add folder**, which opens the native Windows folder picker — the assistant never receives an arbitrary absolute path. Grants are limited to 10 per account and can be revoked with a two-step confirmation. The assistant can list, search and read allow-listed text files inside a grant and can propose edits, but every edit shows its complete unified diff and is written only after **Apply edit**. Grants are refused for drive, Windows, Program Files, ProgramData, AppData (except temp), profile and network roots, links/junctions, hard-linked files, binary/non-UTF-8 files, secrets and build directories. The feature flag is refused at startup in a Company workspace, and the Company UI never shows the grants panel.

## Limits

Electron disables renderer Node.js access, enables context isolation and sandboxing, denies new windows, and blocks navigation away from the app origin. The backend binds to loopback only. Windows cannot reliably prevent a user with access to the desktop from taking an operating-system screenshot; temporary account file restrictions remain enforced by the application’s backend and should not be described as screenshot-proof.
