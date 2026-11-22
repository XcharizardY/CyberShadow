# Windows desktop app

The Windows desktop build wraps the existing React interface and FastAPI service in Electron. Electron opens a sandboxed window to a randomly selected `127.0.0.1` port; it does not publish an API port to the LAN. A one-time startup token ensures the window only opens after the child service responds. The app stores its database under `%APPDATA%\CyberShadow` and protects its local session-signing key with Windows-backed Electron safe storage.

## Build prerequisites

- Windows 10 or later, Node.js, and npm.
- A Python environment with the runtime dependencies from `backend/requirements.lock` and the pinned build tools from `backend/requirements-desktop.txt`. Set `CYBERSHADOW_PYTHON` to that interpreter if it is not the default `python`.
- Build the frontend dependencies with `npm ci` from `frontend/`.

## Build and install

From `frontend/`, run `npm run desktop:package`. This first downloads the official Electron runtime, then builds the frontend, freezes the API service, and writes an unpacked Windows app under `dist/desktop/CyberShadow-win32-x64/`. Run `scripts/install_desktop.ps1` from the repository root to install it in the current Windows user’s Programs folder and add Start menu and desktop shortcuts. The install script is not an installer wizard and does not require administrator privileges.

For local development, `npm run desktop:dev` starts Electron and the Python service from the checkout. The local API dependencies must already be installed and the command uses `CYBERSHADOW_PYTHON` or `python`.

The first run of a Personal app shows **Create your Personal account** while its database is empty. That creates the single owner account. Later sign-ins accept either the username or an administrator-provisioned email address. The current desktop build is Personal mode; Company workspaces continue to use the company deployment and its administrator-provisioned accounts.

## Limits

Electron disables renderer Node.js access, enables context isolation and sandboxing, denies new windows, and blocks navigation away from the app origin. The backend binds to loopback only. Windows cannot reliably prevent a user with access to the desktop from taking an operating-system screenshot; temporary account file restrictions remain enforced by the application’s backend and should not be described as screenshot-proof.
