# Desktop and Company server operations

CyberShadow is a Windows desktop app with two workspace options. **Personal** runs its API and database on the current computer. **Company** connects the desktop app to a central HTTPS server so authorized employees can use the same accounts, files, and chat from their own computers.

- To host a shared Company workspace, follow [Shared Company workspace](company-server.md).
- To build or install the Windows client, follow [Windows desktop app](desktop-app.md).

## Personal data and local models

The Personal database and protected signing secret are under the current Windows user's `%APPDATA%\CyberShadow` directory. Keep separate managed Windows accounts for separate users, enable BitLocker, and keep verified backups outside the device.

Install Ollama separately for a local Personal workspace and explicitly provision the configured models, for example `ollama pull nomic-embed-text` and `ollama pull llama3.2:3b`. CyberShadow does not download models or fall back to a hosted provider.

## Data recovery

The database backup utility is `scripts/database/backup.py`. It operates on the database selected by `CYBERSHADOW_DATABASE_URL`; stop the API before restoring, and make sure the utility targets the intended database. A restore validates the database and creates a snapshot of the current file before replacing it. Test backup and restore on a separate copy. Keep configured content-encryption and SQLCipher keys separately from backups.

Relative SQLite paths are resolved from the repository root, not from the shell's current directory, so starting the API from `backend/` cannot create a second database there. Ordinary startup refuses a missing database file instead of creating an empty one. For a deliberately new workspace, run `python -m app.init_db` from the backend environment (or set `CYBERSHADOW_INITIALIZE_DATABASE=1` for that one provisioning start). The Windows desktop shell sets the one-time flag only when its explicit local-workspace action finds no database yet.

The root Docker Compose service is for local API development and diagnostics. The Company server deployment is maintained separately under `deploy/company/`. Do not put a live SQLite database in OneDrive, Dropbox, or another synced folder.

## Personal local folders

Personal local folder access is off by default outside the desktop app. The Windows desktop shell enables it for the bundled Personal service; for a manually configured Personal workspace set:

- `CYBERSHADOW_AGENT_LOCAL_FOLDERS_ENABLED=1` (rejected at startup when `CYBERSHADOW_WORKSPACE_TYPE=COMPANY` or in a Company-inferred deployment)
- `CYBERSHADOW_AGENT_LOCAL_FOLDERS_MAX_GRANTS=10` (1-50, default 10)
- `CYBERSHADOW_AGENT_LOCAL_FOLDERS_MAX_FILE_BYTES=500000` (1 KB-10 MB, default 500 KB)

Grants are per user and stored encrypted in `local_folder_grants` (migration `030_local_folder_grants`); approved edit nonces are stored in `approval_nonces`. Revoking a grant stops assistant access immediately; it does not delete or modify the folder. Back up the database with `CYBERSHADOW_STORAGE_ENCRYPTION_SECRET` as usual — grants become unreadable if that key changes. Company servers must leave the local-folder flag unset; the Company workspace never exposes filesystem tools.

## Verification

Run `python -m evaluation.runtime_check` from the backend environment to check migrations and provider configuration. HTTP integration tests use FastAPI's `TestClient`, which can hang on Windows while AnyIO opens its socket pair. Run the backend suite in Linux with Docker Desktop running:

```powershell
.\scripts\test_linux.ps1
```

The runner builds a cached Python 3.13 test image from `backend/requirements-dev.lock`, mounts the checkout read-only, disables network access, runs as an unprivileged user and gives pytest a container-local temporary directory. It never reads the local `.env` or database. Pass specific test paths or pytest options after the script name; on Linux or macOS use `bash scripts/test_linux.sh`. See the [privacy](../security/privacy.md), [company library security](../company-library-security.md), and [Company server](company-server.md) guides for data handling and deployment details.
