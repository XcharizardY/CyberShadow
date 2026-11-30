# Desktop and Company server operations

CyberShadow is a Windows desktop app with two workspace options. **Personal** runs its API and database on the current computer. **Company** connects the desktop app to a central HTTPS server so authorized employees can use the same accounts, files, and chat from their own computers.

- To host a shared Company workspace, follow [Shared Company workspace](company-server.md).
- To build or install the Windows client, follow [Windows desktop app](desktop-app.md).

## Personal data and local models

The Personal database and protected signing secret are under the current Windows user's `%APPDATA%\CyberShadow` directory. Keep separate managed Windows accounts for separate users, enable BitLocker, and keep verified backups outside the device.

Install Ollama separately for a local Personal workspace and explicitly provision the configured models, for example `ollama pull nomic-embed-text` and `ollama pull llama3.2:3b`. CyberShadow does not download models or fall back to a hosted provider.

## Data recovery

The database backup utility is `scripts/database/backup.py`. It operates on the database selected by `CYBERSHADOW_DATABASE_URL`; stop the API before restoring, and make sure the utility targets the intended database. A restore validates the database and creates a snapshot of the current file before replacing it. Test backup and restore on a separate copy. Keep configured content-encryption and SQLCipher keys separately from backups.

The root Docker Compose service is for local API development and diagnostics. The Company server deployment is maintained separately under `deploy/company/`. Do not put a live SQLite database in OneDrive, Dropbox, or another synced folder.

## Verification

Run `python -m evaluation.runtime_check` from the backend environment to check migrations and provider configuration. See the [privacy](../security/privacy.md), [company library security](../company-library-security.md), and [Company server](company-server.md) guides for data handling and deployment details.
