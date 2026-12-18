# Shared Company workspace

CyberShadow's Personal workspace keeps its database on one computer. To let employees use the same Company files and accounts from their own Windows computers, run one central Company server and connect each CyberShadow desktop app to it. The desktop app still provides the interface; the shared server owns the Company database, authentication, documents, and AI service. The app never opens a website or an external browser, and the assistant has no web-search or page-reading tools.

## What you need

- A Linux server that can stay online, with Docker Engine and the Docker Compose plugin.
- A DNS name that points to that server. For a server behind a home or office router, forward inbound TCP ports 80 and 443 to it.
- Enough memory and free disk space for the model and company files. The first model downloads are several gigabytes.
- A Windows desktop app build to install on each employee's computer.

Only Caddy publishes ports to the internet. It obtains and renews the HTTPS certificate for the configured DNS name; the API and Ollama ports remain inside the Compose network. Do not publish port 8000 or 11434. The API trusts forwarded client addresses only from Caddy's fixed container address so the login throttle and request limits can distinguish employees. If the `172.31.255.0/24` subnet conflicts with an existing Docker or host network, change the subnet and both fixed addresses together in the Compose file.

## Configure the server

1. Copy `deploy/company/.env.company.example` to `deploy/company/.env.company` and set `CYBERSHADOW_DOMAIN` to your DNS name.
2. Generate four different random secrets, each at least 32 characters, for `CYBERSHADOW_JWT_SECRET`, `CYBERSHADOW_AGENT_APPROVAL_SECRET`, `CYBERSHADOW_STORAGE_ENCRYPTION_SECRET`, and `CYBERSHADOW_SQLITE_ENCRYPTION_SECRET`. For example, run `openssl rand -base64 48` four times on the server. Keep these secrets in a protected password manager and in a separate recovery backup. The two encryption secrets are required to read the database and encrypted document data after a restore.
3. Set a unique first administrator password in `CYBERSHADOW_BOOTSTRAP_ADMIN_PASSWORD`. Company employees join by invitation; there is no public self-registration setting.
4. Build the images and deliberately initialize the database once, then start the services from the repository root:

   ```sh
   docker compose --env-file deploy/company/.env.company -f deploy/company/docker-compose.yml build
   docker compose --env-file deploy/company/.env.company -f deploy/company/docker-compose.yml run --rm --no-deps api python -m app.init_db
   docker compose --env-file deploy/company/.env.company -f deploy/company/docker-compose.yml up -d
   ```

   Normal API startup refuses a missing database, so a wrong volume or environment cannot silently create an empty Company store. Keep one API process per Company deployment: the request gate and per-client limits are process-wide, and Uvicorn is capped at 64 concurrent connections. Running multiple API workers would multiply both limits.

5. Download the models inside the private Ollama service:

   ```sh
   docker compose --env-file deploy/company/.env.company -f deploy/company/docker-compose.yml exec ollama ollama pull llama3.2:3b
   docker compose --env-file deploy/company/.env.company -f deploy/company/docker-compose.yml exec ollama ollama pull nomic-embed-text
   ```

6. Confirm that `https://<your DNS name>/health` responds with status `ok`, then sign in to the Company workspace through the CyberShadow desktop app using the bootstrap administrator account. In **Admin → People and groups**, create employee invitations, copy each one-time code, and share it privately. Employees enter the code in the desktop app and choose their own password. Codes expire after seven days. The server address does not host the app interface; its root returns 404, and interactive API docs are disabled.

The bootstrap administrator is created only when the database has no users. After setup, changing the environment password does not reset an existing account. Use the in-app password controls for later changes.

## Connect each desktop app

Install CyberShadow on each Windows computer. In the app, select **Workspace → Connect to a Company server…**, enter the server's `https://` address, then sign in with the account created by the administrator. CyberShadow checks that the destination reports a Company workspace before it saves the address. The installed app displays the interface and sends requests to the server API; it does not open a Company website. Later launches reconnect to that Company server. **Workspace → Use Personal workspace on this computer** returns that installation to its own local Personal data.

Company accounts and files are shared through the server. Personal accounts and files remain on the individual computer. The Company desktop app requires an internet connection to reach the server.

## Backups and recovery

The `company-data` Docker volume contains the encrypted database and uploaded file storage; the `model-data` volume contains downloaded model files. Create a verified database backup with `docker compose --env-file deploy/company/.env.company -f deploy/company/docker-compose.yml exec api python /app/scripts/database/backup.py backup`. Keep copies of all four secrets separately. A database backup without the matching SQLCipher and storage keys cannot be restored for use. Test recovery on a separate copy before relying on a backup.

## Account access

Company employee sign-up is invitation-only so someone who discovers the server address cannot create an account. Administrators create invitations in the desktop app; codes are one-time, expire after seven days, and can be revoked before use. Employees choose their password in the app after entering the code. The current desktop client uses username and password sign-in; external SSO is not wired into the desktop connection flow yet.

## Limits

This Compose setup runs a single API process with an encrypted SQLite database and WAL on a persistent Docker volume. It is intended for a small team, not a high-availability or multi-server deployment. Keep the host patched, restrict server administration, monitor free disk space, and rehearse restores. Internet reachability depends on DNS, the server firewall, and any router or hosting-provider network rules.
