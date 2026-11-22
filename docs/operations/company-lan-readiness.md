# Company LAN readiness runbook

Use this runbook before a Company workspace receives real company information. It applies to the `company-network` Docker Compose profile. A green application health check does not prove that the host firewall, client trust, backups, or recovery process are correct; collect the evidence below on the actual pilot host and from a separate client device.

## 1. Set the deployment boundary

- Assign an IT owner for the host, network rules, DNS name, certificate distribution, secrets, backups, and incident response.
- Put the server on a managed, patched host with full-volume encryption enabled. Restrict Docker administration and access to Docker volumes to the small operations group.
- Use a company DNS name that resolves to the server only on the intended company network. Do not publish it in public DNS unless the organization explicitly intends public access.
- Keep the Company API on the Compose private network. Company devices should reach only the HTTPS UI on TCP 443. Do not expose TCP 8000, TCP 8443, TCP 5173, Docker's control socket, or database files to the LAN.
- Do not place the SQLite database or live Docker data directory in OneDrive, Dropbox, a network share, or another synchronizing folder.

## 2. Review secrets and encryption

Create separate random secrets (at least 32 characters) for:

| Setting | Purpose | Recovery impact if lost |
|---|---|---|
| `CYBERSHADOW_JWT_SECRET` | Signs login/session tokens | Existing sessions become invalid; users sign in again |
| `CYBERSHADOW_AGENT_APPROVAL_SECRET` | Signs proposed file-change approvals | Pending approval tokens become invalid |
| `CYBERSHADOW_STORAGE_ENCRYPTION_SECRET` | Encrypts document-derived content | Encrypted document content cannot be read |
| `CYBERSHADOW_SQLITE_ENCRYPTION_SECRET` | Encrypts the whole SQLite database and SQLCipher backups | Database and SQLCipher backups cannot be opened |

Store recovery copies in the approved secret manager with access controls and a documented break-glass procedure. Do not put secrets in this repository, the backup destination, chat, tickets, shell history, or screenshots. The database backup is not a substitute for backing up its keys. Verify that the storage and SQLCipher secrets differ from each other and from the JWT and approval secrets.

Before first startup, confirm the Company deployment has `CYBERSHADOW_MODE=ON_PREMISES` (or an explicitly approved `CLOUD` deployment), `CYBERSHADOW_WORKSPACE_TYPE=COMPANY`, both encryption flags enabled, HTTPS-only page reads, a unique JWT secret, and a unique bootstrap-admin password. Enable web tools only if the company has approved web-query egress. After the first successful startup, remove the bootstrap password from the deployment environment and restart or redeploy so it is no longer available to the process environment.

Do not rotate either encryption key by simply replacing its environment value: existing ciphertext depends on the original key. Plan and verify a data re-encryption/migration procedure before any encryption-key rotation. JWT and agent-approval secret rotation do not require data re-encryption, but invalidate sessions or pending approvals respectively.

## 3. Configure and verify firewalls

### Inbound

Configure the host firewall and the network firewall so that TCP 443 is reachable only from the approved company LAN/VPN ranges. Do not create an internet-facing port forward. Keep host access, remote administration, and Docker management on the separate approved management path. UDP 443 is published for HTTP/3 by Compose; if the organization does not need HTTP/3, remove that mapping and allow only TCP 443.

Confirm effective policy from another device, not from the server itself:

1. A managed device on the approved LAN can open `https://<CYBERSHADOW_HOSTNAME>`.
2. A device on an unapproved network cannot connect to TCP 443.
3. The same client cannot connect to the host on TCP 8000, 8443, or 5173.
4. Docker inspection shows no host-published port for `company_api`; only `company_tls` publishes the UI ports.

Docker Desktop port publishing can interact with Windows firewall behavior differently from native Linux Docker. Verify the effective rules with an external LAN client and your network firewall rather than assuming a Windows rule alone contains container traffic.

### Outbound

Company web search sends up to 500 characters from the user's current message to the configured search service. Page reading makes server-side HTTPS requests to public hosts. These requests leave the LAN; the app's private-address and redirect checks protect the fetcher from local-network destinations, but they are not a replacement for network egress policy.

Choose and record one policy:

- **Broad public browsing:** permit outbound HTTPS to the public internet from the Company API workload, subject to the company's DNS, threat-protection, and egress monitoring policies. This matches unrestricted public page reading when `CYBERSHADOW_WEB_ALLOWED_HOSTS` is unset.
- **Restricted browsing:** set `CYBERSHADOW_WEB_ALLOWED_HOSTS` to approved public hostnames and configure the network firewall/DNS controls to enforce the approved destinations, including the configured web-search provider. An application allowlist alone is not a complete host firewall policy.
- **No web access:** set `CYBERSHADOW_WEB_TOOL_ENABLED=0` and verify that search and page-reading tools are unavailable.

Ollama is hosted separately and is reached by the API at `host.docker.internal:11434`; permit only this required host path for model inference. If Google or another OIDC provider is enabled, separately approve and allow its HTTPS endpoints. Do not allow the API container to use arbitrary internal-network destinations as a shortcut for public browsing. Record the actual source, destination/service, port, owner, and reason for each outbound rule; use domain-aware controls where destination IPs are dynamic.

## 4. Start the Company profile and validate TLS

From the deployment directory, after reviewing `.env` and the firewall policy:

```powershell
docker compose --profile company-network config
docker compose --profile company-network up --build -d company_tls
docker compose --profile company-network ps
docker compose --profile company-network logs --tail 100 company_api company_tls
```

Review the rendered Compose config locally before sharing it; it can contain environment values. Do not paste its output into tickets or chat.

Copy the local root certificate and verify its SHA-256 fingerprint through a second trusted channel before IT distributes it to managed devices:

```powershell
docker compose --profile company-network cp company_tls:/data/caddy/pki/authorities/local/root.crt .\company-root.crt
certutil -hashfile .\company-root.crt SHA256
```

Have IT install this root only through managed device policy. From a client, verify the URL uses HTTPS, the certificate chain is trusted without bypassing warnings, the certificate name matches `CYBERSHADOW_HOSTNAME`, and HTTP redirects to HTTPS. Confirm the browser marks the session cookie secure and that login, logout, and a fresh login work. Never tell users to click through a certificate warning.

Check that the API is healthy and the profile reports `workspace_type=COMPANY` and the intended runtime mode. Then run `python -m evaluation.runtime_check` in the supported runtime environment. Require the migration and endpoint checks to pass, and require both configured Ollama models to pass when local model support is part of the pilot. Test web tools only from an approved account and confirm the company's network logs show the intended egress.

## 5. Back up and rehearse recovery

1. Create a database snapshot with `python scripts/database/backup.py backup`. For the Company Compose profile, the equivalent is `docker compose --profile company-network run --rm --no-deps company_api python /app/scripts/database/backup.py backup`. Keep the backup encrypted, integrity-checked, access-controlled, and in a separate failure domain from the server.
2. Record the backup timestamp, size, destination, encryption state, and responsible operator. Do not record secret values.
3. Confirm that the recovery copy of both encryption keys is available to the designated recovery operators.
4. Restore the snapshot into an isolated disposable deployment using the documented restore command. Do not rehearse by replacing the live database.
5. Start the restored service and verify migration status, Company workspace identity, a test login, expected file access, and that a known test document decrypts and can be retrieved. Remove the disposable copy and its test credentials using the organization's disposal process.
6. Record restore duration and any missing steps. Set backup frequency, retention, off-host replication, and a recovery-time objective with the data owner; the application backup command does not rotate or replicate backups.

The database and key backups must be recoverable together. Loss of the SQLCipher key makes the whole database backup unusable; loss of the storage key makes protected content unusable even if the database opens.

## 6. User lifecycle and monitoring

- Create the first permanent admin with a unique password, remove bootstrap credentials after initialization, and verify there is a second documented admin recovery route before routine use.
- Provision accounts individually; assign least-privilege roles and file/group access. Require a joiner/mover/leaver owner and promptly deactivate departing users. For temporary accounts, set an expiry and validate the approval workflow with a non-production file.
- Review audit events and host/container logs for authentication failures, account changes, file-change approvals, web-tool outcomes, unexpected restarts, and storage exhaustion. Application web audits exclude query text and page content; network/DNS infrastructure may still observe destinations.
- Agree on log and audit retention, legal holds, escalation contacts, and who can access database backups before enabling retention pruning.
- Keep one API worker. The current in-memory rate limiter and indexing worker are not shared across multiple API processes.

## 7. Go/no-go record

Do not use sensitive company information until an operator records each item as pass, fail, or not applicable with a link to evidence:

| Gate | Required evidence | Result / owner / date |
|---|---|---|
| Inbound scope | LAN success; unapproved-network failure; API/dev ports unreachable | |
| TLS trust | Trusted chain and matching hostname on managed client; no bypass | |
| Secrets | Four independent secrets stored and recovery access rehearsed | |
| Encryption | Startup config confirms storage and SQLCipher enabled | |
| Egress | Approved web policy documented and tested; disabled if not approved | |
| Backup | Encrypted snapshot integrity verified; keys available separately | |
| Restore | Isolated restore, login, decryption, retrieval and access-scope checks pass | |
| Identity | Bootstrap secret removed; admin recovery owner; leaver process assigned | |
| Operations | Monitoring, retention, incident owner, storage and capacity review assigned | |

Record failures as blockers with an owner and due date. Repeat the affected gates after changing Compose networking, TLS volumes/certificates, firewall policy, encryption settings, or restore procedures.

## Recovery and rollback

- **UI unavailable after deployment:** inspect `company_tls` and `company_api` health/logs, confirm DNS and TCP 443 reachability, then restore the last known good application image/configuration. Preserve the data volume.
- **Certificate trust or API upstream TLS fails:** stop the profile, inspect the Caddy/API CA volumes and certificate expiry, and follow the certificate rotation procedure in [deployment.md](deployment.md). Do not disable upstream TLS verification.
- **Bad application upgrade or migration:** stop the Company profile, preserve the current database and logs, restore the verified pre-upgrade backup with the matching SQLCipher key, then restart the known-good image. Startup migrations are additive; restoring a backup does not roll schema changes backwards. Validate the restored schema with that image before reopening access.
- **Search provider unavailable:** tell users web search is temporarily unavailable; keep the local-file assistant available if its configured model is healthy. Do not silently switch providers or paste sensitive file passages into an unapproved search service.
- **Local model unavailable:** show the runtime as unavailable and fail the affected AI request clearly. Do not switch to a cloud provider unless an administrator explicitly changes the deployment policy and the required user disclosure/consent is in place.
- **Suspected credential or host compromise:** isolate the host at the network boundary, preserve logs and evidence, rotate login/session and approval secrets as appropriate, and treat both encryption keys as compromised if the attacker had access to their runtime environment. Encryption-key rotation requires a planned re-encryption; replacing a key in `.env` is not recovery.

See [deployment.md](deployment.md) for exact environment variables, Compose profile details, backup commands, and runtime checks.
