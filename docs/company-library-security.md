# Company library security setup

The shared-folder library is an initial local deployment slice. Folder access is checked by the application before documents are listed, opened, searched, or supplied to the AI. Group membership is evaluated on each request. A LAN connection by itself does not grant access.

## Enable encrypted content storage

Set `CYBERSHADOW_STORAGE_ENCRYPTION_ENABLED=1` and configure `CYBERSHADOW_STORAGE_ENCRYPTION_SECRET` with a separate, randomly generated secret of at least 32 characters. Also set `CYBERSHADOW_SQLITE_ENCRYPTION_ENABLED=1` and a different `CYBERSHADOW_SQLITE_ENCRYPTION_SECRET`. Non-LOCAL SQLite deployments refuse to start without whole-database encryption. Do not reuse the JWT secret or commit either key. Keep protected recovery copies separate from the database backups; losing either key can make the database unusable.

The app-layer key encrypts document text, chunk text, serialized search vectors, and approved assistant-file content. SQLCipher encrypts the entire SQLite database, including metadata, indexes, journal/WAL pages, and the encrypted backups created by the built-in backup command. SQLCipher uses a separate key; the normal SQLite command-line tools will not be able to read an encrypted database.

Each encrypted value is authenticated with AES-GCM and bound both to its column and to the row that owns it: document and approved-file text use the row id, chunk text and vectors use `document_id:ordinal`, and chat messages use `chat_id:message_id`. Copying ciphertext into another row or column therefore fails authentication instead of decrypting as valid data. New writes use the `enc:v2:` format. Existing `enc:v1:` ciphertext remains readable during an upgrade, and startup migration `016_row_bound_encryption` rewrites it to `enc:v2:` when content encryption is enabled. A value that claims to be `enc:v2:` but does not authenticate stops startup rather than being silently re-encrypted, so investigate a moved or corrupted row and restore from a verified backup if needed. Once content encryption is enabled, reading a non-empty value that is not ciphertext from an encrypted column also fails, so plaintext injected by someone with database write access is refused rather than served; if this happens after a restore, the restore skipped the startup migrations.

For a fresh database, enable both settings before the first startup. For an existing plaintext database, stop the API, set the SQLCipher secret while leaving `CYBERSHADOW_SQLITE_ENCRYPTION_ENABLED=0`, and run `python scripts/database/encrypt_sqlite.py`. This creates and verifies a separate encrypted copy while leaving the source untouched. Point `CYBERSHADOW_DATABASE_URL` at the copy, enable SQLCipher, start the app, and confirm the admin overview reports database encryption on. Keep the plaintext source on an encrypted volume until the cutover and backup restore are verified; then remove it according to your organization’s secure media handling policy. Docker uses `CYBERSHADOW_DOCKER_DATABASE_URL` for its named-volume path. If content encryption was already enabled under an earlier release, the first start of this release also applies migration `016_row_bound_encryption`; take and verify a backup and keep the matching storage key before starting.

Use operating-system full-volume encryption as defense in depth and to protect temporary plaintext copies during an existing-database conversion. Restrict access to the volume and the key recovery copy.

## Network and deployment requirements

For company-network access, set `CYBERSHADOW_MODE=ON_PREMISES`, choose a hostname in `CYBERSHADOW_HOSTNAME`, point company DNS at the host, and start the `company-network` Compose profile. It serves the built UI through Caddy over HTTPS using an internal CA. Caddy connects to a private API service over TLS and verifies its separate internal CA and hostname; it receives only the public CA certificate from a read-only volume, and the API exposes no host port. Caddy and the company API use a private fixed-address Docker network, and the API trusts forwarded client addresses only from the Caddy address. The development API and UI ports remain bound to localhost. Keep the host operating system and its administrators inside the trusted boundary; authorized content is decrypted in application memory.

After the proxy starts, copy Caddy's local root certificate from `/data/caddy/pki/authorities/local/root.crt` in the `company_tls` container and have IT install it as a trusted root on every company device. The browser URL is `https://<CYBERSHADOW_HOSTNAME>`. Do not email the root certificate as a substitute for verifying its fingerprint through a trusted channel. The Compose development UI stays local to the server.

With SQLCipher enabled, the SQLite pages and database backups are encrypted at rest. Use BitLocker on Windows as defense in depth and to protect any temporary plaintext copy during conversion. BitLocker protects offline data on the encrypted volume, but does not protect against a compromised running host.

Key rotation is not implemented. Preserve the current key through backups and restores; plan a controlled decrypt-and-re-encrypt migration before rotating it. Verify a backup restore with the matching key before storing real company data.

## Current access model

- A top-level folder has no employee access until an allow rule is added. A child folder inherits its parent’s rules.
- Viewer can read and ask the AI about the folder. Contributor can also upload. Folder Manager can manage sharing and upload.
- A deny rule anywhere in the folder ancestry blocks that user or group, even if another matching rule allows access.
- A directly shared document can be read without revealing its parent folder. Foldered documents ignore legacy role-based grants.
- System administrators can still read all documents through the existing admin bypass. This remains a release decision to revisit for sensitive deployments.
- Cross-user isolation is regression-tested at the HTTP boundary: two users with separate folders and Viewer grants see only their own folder, document list, opened document, and search results, while an admin control search sees both indexed files (`backend/tests/test_admin_api.py::test_two_users_only_see_the_folder_files_they_can_access`).

This setup provides TLS on both the LAN entry point and the Caddy-to-API hop, plus SQLCipher whole-database encryption when configured. A dedicated break-glass admin flow is not implemented. Confirm both encryption settings, test a backup restore using both matching keys, and restrict access to the host before storing real company files.

Company chat uses these same groups as private rooms and requires both encryption settings. Messages are encrypted with the content key and stored inside the SQLCipher database. A file link is accepted only when its sender can currently read the document, and it is rechecked for every reader so revoked access removes the link from chat history.
