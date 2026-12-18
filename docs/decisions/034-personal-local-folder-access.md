# ADR-034: Personal local folder access for the assistant

**Status:** Accepted (implemented)
**Date:** 2026-12-18
**Deciders:** Said
**Builds on:** [ADR-030](030-personal-company-workspaces.md) (workspace boundary), [ADR-033](033-offline-only-assistant.md) (offline assistant boundary)

## Context

The Personal workspace is a single-user installation on one Windows computer. Users asked for the assistant to work with real files in their projects — listing a folder, searching code and notes, reading a file and proposing a change — instead of copying content into a database file first. The Company workspace is shared and server-hosted, so giving its assistant filesystem access would cross the product's central boundary: Company data is managed through the library and folder permissions, not through paths on an employee's disk.

Two options were considered:

- **Option A (My files first):** extend the existing database-backed files only. Safe, but does not match how users keep projects on disk.
- **Option B (explicit folder grants):** let the user grant specific local folders through the native operating-system picker, with read-only tools plus approval-gated edits and a visible diff.

Option B was chosen for the Personal workspace with strict path, transport and approval controls; the Company workspace never enables it.

## Decision

- **Availability.** Local folder access is gated by `CYBERSHADOW_AGENT_LOCAL_FOLDERS_ENABLED` (default off) and is valid only for `CYBERSHADOW_WORKSPACE_TYPE=PERSONAL`. Startup validation rejects enabling it in a Company workspace. The Electron shell sets the flag for the bundled Personal local service only; the folder-picker IPC rejects calls from a Company workspace or any window other than the app window. Local folder endpoints and tools return `404`/unavailable unless the feature is enabled, and local tools are omitted from `GET /api/v1/agent/tools` and from the model's tool list.
- **Explicit grants only.** A grant is created from a path returned by the native Electron folder picker and stored in `local_folder_grants` (migration `030_local_folder_grants`), with the absolute path encrypted and bound to the row. Grants have a user-editable safe display name, are limited to 10 per user and are unique by name and by path. Revoking is a soft delete; pending proposals re-validate the grant at approval time and fail once revoked. The assistant never invents absolute paths or grant roots.
- **Tool surface.** New tools are `list_folder`, `search_files`, `read_file` and `edit_file`. There is no shell, command execution, create, delete, rename or move in this slice. The existing database-backed `create_file` and My files behavior are unchanged.
- **Path and file policy.** Every access resolves the relative path under the canonical grant root and re-validates containment. Rejected: drive roots, Windows/Program Files/ProgramData, AppData (except the OS temp subtree), profile roots and `C:\Users`, UNC and device paths, `..`, absolute and drive-relative paths, empty/dot/space-padded components, reserved device names, NTFS alternate data streams and control characters. Symlinks, junctions and other reparse points are rejected at every path component; hard-linked files are skipped in listing/search and refused on read, edit and grant access. Only bounded text/code extensions are allowed (no shell, batch, PowerShell or executable files); dotfiles, common key/credential files (`*.pem`, `*.key`, `*.p12`, `id_rsa*`, `id_ed25519*`, `.env*`, …) and build/dependency directories are skipped. Files must be valid UTF-8 without NUL bytes.
- **Bounds.** Listing returns at most 200 entries; search scans at most 100 files, 500 directories and 2 MB per query and 100 KB per file; reads return at most 2,000 lines and 100 KB; files are capped by `CYBERSHADOW_AGENT_LOCAL_FOLDERS_MAX_FILE_BYTES` (default 500 KB). `edit_file` accepts at most 20 unique-match hunks and refuses changes whose complete unified diff exceeds 300 lines instead of truncating the preview.
- **Approval and integrity.** `edit_file` runs a preview during the agent loop and returns no write. The proposal carries the canonical arguments, a complete unified diff, and the base/result SHA-256 hashes; the signed approval token covers the canonical arguments plus both hashes. `POST /api/v1/agent/approve` requires the hashes separately, re-validates arguments, verifies the token and then applies the edit under a lock: it re-reads the file and returns a clean conflict if the base hash changed, verifies the recomputed result hash matches the approved one, burns a one-time nonce derived from the token in `approval_nonces` before writing, and replaces the file atomically (same-directory temp file, fsync, mode copy, `os.replace`) while preserving LF/CRLF newline style and BOM. Replays, tampered hashes and stale files return `422` without writing.
- **Audit and UI.** Audit rows record tool names, grant display names/id and relative edit paths — never file contents and never absolute local paths. The Assistant UI shows the frontier grants list with two-step revoke, and edit proposals render the full diff with keyboard-focusable scrolling and hunk/line counts before Apply or Decline. The interface follows the existing light/dark design tokens and reduced-motion rules.

## Consequences

- Personal users can point the assistant at real project folders with clear consent and per-edit review; Company users gain no local filesystem surface and shared servers never read a client disk.
- Grant roots and files remain on the user's computer. What the assistant reads is sent to the configured model provider during a run, like any other tool result; in the Personal workspace that is the local loopback model.
- The model can still propose wrong or harmful edits and local files can contain text that tries to steer the model; the visible diff, one-time approval and untrusted-tool framing are the controls, so approval fatigue remains a residual risk.
- Local path checks are best-effort against a concurrent process changing files between validation and use; checks reject links and verify hashes before replacing, but a same-user process can still race a path. Windows explicit file ACLs are not copied to the replacement file beyond inherited directory permissions and the read-only attribute; files that rely on custom per-file ACLs should not be edited through this feature.
- The approval token is bound to the exact base and result hashes, so the person approves the specific bytes shown; changing either invalidates the token.

## Action items

- [x] Add `local_folder_grants` and `approval_nonces` models and migration `030_local_folder_grants`
- [x] Implement path policy, grants, list/search/read and atomic edit application in `services/local_folders.py` and `text_edits.py`
- [x] Add Personal-only tools, preview transport, signed base/result hashes and nonce replay protection
- [x] Add native Electron folder-picker IPC restricted to the app window and Personal workspace
- [x] Add Assistant UI grants list, diff review card and approval payload
- [x] Add service, schema, API and safety regression tests
- [x] Update README, product, architecture, security, privacy, threat model, desktop and deployment docs
