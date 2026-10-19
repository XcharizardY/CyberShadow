# ADR-017: Local company library with folder permissions

**Status:** Proposed  
**Date:** 2026-10-27  
**Deciders:** Said

## Context

CyberShadow is intended to run on a company's local network. Employees should use authenticated accounts to share company files through the app, while new employees receive access only to the folders assigned to them. The AI must never retrieve or cite a file the signed-in user cannot access. Stored company data and traffic on the local network must be encrypted.

The current system has user accounts, groups, document-level ACLs, and one authorization service used by retrieval. It has no folder tree or inherited folder access. Document text, chunk text, and serialized embeddings are currently stored in the SQLite database without application-layer encryption. The current global administrator read bypass is audited but grants administrators content access.

## Decision

- Keep one local CyberShadow deployment per company for this feature. The network boundary controls reachability; login and permissions control identity and access.
- Add a folder tree and assign access to users or groups when folders are created or shared. New folders and uploads are private by default. Files inherit folder permissions unless an explicit, audited item-level rule is set.
- Define access levels by capability: **Viewer** can read and ask the AI; **Contributor** can add or update files; **Folder Manager** can manage sharing and content within the assigned folder. System administration is a separate capability.
- Enforce effective access in the canonical authorization service before retrieval, previews, downloads, citations, or chat context are produced. Group membership changes and permission revocations must apply on the next request.
- Require encryption in transit with TLS and at-rest encryption covering the database, original files, extracted text, embeddings, and backups. Keep encryption keys outside the database and document backup recovery and key rotation before release.

## Options considered

### A: Add a folder UI over the existing document ACLs

**Pros:** Small initial change; reuses the current authorization service.  
**Cons:** Without a persisted hierarchy and inheritance rules, folders are only labels and permissions can drift between files.

### B: Add folders, inherited ACLs, and encrypted storage (chosen)

**Pros:** Matches the shared-drive workflow; gives admins one place to manage access; the AI can use the same effective permissions.  
**Cons:** Requires schema migration, authorization changes, encryption/key management, and checks across every file and retrieval path.

### C: Expose a company network drive directly

**Pros:** Uses existing file-server workflows.  
**Cons:** Expands the host's filesystem boundary and makes it harder to guarantee that file browsing, indexing, and AI retrieval all enforce identical permissions. Not chosen for the first release.

## Security requirements

- An account being on the LAN or able to sign in does not grant access to every folder.
- Folder inheritance and exceptions must have deterministic precedence; deny must not be bypassed by an inherited or direct allow.
- The global administrator content bypass must be reviewed. Managing accounts and ACLs should not silently imply permission to read every file; any break-glass read remains explicit and audited.
- The index, caches, temporary files, and backups are part of the protected data boundary. Access must be checked before any document-derived content is returned or sent to a model.
- Encryption protects stored data and network traffic; the running application necessarily decrypts authorized content in memory. Host operating-system administrators remain trusted unless a separate key-isolation design is added.

## Action items

1. [ ] Specify ACL inheritance and override precedence, including how child folders can be shared differently from parents.
2. [ ] Select and validate a local encryption/key-storage approach for the supported Windows deployment, including backup recovery and rotation.
3. [ ] Add folder and folder-ACL schema with a migration that preserves existing document access safely.
4. [ ] Extend the canonical authorization service and make every read, search, AI, MCP, and file route use effective folder access.
5. [ ] Add a folder-management UI with private-by-default creation and group-based sharing.
6. [ ] Verify encryption coverage, revocation behavior, inherited ACL edge cases, and cross-user retrieval isolation before release.

**Verification update (2026-10-27):** Automated coverage now asserts cross-user folder listing, document listing, document opening, and search isolation; inherited folder access with deny precedence; ACL-removal revocation on the next request; and app-layer plus SQLCipher storage encryption behavior. The live deployment still uses a plaintext database with both encryption settings off, so enabling the encrypted database and verifying a backup restore with both keys remains required before release.
