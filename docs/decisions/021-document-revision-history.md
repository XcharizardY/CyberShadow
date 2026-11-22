# ADR-021: Document revision history and explicit history mode

**Status:** Accepted (implemented; migration `015_document_revisions`)
**Date:** 2026-11-05
**Deciders:** Said
**Builds on:** ADR-007 (superseded documents stop competing in retrieval)

## Context

ADR-007 made authority data: a document is `current` or `superseded`, and retrieval skips superseded
documents by default. That fixed stale-policy answers, but three gaps remained:

- A same-name upload deleted the previous revision. There was no history to show, and "superseded" could
  only be set by hand after the old file was gone.
- History mode existed only in the service layer. No HTTP endpoint or UI exposed it, because an old policy
  returned as an answer needs a visible label first.
- Uploads could not declare which document they replaced, so a renamed policy could not be linked to its
  predecessor.

The result was a lifecycle feature that was invisible to users: the Documents tab showed a "Superseded"
tag, but not the revision it was superseded by, and the only way to connect two versions was manual.

## Decision

### 1. Preserve a linear revision chain

Add two nullable columns to `documents`:

- `supersedes_id`: the document this revision replaces.
- `revision_root_id`: the first document in the chain, used to group history without a recursive query.

A first upload has both fields unset. A replacement sets `supersedes_id` to the selected document and
`revision_root_id` to that document's root (or its own id). History for any member is every document whose
id equals the root or whose `revision_root_id` equals the root. Rows created before this migration have no
root and are treated as their own root.

### 2. A same-name upload creates a revision instead of deleting the old one

For the same source and filename, a changed file creates a new `current` document, marks the previous
current revision `superseded`, and keeps its rows and chunks. Identical bytes still return the existing
current document (and may update roles/folder); they do not create a duplicate revision. Re-uploading the
bytes of a superseded revision is an administrator-only restore, because the old revision may have broader
roles than the current one.

This keeps the existing rule that a non-admin may only replace a revision they can read and may not change
who can read it.

### 3. An upload may explicitly replace a differently named document

`POST /api/v1/documents` accepts an optional `supersedes_document_id`. The target must be the current,
readable revision, and must have the same source and folder as the upload. The new document becomes the
current member of the target's revision family; every current member of that family is marked superseded
in the same transaction. A superseded target is rejected so the chain stays linear; use a same-name upload
to restore its content (administrator only) or make it current first. This supports `policy-2026.md` replacing `policy-2024.md` without renaming either file.

If the upload filename already exists in the source, the caller must omit `supersedes_document_id` and let
same-name revision handling link the documents; this avoids merging two unrelated families.

### 4. One current revision per family

Marking a revision `current` (through the manual lifecycle endpoint) also marks the other current members
of its family `superseded`. Creating a replacement does the same. Automatic sibling changes are audited as
`document_lifecycle_auto`; the requested change remains `document_lifecycle`. Replacement and restore are
audited as `document_replace` and `document_restore`.

### 5. History is authorization-filtered

`GET /api/v1/documents/{id}/history` returns the readable members of the revision family, oldest first.
A caller who cannot read the requested document gets 404, exactly like document reads. A caller who can
read one revision but not another sees only the readable members. History never widens access and does not
reveal unreadable revisions.

### 6. History mode is opt-in and labelled

`POST /api/v1/search`, `/chat` and `/chat/stream` accept `include_superseded` (default false). The service
still applies the same authorization predicate first; this flag only removes the authority filter. When a
superseded chunk reaches the prompt, `build_messages` adds a `lifecycle="superseded"` attribute and a
"historical revision; not current policy" line, and citations carry a `lifecycle` field. The Ask UI exposes
a visible "Include superseded documents" control, labels superseded citations, and warns that the answer may
rely on a retired policy. The default answer path never sees superseded documents.

### 7. UI

- Each document card can expand a history panel showing the revision family, current/superseded badges,
  creation and effective dates, and a link to open another revision.
- The upload panel has an optional "Replaces" selector limited to current documents in the same folder
  context. A same-name upload still links automatically.
- Ask has an opt-in history control and labels every superseded source.

## Security invariants

- Authorization runs before lifecycle filtering in retrieval and before any history row is returned.
- `include_superseded` never changes who may read a chunk.
- A replacement cannot move a document to a different source or folder; cross-folder replacement must be
  an explicit new document, not a revision.
- Non-admins cannot change roles, restore a superseded revision, or replace a revision they cannot read.
- All replacement and automatic lifecycle changes are audited without storing document text.

## Consequences

- Old revisions remain in the database and are re-embedded by reindex jobs, so revision history increases
  storage and reindex time. This is the price of an auditable policy history; retention/compaction is a
  separate decision.
- Deleting a document sets descendants' `supersedes_id` to null (the FK is `ON DELETE SET NULL`) but keeps
  `revision_root_id`, so the remaining history still groups correctly.
- The unique `(source_id, filename, content_hash)` constraint remains. Restoring identical old content
  reuses the existing row rather than inserting a duplicate.
- The API and UI now expose the lifecycle that ADR-007 previously kept service-only; the default retrieval
  path is unchanged.

## Action items

- [x] Migration `015_document_revisions` with `supersedes_id`, `revision_root_id` and indexes
- [x] Same-name replacement preserves and links the previous revision; explicit `supersedes_document_id`
- [x] One-current-per-family enforcement on replacement and manual lifecycle changes
- [x] Authorization-filtered `GET /documents/{id}/history`
- [x] Opt-in `include_superseded` on search/chat, prompt labels and citation lifecycle
- [x] Documents history panel, replace selector, Ask history control and superseded badges
- [x] Tests for migration, lineage, authorization, prompt labels, restore and audit
- [ ] Retention policy for old revisions (future)
