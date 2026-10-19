# ADR-018: Group chat rooms follow company groups

**Status:** Accepted  
**Date:** 2026-10-27

## Context

The company shared-drive feature already has named groups with administrator-managed membership. Chat needs to be private to coworkers who belong to the same company group, and file links must preserve the existing folder and document permission boundary.

## Decision

- Create one chat room per existing company group. The room audience is always derived from current group membership; chat keeps no separate membership list that could drift from file-sharing groups.
- Permit only current group members to list rooms, read history, or send messages. Administrators receive no automatic read bypass.
- Encrypt message bodies with the company content key and require SQLCipher for the database. Disable chat endpoints when either encryption setting is off.
- A message may link to a document, but the sender must be able to read it when posting. Recheck document permission when history is returned and omit links after access is revoked.
- Keep messages and attachment identifiers out of security audit details; audit only the group and message identifiers.
- Start with three-second polling and the newest 100 messages. Add direct messages, arbitrary rooms, and push delivery only after their membership and retention behavior are specified.

## Consequences

- Existing group membership changes automatically update chat access and file access together.
- Group membership currently comes from administrators; users cannot create rooms or invite colleagues themselves.
- Messages remain visible to the group's current members until retained/deleted by a future retention policy. Leaving or being removed blocks future reads, while audit records remain metadata-only.
- The feature requires the existing content and database encryption keys and does not introduce new key material.
