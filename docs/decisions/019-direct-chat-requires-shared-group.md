# ADR-019: Direct messages require a current shared company group

**Status:** Accepted  
**Date:** 2026-10-27

## Context

Company chat already derives group-room access from administrator-managed memberships. Coworkers need one-to-one conversations, while the app should keep discovery and access within the existing company relationship model.

## Decision

- Allow an active user to start a direct chat only with an active coworker who currently shares at least one company group with them.
- Keep one conversation per unordered user pair; either participant opening a conversation finds the same room.
- Recheck the shared-group and active-account conditions when listing people and rooms, reading history, and sending a message. Do not treat a past shared group as permanent authorization.
- If the coworkers stop sharing every group, hide the room and return not found for reads and sends. Keep encrypted messages in storage. If they share a group again, the existing room becomes available again.
- Apply the same content encryption, SQLCipher requirement, attachment permission checks, and metadata-only audit policy as group chat.

## Consequences

- Administrators manage who can begin and continue coworker conversations through group membership.
- A member leaving their shared groups immediately loses access to that direct chat. No separate direct-message ACL needs to be maintained.
- Existing message retention behavior remains unchanged; unavailable conversations are not deleted automatically.
