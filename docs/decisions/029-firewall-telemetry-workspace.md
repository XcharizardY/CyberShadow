# ADR-029: Firewall telemetry workspace and import boundary

**Status:** Accepted
**Date:** 2026-11-13
**Deciders:** Said
**Builds on:** ADR-002 (canonical authorization), ADR-024 (read-only connector boundary), ADR-028 (scale path)

## Context

The standalone FirewallTracker project ingests a normalized eight-column firewall log, detects three deterministic
patterns, and presents a local Flask dashboard. Its parser, detector and sample data are useful, but running it as a
second application would create another authentication surface, another audit trail and another database to protect.
Firewall events are also global network telemetry rather than per-folder company documents, so the existing document
ACLs do not describe who may read them.

## Options

### A: Keep FirewallTracker as a separate service
Rejected. It duplicates login, authorization, audit, upload limits and backup handling, and an operator would have to
protect two applications.

### B: Put firewall data behind the Security assistant's asset/finding scope
Rejected. Imported firewall records do not yet carry a reliable asset identifier, and pretending they do would either hide
useful telemetry or expose it through a scope that was never designed for it.

### C: Port the core into a dedicated, administrator-only CyberShadow domain (chosen)
The parser and detector stay deterministic and testable, the API reuses CyberShadow authentication and audit, and the
UI becomes a first-class Firewall tab. Global telemetry is visible only to administrators until an asset-mapping model
exists.

## Decision

- Use dedicated `firewall_events`, `firewall_alerts` and `firewall_import_runs` tables in migration `020_firewall_domain`.
  Every firewall index is created explicitly so an upgraded or partially created database is repaired idempotently.
- Keep the original eight-column format: `timestamp,direction,action,protocol,src_ip,src_port,dst_ip,dst_port`. Blank
  lines and `#` comments are ignored; aliases normalize direction, action and protocol; IP addresses are canonicalized.
  A line is capped at 4,096 characters and at most 50 malformed-line reasons are reported.
- Preserve the original detection thresholds: 10 blocked events from one source in 60 seconds, 15 distinct blocked
  inbound ports in 60 seconds, and allowed outbound connections to the existing risky-port watchlist. Detection runs over
  a lookback equal to the largest rule window (60 seconds), loads context only for source addresses in the new batch, and
  refuses a detection pass above 100,000 context rows.
- Deduplicate events on the full natural tuple and alerts on `(occurred_at, rule, src_ip, details)`. Re-importing the same
  log inserts no duplicate events or alerts.
- Make every route under `/api/v1/firewall` administrator-only. The Firewall tab is likewise administrator-only and is
  removed immediately if the role changes. Firewall data has no folder ACL in this slice.
- Bound uploads by the configured `max_upload_bytes` at both the middleware and the route, report only line numbers and
  reason categories, and never put log values, addresses or payload fragments in API errors or audit rows.
- A dry run performs the same parse, insert, detection and dedupe work inside a savepoint, reports predicted counts, keeps
  the import-run row, and rolls back every event and alert write. A real run records `completed`, `partial` (malformed
  lines were skipped) or `failed`, with bounded errors.
- Audit the import lifecycle as `firewall_import_started`, `firewall_import_completed`, `firewall_import_partial` or
  `firewall_import_failed`, using run ids and counts only.
- Expose bounded, newest-first status, event, alert and import-history reads with validated filters and offset pagination.
  The dashboard timeline samples at most 5,000 recent events and returns at most 36 buckets.
- Let an administrator acknowledge or reopen one alert without changing its evidence. Migration `021_firewall_alert_status`
  adds `status` (`open`/`acknowledged`), `acknowledged_at`, `acknowledged_by` and the actor id. The transition and its
  audit row commit together as `firewall_alert_acknowledged` or `firewall_alert_reopened`; repeating the current status is
  a no-op, and a re-import never overwrites or reopens an acknowledgement. Alert reads accept a status filter and the
  status payload reports open and acknowledged counts.

## Consequences

- Firewall telemetry now shares authentication, audit, backups and deployment hardening with the rest of CyberShadow.
- The original FirewallTracker directory remains untouched as a reference implementation; there is only one runtime copy
  of the logic.
- Because the domain is administrator-only, non-admin analysts cannot see network events yet. Adding an asset/host mapping
  and a scoped read model is a deliberate future decision, not an implicit consequence of importing more logs.
- The event/alerts tables grow without an automatic retention policy. Operators must plan retention or archival before
  production log volumes make the dashboard expensive.

## Action items

- [x] Pure parser and detector with threshold, alias, malformed-line and payload-free-error tests
- [x] Dedicated models, migration `020_firewall_domain` and explicit index repair
- [x] Administrator-only status, events, alerts, import and history routes with bounded uploads
- [x] Savepoint dry run, natural-key dedupe, lookback detection and audit lifecycle
- [x] Administrator-only alert acknowledgement/reopen with status filters and open/acknowledged counts
- [x] Overview, alerts, events and import screens in a dedicated Firewall tab
- [ ] Map firewall sources or events to security assets and define a non-admin read scope
- [ ] Set and enforce a retention/archival policy for event and alert volume
- [ ] Evaluate scheduled or streaming ingestion after the file-import path is proven in operation
