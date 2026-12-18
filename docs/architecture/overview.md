# Architecture

`CyberShadow desktop app → HTTPS Company server (or local Personal service) → authentication/authorization → retrieval → grounded answer → cited response`

Application metadata, documents, chunks, serialized vectors, audit events, and document ACLs are held in SQLite. Personal data stays on the current computer; a Company deployment holds the shared database on its central server. The ingestion boundary parses an allow-list of file types and creates overlapping chunks. The retrieval boundary preprocesses queries, filters documents by role and ACL before scoring, fuses vector and lexical scores, then passes only permitted chunks to response assembly. A future provider interface should replace the deterministic embedding and answer baseline with locally hosted embedding and LLM providers without moving authorization into model code.

MCP is a stdio process, not a permissive HTTP endpoint. It verifies a CyberShadow bearer token and invokes the same retrieval predicate.

The assistant agent is a bounded tool-calling loop (`backend/app/services/agent.py`), interface-neutral like everything else: it never sees HTTP or a session. Its read tools reuse existing boundaries — `search_documents` runs the same permission-filtered retrieval as Ask (as the signed-in user, with the weak-match floor and sanitizer applying), and `calculate` is an AST-whitelist evaluator with no `eval` and no access to files or the network. The tool set is deliberately offline: there is no web search, page reading or browser control. Its writing tools cannot execute on the model's say-so: `create_file` returns a signed proposal (HMAC over user id, tool name, hashed arguments, expiry) that only `POST /api/v1/agent/approve` can turn into a database row, after re-validating every argument and refusing names the user already has; `edit_file` returns a signed proposal carrying the complete unified diff and base/result hashes. In a Personal workspace with `CYBERSHADOW_AGENT_LOCAL_FOLDERS_ENABLED`, four local tools (`list_folder`, `search_files`, `read_file`, `edit_file`) are added on top of explicit grants in `services/local_folders.py` (path policy, bounds, atomic writes, nonces) and `services/text_edits.py` (unique-match edit application and diff). Grants are created from the Electron folder picker through `/api/v1/me/local-folder-grants`, stored encrypted in `local_folder_grants` (migration 030), and the company workspace never exposes these tools or routes. `GET /api/v1/agent/tools` describes the active tool set, which is search, calculation, approval-gated file creation and, in Personal only, local folder tools.

## Firewall telemetry

The Firewall tab is a separate, administrator-only domain (ADR-029). `services/firewall_log.py` is a pure parser and
detector for the normalized eight-column firewall log; `services/firewall_import.py` owns bounded uploads, natural-key
deduplication, savepoint dry runs, lookback detection and import-run audit; `services/firewall_queries.py` owns
newest-first, paged status/event/alert/history reads; and `services/firewall_alerts.py` owns the acknowledge/reopen
transition and its audit row. `firewall_api.py` only validates request shapes and maps errors, and `main.py` bounds upload
bodies before Starlette spools them. Firewall events are global network telemetry, so every route requires the
administrator role and no folder ACL applies yet; adding host/asset mapping is deliberately deferred.

## Indexing lifecycle

Uploads create a `PENDING` indexing job and return HTTP 202. FastAPI runs the job after the response using an in-process worker, which records `RUNNING`, `COMPLETED`, `FAILED`, or `CANCELLED`, timestamps, duration, chunk count, and a bounded error. A matching source/path/content hash is skipped. A changed source/path becomes a new current revision: the previous revision and its chunks are retained as `superseded`, linked through `supersedes_id`/`revision_root_id`, and excluded from default retrieval. An explicit `supersedes_document_id` links a renamed replacement, and the history endpoint returns only revisions the caller may read (ADR-021). `schema_migrations` records additive SQLite prototype migrations; it is idempotent for empty and prior schemas.

`evaluation.runtime_check` is the integration harness. It validates schema migration behavior, provider boundary configuration, provider availability, and labels real index/retrieval/generation/SSE/MCP work separately when a runtime is unavailable.
