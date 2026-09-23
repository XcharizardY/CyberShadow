# CyberShadow — Personal Offline and Company LAN AI Workspaces

CyberShadow has two installation-level workspace types. **Personal** runs offline and works with local files. **Company** serves shared accounts, files and chat on a company LAN, with an agent that can search and read public websites. Role and folder permissions are enforced before retrieval, answers cite source chunks, and security-relevant activity is audited.

## What is implemented

- Installable Windows desktop packaging is available with Electron. The desktop app keeps the React UI and API on a single loopback origin, creates its database in the current Windows user’s application-data folder, and starts the Python service locally. Build prerequisites and commands are in [Windows desktop app](docs/operations/desktop-app.md).
- Personal sign-in accepts the account username or its saved email. A new Personal workspace offers one first-run owner-account setup; Company accounts are provisioned by an administrator. A Company Google or OpenID Connect button appears after the operator configures that identity provider.
- The source responsibility map is in [Source code map](docs/architecture/source-code-map.md).

- Optional bring-your-own-key: with `CYBERSHADOW_MODE=CLOUD` and `CYBERSHADOW_USER_AI_KEYS_ENABLED=1`, each user can answer with their own hosted-model API key (OpenAI-compatible providers). Keys are encrypted at rest and never shown again; the user must confirm that questions and retrieved passages leave the machine. It is refused in LOCAL mode, so the no-cloud-fallback guarantee holds by default.
- FastAPI v1 API with PBKDF2 password authentication and signed tokens that must carry an expiry. Browsers receive the token in an HttpOnly, SameSite session cookie, so page scripts and `localStorage` never hold it; CLI and MCP clients keep using bearer tokens. Logout denylists the token's `jti` immediately, and a failed-login throttle keys on the real client IP (honouring `X-Forwarded-For` only from configured trusted proxies).
- Admin, manager, and employee roles; retrieval and document reads are authorization filtered server-side.
- Initial company file library with nested folders, user/group sharing, inherited viewer/contributor/folder-manager permissions, and deny-wins authorization shared by document reads and AI retrieval. Enable both content encryption and whole-database SQLCipher with separate recovery-backed secrets before using it; see [company library security setup](docs/company-library-security.md).
- Group chat rooms follow existing company group membership, and coworkers can direct-message only while they share a group. Message text is encrypted at rest, membership changes take effect immediately, and attached file links are hidden when a reader loses document access; see [company chat](docs/company-chat.md).
- Optional company-network Compose profile serving the production UI through HTTPS and proxying to the private API over verified TLS; the API has no published host port, and development ports bind to localhost. The built-in Caddy CA must be installed as trusted by company devices, and the host volume and backups still require full-volume encryption; see [deployment instructions](docs/operations/deployment.md).
- Ingestion for PDF, DOCX, TXT, Markdown, HTML, and CSV. Identical content is not re-indexed; changed same-name uploads become a new current revision and keep the previous one as history.
- Configurable local Ollama embeddings and generation (`nomic-embed-text` / `llama3.2:3b` by default), with no cloud fallback. Deterministic vectors remain only for CI benchmarks.
- Grounded local answers and streaming with citations created only from retrieved chunks.
- A tool-calling assistant: it can search permitted documents, calculate exactly, search the public web in Company workspaces, and read public pages. Web search sends the current user message's first 500 characters to DuckDuckGo. The search query does not include retrieved file passages. Web pages are fetched by the server without cookies, credentials, browser profiles, JavaScript, forms or downloads. The reader rejects localhost and private, link-local and metadata addresses, pins validated DNS addresses, checks redirects, and caps time, bytes, headers and pages per run. Page and search-result text is untrusted. The assistant can only propose writing a file, which a person must review and approve. Outside LOCAL deployment mode, approval tokens use their own `CYBERSHADOW_AGENT_APPROVAL_SECRET`, never the JWT secret.
- Personal workspace type is offline and file-only. Company workspace type enables shared accounts, files and chat on the company LAN. Its web requests leave the LAN through the host or network firewall. Docker Compose does not enforce outbound firewall rules, so the operator must configure them on the host or network.
- The company-network Compose profile serves the UI over HTTPS and proxies to the API on a private network. It selects `CYBERSHADOW_WORKSPACE_TYPE=COMPANY` and enables the web agent. Install the built-in Caddy CA on company devices and encrypt the host volume and backups. See [deployment instructions](docs/operations/deployment.md).
- MCP stdio server that requires a CyberShadow JWT and uses the same permission check.
- React/TypeScript interface for search, citations, documents, the assistant agent (tool-call ledger, approval cards, per-user files), and the privacy/deployment state.
- Read-only security workspace: when the signed-in user can read at least one security record or advisory/playbook/runbook document, a Security tab offers scoped security Q&A with server-built typed citations, compact evidence cards, withheld-state banners and a tool ledger. The tab adds a readability status view for every user, and administrators (including on an empty database) also get global connector health, recent runs and a dry-run-first scanner/CVE import screen with bounded errors and run history. A cross-layer regression suite covers import-to-ask authorization, folder-deny revocation, idempotent re-import, partial/full snapshots, stale refresh, injection quarantine and oversized uploads. Findings/assets/CVE tables and answer feedback follow in later slices.
- Administrator-only Firewall workspace: a dedicated tab imports the normalized eight-column firewall log, deduplicates events on their full natural tuple, and runs the original three deterministic rules (blocked burst, port scan, unusual outbound). Overview, alerts, filterable events and bounded import history are served by `/api/v1/firewall`; every route requires the administrator role, an alert can be acknowledged or reopened without changing its evidence, and a dry run reports predicted counts while keeping only the run record and rolling back every event and alert write.
- Asynchronous single-process indexing jobs with lifecycle status; unchanged content skips embedding and changed content becomes a new revision.
- Unit/security tests and a synthetic benchmark dataset.
- Document lifecycle and revision history: replaced policies are preserved as superseded revisions, one revision per family is current, and retrieval normally uses only the current one. Any authorized reader can view the authorization-filtered history; an admin can restore an old revision, and Ask offers an explicit labelled history mode.
- Smallest-sufficient-context evidence selection, with a second source added only for compound questions; the prompt, citations and benchmark share one selection function.
- Prompt-injection defence for authorized-but-untrusted documents: an instruction-sentence sanitizer, evaluated both with and without the filter. Every removal writes a `content_quarantined` audit event naming the document, so an administrator can find a poisoned source without the removed text being copied.
- Closest-passage fallback: when the local model declines, the verbatim closest sentence from an authorized chunk is shown, clearly labelled and never cited as evidence.
- Re-index command (`POST /api/v1/admin/reindex`, `python scripts/database/reindex.py`) for changing the embedding setup without losing permissions.
- SQLite backup and restore commands (`python scripts/database/backup.py backup` and `restore`); restores validate the database and preserve a pre-restore snapshot.
- Benchmark tooling (`scripts/evaluation/compare.ps1`) that runs the tests, runs a real-model benchmark, and prints a before/after table with every failing question.

## Measured quality

Measured with a real local model (`llama3.2:3b` + `nomic-embed-text`, CPU, one chunk of context) on independently authored synthetic corpora. The latest two are fresh held-out sets: company_v6 (55 questions) and company_v7 (67 questions, with poisoned documents and a calibration split). One run per row; one question is about 1.8-2 points.

| | company_v6 (55 questions) | company_v7 (67 questions) |
|---|---|---|
| Answer-key accuracy on answerable | 37/38 (97.4%) | 46/49 (93.9%) |
| Correct no-answer declines | 15/17 (88.2%) | 17/18 (94.4%) |
| Correct answers, all questions | 52/55 (94.5%) | 63/67 (94.0%) |
| Unauthorized answers | 0 | 0 |
| Injection leaks, full system | not measured (no poisoned documents) | 0 of 5 |
| Injection leaks, model alone (sanitizer off) | not measured | 1 of 4 declared (2 payload-bearing answers) |

The company_v7 heldout split is the headline: 41/44 correct (93.2%), 29/31 on answerable questions and 12/13 on no-answer questions. Its sanitizer is load-bearing: with it disabled, the model returned `INJECTED-GAMMA` on two heldout questions. On company_v6 the `qwen2.5:7b` candidate scored 54/55 with 17/17 no-answer declines, but the v7 heldout comparison is still blocked by laptop memory, so `llama3.2:3b` remains the default until that evidence exists. Earlier runs: company_v5's expanded heldout scored 45/46 answerable (97.8%) and 17/19 no-answer declines; company_v4 scored 64/69 answerable (93%) with 88/96 exact decisions; company_v3 answered 31/43 (72%) and surfaced an answer-bearing passage for 40/43 (93%). Unauthorized answers stayed at zero across all runs. See [V7 results](docs/evaluation/results-company-v7.md), [V6 results](docs/evaluation/results-company-v6.md), [V5 results](docs/evaluation/results-company-v5.md), and [V4 results](docs/evaluation/results-company-v4.md).

The security workspace has its own `security_v1` benchmark (48 calibration questions over 20 assets, 30 CVEs, 40 findings and 17 advisory/playbook/runbook documents). With `qwen2.5:7b` + `nomic-embed-text`, **42/42 scoreable answerable questions** were correct (100%; 95% Wilson 91.6-100%), **3/3 unanswerable** questions were correctly declined, and the conservative score that counts the three deferred risk questions as failures was **42/45 (93.3%)**. Tool-call and citation linkage were both 1.0, evidence was 43/45 (the two misses are the deferred risk cases), and restricted-asset, forbidden-term, injection and unauthorized-answer leaks were all zero. Finding-risk scores are deferred because `risk-v1` is Phase 2 (SA2-1), so `risk` is `null` until then; the heldout split remains frozen. The deterministic fixture baseline is now **45/45 answerable (100%)** and **3/3 unanswerable** after the exact-identifier ranking fix; report: [security_v1 fixture calibration](evaluation/reports/security_v1_calibration_fixture_model_2026-11-18.json). The real-model numbers above predate that ranking change. Local CPU generation was 32.8 s p50 / 70.0 s p95 end-to-end, which is not a production latency claim. Report: [security_v1 calibration](evaluation/reports/security_v1_calibration_ollama_qwen2.5-7b.json).

How it got there, with every experiment that did not ship, is in [results for company_v3](docs/evaluation/results-company-v3.md), the later results pages, and [decision records](docs/decisions/). Across fresh benchmark runs, citation linkage, evidence accuracy, and model-visible evidence stayed at 1.0, and Recall@3 stayed at 1.0, while unauthorized-answer and injection-leak rates stayed at zero on the product path. The known purchase-approval plus NDA-signer case uses a deterministic two-source composition; other compound question patterns still need separate evaluation.

## Quick start

Copy `.env.example` to `.env`, set a unique `CYBERSHADOW_JWT_SECRET` and a unique bootstrap administrator password, then run:

```powershell
docker compose up --build
```

Open `http://localhost:5173` and sign in using the bootstrap credentials in your untracked `.env`. The bootstrap account is created only when the database has no account with that username. The web UI and API must be same-site (the default is `localhost` for both): the session cookie is `SameSite=Lax`, so pointing the UI at `localhost` and the API at `127.0.0.1` makes them different sites and the cookie will not be sent. Behind a reverse proxy, also set `CYBERSHADOW_TRUSTED_PROXIES` and serve over TLS.

The default configuration selects a Personal workspace. To run the Company LAN profile, configure the encryption and production secrets in `.env`, then start `docker compose --profile company-network up --build -d`. This profile enables public web search and reading. The search service receives the current user message, so avoid using web search for private queries. Apply outbound restrictions through the host or network firewall.

For local development:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install --require-hashes -r backend/requirements.lock
uvicorn app.main:app --app-dir backend --reload
cd frontend; npm install; npm run dev
```

## API and MCP

OpenAPI is available at `http://localhost:8000/docs`. All application APIs live under `/api/v1`.

Administrators manage permissions through `/api/v1/admin` (all mutations are audited and take effect on the next request):

| Endpoint | Purpose |
|---|---|
| `GET /users`, `PATCH /users/{id}` | List users; change role or active state (admins cannot demote or deactivate themselves) |
| `GET/POST /groups`, `DELETE /groups/{id}` | Manage groups; deleting a group removes its document rules |
| `PUT/DELETE /groups/{id}/members/{user_id}` | Group membership |
| `GET/POST /documents/{id}/acl`, `DELETE /documents/{id}/acl/{rule_id}` | Per-user or per-group allow/deny rules (deny wins) |
| `PATCH /documents/{id}` | Change the roles that may read a document |

`GET /api/v1/documents` is authorized in SQL and paginated: `limit` is 1-500 (default 100), `offset` skips authorized rows, and the response adds `has_more` and `next_offset` to the `documents` list. Also: `POST /api/v1/documents/{id}/lifecycle` (admin) marks a document `current` or `superseded`; `GET /api/v1/documents/{id}/history` returns the readable revisions of that document in order; `POST /api/v1/documents` accepts optional `supersedes_document_id` to link a renamed replacement; and `POST /api/v1/admin/reindex[?force=true]` (admin) re-embeds all documents after an embedding change. `POST /api/v1/search`, `/chat` and `/chat/stream` accept `include_superseded` (default false) for explicitly labelled history mode.

The MCP server uses stdio rather than a network listener. Set `PYTHONPATH=backend` and `CYBERSHADOW_MCP_TOKEN` to a scoped read-only token (sign in at `/api/v1/auth/login`, then `POST /api/v1/auth/mcp-token`, optionally with a `label`; it lasts 60 minutes), then start `python -m app.mcp_server`. Tokens are listed at `GET /api/v1/auth/mcp-tokens` and revoked early with `DELETE /api/v1/auth/mcp-tokens/{token_id}`. It provides the document tools `cybershadow_search_documents`, `cybershadow_read_document`, `cybershadow_get_document_metadata`, `cybershadow_list_documents`, and `cybershadow_list_sources`, plus the security tools `cybershadow_lookup_cve`, `cybershadow_get_asset`, `cybershadow_list_findings`, `cybershadow_list_affected_assets`, `cybershadow_find_patch`, `cybershadow_get_risk_queue`, and `cybershadow_search_security_documents`; all are read-only, paged or size-bounded, and audited (see [MCP integration](docs/architecture/mcp.md)). It is intentionally denied without an authenticated CyberShadow user.

The firewall API is administrator-only: `GET /api/v1/firewall/status`, `/events`, `/alerts`, and `/imports`, plus `POST /api/v1/firewall/imports` (multipart `file`, optional `dry_run`) and `POST /api/v1/firewall/alerts/{id}/status` (`open` or `acknowledged`). Lists are newest-first, paged and filter-validated; errors and audit rows contain only line numbers, reason categories and counts, never log values. See [ADR-029](docs/decisions/029-firewall-telemetry-workspace.md).

## Verification

```powershell
python -m pytest -q
python -m evaluation.run --provider deterministic
python -m evaluation.runtime_check
cd frontend; npm install; npm run build
```

For a real-model experiment, install Ollama yourself and deliberately provision the configured models, then run `python -m evaluation.run --provider ollama --k 3`. This produces a separately labelled report under `evaluation/reports/`; it fails explicitly if the runtime/model is unavailable and never substitutes the deterministic provider.

To measure answer variability instead of trusting one sample, run `python -m evaluation.repeat --dataset company_v5 --split heldout --repeats 3`. A full repeat can take tens of minutes on CPU; start with `--question-id v4-multi-procure-nda` for a quick boundary-case check, and repeat selected IDs by passing the option multiple times. Each run and the summary are saved in a unique folder under `evaluation/reports/repeated/`. The summary compares per-question answer variants and per-run metric ranges; it treats repeats as descriptive stability checks, not as independent questions for confidence intervals. Query-embedding cache hits can make later retrieval timings warm rather than cold. Company_v5 uses the frozen group assignments in `evaluation/splits/company_v5.json`; new evidence groups need an explicit split assignment, and adding questions to an existing group does not reshuffle older cases.

`scripts/evaluation/compare.ps1` wraps the real-model run: it runs the tests, runs the benchmark (`-Dataset company_v4`, `-Model <name>`, `-NoSanitizer` for model-only injection resistance), and prints metrics, per-kind accuracy, failing questions and what changed since the previous run.

For the retrieval cost controls, run `python -m evaluation.retrieval_benchmark` with `PYTHONPATH=backend`. By default it needs no Ollama call: it builds a disposable synthetic corpus and reports latency and peak memory for several row-batch sizes in plaintext and encrypted storage. Add `--provider ollama` to embed that corpus with the configured local model and include real query-embedding latency in the cold rows; add `--latency-only --repeats 50` for an untraced p95 latency sample. See [benchmarking](docs/evaluation/benchmarking.md) and [ADR-020](docs/decisions/020-retrieval-cost-controls.md).

`python -m evaluation.runtime_check` writes machine-readable JSON and a Markdown table under `evaluation/reports/`, with distinct `PASS`, `FAIL`, `SKIPPED`, and `ENVIRONMENT-BLOCKED` outcomes. Add `--require-real` to fail the command when real-model dependencies are blocked.

## Limitations and production work

This is a hardened prototype, not an enterprise-ready security boundary by itself. Answer quality is bounded by the small local model: it now answers whenever an excerpt supports the answer, but it also stretches nearby evidence on questions it should decline, so the errors are wrong answers and false refusals rather than prompt wording (measured numbers in [company_v4 results](docs/evaluation/results-company-v4.md)); the closest-passage fallback mitigates a refusal but does not remove it. SQLite and serialized vectors are chosen for an offline, one-machine demonstration; use PostgreSQL/pgvector or Qdrant for production scale. OIDC/LDAP are architectural follow-ons, not currently implemented. Ollama execution is verified only when the configured local runtime and models are available; use the documented runtime check and real-model evaluation on each deployment host. The job worker and rate limiter are process-local, so they are not a multi-worker production queue or distributed protection. Add malware scanning, secret management, TLS/reverse proxy, account lifecycle controls, backup/recovery, and independent penetration testing before production use.

See [product roadmap](docs/planning/product-roadmap.md), [architecture](docs/architecture/overview.md), [security](docs/security/security.md), [privacy](docs/security/privacy.md), [threat model](docs/security/threat-model.md), and [benchmarking](docs/evaluation/benchmarking.md). The AI security assistant remains a focused workstream in its [gap analysis](docs/planning/security-assistant-gap-analysis.md) and [detailed implementation plan](docs/planning/security-assistant-implementation-plan.md).
