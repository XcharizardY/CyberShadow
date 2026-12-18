# AI Security Assistant: gap analysis and roadmap

Status: proposal, 2026-11-05; implementation status verified 2026-12-17.
Companion: [detailed implementation plan](security-assistant-implementation-plan.md). The detailed plan refines the
schemas, estimates, and acceptance criteria here; where the two differ, the detailed plan is authoritative.

Sources reviewed:

- `CyberShadow: AI Security Assistant Implementation Plan` (5 pages).
- `Executive Summary` (6 pages).

The documents contain bracketed citation markers without a matching reference list. This analysis therefore treats
their claims as proposals, not verified evidence.

Both documents describe a security assistant, but they answer different questions. The implementation plan proposes a
product: vulnerability Q&A, scan summaries, remediation advice, risk scoring, SIEM/EDR integration, and a six-month
delivery plan. The executive summary describes a generic way to choose a next feature (personas, competitor
benchmarking, usage analytics, RICE/impact-effort) and concludes that Smart Search and Alerts should come first. Neither
document is grounded in this repository's actual capabilities or users.

## Verdict (original assessment, 2026-11-05)

The security assistant is a new product vertical, not a small extension of the current knowledge platform. The
repository already has the expensive platform pieces: authorization-filtered retrieval, citations, chat, an agent with
approval-gated writes, MCP, prompt-injection defence, audit logging, and a real-model evaluation harness. At the time of
this assessment it had no assets, vulnerabilities, CVEs, patches, incidents, alerts, scanners, SIEM/EDR connectors,
risk scoring, or remediation workflow.

The fastest credible path is therefore:

1. Build a read-only **Vulnerability Knowledge Assistant** on the existing platform.
2. Make structured facts (CVE, affected asset, patch) deterministic lookups, with the model narrating and citing them.
3. Add summaries and explainable prioritization before adding remediation workflows.
4. Add SIEM/EDR alert triage only after the data model, authorization, and evaluation harness are proven.

Do not start with fine-tuning, autonomous remediation, a SIEM replacement, or all nine backlog features.

## Implementation status (2026-11-18)

The original verdict above records why the work was sequenced this way. Phases 1-2 are implemented and Phase 3 is
partially implemented: feedback capture, encrypted answer traces and the administrator-only review queue exist, while
remediation recommendations and their approval workflow remain. The gap described in the assessment is narrowed for
the MVP surface; the remaining work is remediation workflow, evaluation and pilot evidence.

| Roadmap phase | State | Repository evidence |
|---|---|---|
| Phase 0: scope, contracts, evaluation | Engineering deliverables are in place: security-domain schema and migrations, ADR-022 to ADR-029, the frozen `security_v1` dataset and question set, and integrity tests. Sponsor/persona sign-off is not recorded in this repository. | `backend/app/models.py`, `backend/app/migrations.py`, `evaluation/datasets/security_v1/`, `docs/decisions/` |
| Phase 1: read-only vulnerability Q&A | Implemented through SA1-13; SA1-14 demo/review outstanding. HTTP and MCP read paths share the authorization predicate; the deterministic fixture scores **45/45 answerable (100%)** after production risk seeding and the exact-identifier ranking fix. The real-model calibration report predates both changes. | `backend/app/services/security_queries.py`, `security_tools.py`, `security_answers.py`, `backend/app/security_api.py`, `backend/tests/test_security_integration.py`, `evaluation/security_run.py` |
| Phase 2: scan summaries and prioritization | Implemented through SA2-8; SA2-9's ranking machinery is ready but awaits analyst labels. Risk queue, finding/asset/CVE workup, deterministic scan summary, triage and CSV export exist. SA2-10 heldout/repeats, SA2-11 pilot and SA2-12 go/no-go remain. | `backend/app/services/security_risk.py`, `security_queries.py`, `security_export.py`, `frontend/src/components/SecurityView.tsx`, `FindingsTable.tsx`, `AssetDetail.tsx`, `CveDetail.tsx`, `evaluation/security_rankings.py` |
| Phase 3: remediation and feedback | Partially implemented: advisory/patch import and SA3-4..6 (feedback, encrypted answer traces, retention purge and the administrator-only review queue) exist; remediation recommendations, approval/export workflow and evaluation remain. | `backend/app/services/security_feedback.py`, `security_answers.py`, `frontend/src/components/SecurityFeedbackReview.tsx`, `SecurityAsk.tsx` |
| Phase 4: alert triage and SIEM/EDR | Not started. The administrator-only firewall workspace (log import, deterministic detections, alert acknowledge/reopen) is adjacent telemetry tooling, not a SIEM/EDR connector. | `docs/decisions/029-firewall-telemetry-workspace.md` |
| Phase 5: hardening and pilot | Not started. | - |

## What the documents ask for

### Implementation plan

- Natural-language Q&A over assets, vulnerabilities, attack paths, and logs.
- Vulnerability and scan summaries in plain language.
- Remediation guidance (patches, configuration changes).
- Risk prioritization using severity, exploitability, and business impact.
- Integrations with asset inventory, vulnerability scanners, SIEM/XDR, CVE/NVD, MITRE ATT&CK, and threat feeds.
- A chat/CLI/GUI interface and dashboards.
- On-prem, cloud, or hybrid model deployment; RAG or fine-tuning.
- Testing with cybersecurity QA benchmarks, real incidents, red-team/prompt-injection cases, and expert review.
- Containerized deployment, CI/CD, monitoring, rollback, and a feedback loop.
- A team of roughly 4-6 people, a six-month MVP, and a budget of roughly $150-300K.

### Executive summary

- Segment users into personas and identify core needs.
- Benchmark competitors and mine activation, engagement, retention, churn, support tickets, NPS, and interviews.
- Score candidates by impact, effort, risk, dependencies, and strategic fit.
- Recommended top features: Smart Search and custom alerts/notifications.
- Validate the top two features with MVP experiments or A/B tests.
- Timeline: quick wins in 1-2 sprints, medium features in 3-6 sprints.

The executive summary is a useful prioritization method, but its conclusions are not evidence about CyberShadow. It
assumes a generic SaaS product, gives illustrative scores, and contains no CyberShadow user research, analytics, or
competitive analysis. It should not override the security plan's product direction; it should be used to score the
security backlog once real user input exists.

## Current repository capabilities

| Area | What exists | Evidence |
|---|---|---|
| Authentication | PBKDF2 passwords, signed expiring tokens, HttpOnly session cookie, logout denylist, login throttling, trusted-proxy-aware client IP | `backend/app/security.py`, `backend/app/services/login_throttle.py`, ADR-012 |
| Authorization | Admin/manager/employee roles, folder ACLs, document ACLs, deny-wins rules, retrieval filtered before ranking, MCP parity | `backend/app/services/authorization.py`, ADR-017 |
| Document ingestion | PDF, DOCX, TXT, Markdown, HTML, CSV; size and parser caps; overlapping chunks; deduplication; background indexing jobs | `backend/app/ingestion.py`, `backend/app/indexing.py` |
| Document lifecycle | Current/superseded revisions, linear revision history, replace-on-upload, authorization-filtered history | ADR-007, ADR-021 |
| Retrieval | Local embeddings, hybrid vector/lexical scoring, query preprocessing, per-part retrieval, evidence selection, threshold, closest-passage fallback | `backend/app/services/retrieval.py`, `backend/app/evidence.py`, ADR-006, ADR-015 |
| Generation | Local Ollama by default, deterministic test provider, optional per-user cloud keys in CLOUD mode, citations built server-side | `backend/app/llm.py`, `backend/app/rag.py` |
| RAG safety | Instruction quarantine, untrusted-data framing, answer-support check, explicit no-context response, audit events | `backend/app/prompt_safety.py`, `backend/app/rag.py` |
| Agent | Read-only `search_documents` and `calculate`; approval-gated `create_file`; no web-search, page-reading or browser tools | `backend/app/services/agent.py`, `backend/app/services/tools.py` |
| MCP | Stdio server with scoped, revocable tokens and the same authorization predicate | `backend/app/mcp_server.py` |
| Audit | Security-relevant events, admin audit view, no query text in audit payloads, optional bounded retention | `backend/app/services/audit.py`, `backend/app/main.py` |
| Security domain | 18 tables for connectors, source records, assets/identifiers, vulnerabilities/advisories/patches, findings/observations/events, risk scores, remediation tasks, feedback and answer traces; row-bound encryption for sensitive free text | `backend/app/models.py`, migration `018_security_domain`, ADR-022 |
| Security assistant | Deterministic query planner and eight read-only tools, server-built typed citations, fact withholding, explainable `risk-v1`, scan summaries, triage, CSV export, HTTP and MCP parity | `backend/app/services/security_*.py`, `backend/app/security_api.py`, `backend/tests/test_security_integration.py` |
| Firewall telemetry | Administrator-only log import, deterministic detections, status/event/alert reads, acknowledge/reopen with audit, Overview/Alerts/Events/Import screens | `backend/app/services/firewall_*.py`, `backend/app/firewall_api.py`, `frontend/src/components/Firewall*.tsx`, ADR-029 |
| UI | Ask, Search, Documents, revision history, Assistant, group/direct chat, Security, Firewall, Admin, Settings | `frontend/src/components/` |
| Evaluation | Seven company datasets, real-Ollama and deterministic modes, repeats, rescoring, paired statistics, hardware fingerprint | `evaluation/`, `docs/evaluation/` |
| Deployment | Docker, SQLite or SQLCipher, single-process worker, local model runtime | `docker-compose.yml`, `backend/app/db.py`, ADR-020 |

This is a strong platform foundation. The missing work is domain-specific, not a rewrite of retrieval or
authorization.

## Gap analysis

| Capability | Gap at 2026-11-05 | State at 2026-11-18 | Next step |
|---|---|---|---|
| Vulnerability Q&A chatbot | No structured vulnerability, asset, CVE, patch, or finding data; no exact lookup tools | Implemented: deterministic planner and read-only tools, typed citations, HTTP and MCP read parity | Phase 1 demo/review (SA1-14) |
| Vulnerability summaries | No scan ingestion, batch summarization, finding model, or summary UI | Implemented: scan list/summary, deterministic server-composed answer and scan card | Validate with pilot analysts (SA2-11) |
| Remediation advisor | No trusted patch/advisory source, no recommendation schema, no ticket/export workflow | Partial: advisory/patch import and patch citations exist; recommendation and approval workflow do not | Phase 3 (SA3-1..3) |
| Risk prioritization | No CVSS/EPSS/KEV fields, asset criticality, exposure, business impact, or explainable score | Implemented: deterministic `risk-v1`, stored factors, queue, workup and CSV export | Analyst labels and ranking report (SA2-9/10) |
| Real-time threat alerts | No notification or event system | Not implemented as product alerting. The firewall workspace generates deterministic alerts from imported logs; there is no inbox, subscription or delivery | Phase 4, distinct from notification delivery |
| SIEM/EDR integration | No connectors, credentials, sync cursors, normalization, or backpressure | Not implemented. Firewall log upload is a bounded file import, not a connector | Phase 4 (SA4-1..) |
| Custom knowledge base | Documents, folders, revisions, ACLs, upload, search | Already implemented and reused for advisory/playbook/runbook text | Reuse; do not rebuild |
| Report generator | No scheduled reports, templates, distribution, or report history | Unchanged; the risk-queue CSV is an export, not a report system | Later |
| Feedback/training loop | No per-answer feedback capture, labeling queue, or model-improvement loop | Implemented through SA3-6: per-answer ratings/reasons/comments, encrypted answer traces with retention purge, and an administrator-only paged review queue with audited transitions; no model-training loop | Calibration and pilot evidence (SA3-8/9) |
| Asset inventory | No asset schema, ownership, criticality, or CMDB import | Implemented: assets and identifiers, folder ACL boundary, scanner upsert; no CMDB connector | Extend only for pilot needs |
| CVE/NVD/MITRE data | No feed ingestion, versioning, deduplication, or provenance | Implemented: CVE/advisory/patch snapshot import with provenance and idempotency; no live NVD or MITRE sync | Keep snapshots; add a connector only if the pilot requires it |
| Security-domain evaluation | No security QA set, CyberMetric integration, expert review, or red-team suite for advice | Implemented: frozen `security_v1` with calibration/heldout split, leak metrics and runner; heldout run outstanding | SA2-10; pilot evidence SA2-11 |
| Production scale | SQLite, in-process jobs, exact vector scan | Unchanged; single-process SQLite remains the deployment target | Phase 5 |

### The central architectural gap

**Update (2026-11-18).** The canonical tables and deterministic lookup tools described in this section now exist for
assets, findings, vulnerabilities, advisories and patches. The section is retained because it explains why the split
was necessary; the remaining SIEM/EDR integration gap is unchanged.

The implementation plan assumes CyberShadow already has asset inventory, a vulnerability scanner, and SIEM/XDR
modules. It did not. Adding those as real integrations is larger than adding the assistant itself. The assistant
cannot answer "which assets does this CVE affect?" or "what patch fixes this finding?" from free-text documents alone
with acceptable reliability. It needs canonical, structured records and deterministic lookup tools.

The right split is:

- **Structured facts** (CVE ID, CVSS, affected version, asset owner, patch ID, scan status) live in tables and are
  queried by code.
- **Narrative knowledge** (advisories, playbooks, vendor notes, incident write-ups) lives in documents and is retrieved
  with citations.
- **The model** explains, summarizes, and recommends, but does not invent or calculate exact facts.

## Reconciling the two documents

| Question | Implementation plan | Executive summary | Recommendation |
|---|---|---|---|
| First feature | Vulnerability Q&A | Smart Search | Treat Smart Search as already substantially built; the real gap is structured security search and exact lookup. Start with vulnerability Q&A. |
| Second feature | Vulnerability summaries | Custom alerts | Summaries come before alerts because alerts need integrations and operational ownership. |
| Prioritization method | Roadmap and backlog | Personas, analytics, RICE | Adopt the method, not the conclusions. Score the security backlog with real analyst input. |
| Delivery estimate | 4-6 people, 6 months, $150-300K | 1-6 sprint increments | The PDF estimate is a top-down product estimate, not a bottom-up repo estimate. A read-only MVP is smaller; a production integration program is larger. |
| Model strategy | RAG or fine-tuning; on-prem/cloud/hybrid | Not addressed | Start with RAG plus deterministic tools. Do not fine-tune before the data and evaluation exist. Local-first remains the default; optional BYOK already exists. |
| Build scope | Nine features | Six generic SaaS features | Build one vertical slice end to end, then expand. Do not build all nine in parallel. |

The executive summary's Smart Search recommendation is partly already satisfied: the repository has hybrid retrieval,
query decomposition, citations, and a benchmark. The remaining search gap is structured security data, not a new search
box. Its Alerts recommendation is premature: the repository has no event ingestion, notification delivery, or on-call
model.

## Recommended MVP: Vulnerability Knowledge Assistant

Target user: a security analyst triaging scanner findings.

Target questions:

- "What is CVE-2026-12345, and what does it affect?"
- "Which assets are affected by this finding?"
- "What patch or configuration change fixes it?"
- "Summarize the critical findings from this scan and explain the top three."
- "Why is this finding ranked above that one?"

MVP scope:

- Import one scanner export format (CSV or JSON) and one CVE/advisory snapshot.
- Normalize into asset, finding, CVE, and advisory records with source provenance.
- Keep the raw source record for audit and re-ingestion.
- Add read-only tools for exact lookup and affected-asset queries.
- Reuse the existing chat, citations, authorization, audit, and UI shell.
- Add a vulnerability answer view with finding and asset cards.
- Evaluate on a frozen synthetic security corpus with a held-out split and injection cases.

Out of scope for the MVP:

- Automatic patching or response actions.
- SIEM/EDR connectors.
- Real-time alerting.
- Fine-tuning.
- Multi-tenant SaaS.
- Dark-web or commercial threat feeds.
- Compliance certification.

## Phased roadmap

Effort assumes one to two backend engineers plus part-time security-analyst and design input. It is an estimate, not a
commitment.

### Phase 0: Scope, data contracts, and evaluation (2 weeks)

**Status (2026-11-18): engineering deliverables complete; sponsor/persona sign-off is not recorded in this repository.**

Deliverables:

- Pick the first scanner/CVE source and one pilot user group.
- Define canonical schemas: `Asset`, `Finding`, `Vulnerability`, `Advisory`, `Patch`, `SourceRecord`, `RiskScore`,
  `RemediationTask`, `Feedback`.
- Define authorization: map assets to folders/ACLs or introduce an asset ACL; decide the analyst role.
- Write ADRs for structured security data, connector boundaries, advisory-only remediation, and security evaluation.
- Build a synthetic corpus (for example 20 assets, 40 findings, 30 CVEs) and a 50-80-question benchmark with an
  answer key, near-miss questions, restricted assets, stale records, and prompt-injection documents. The detailed plan
  specifies 60-80 questions.
- Extend the threat model for security telemetry and remediation advice.

Exit criteria: signed-off schemas, threat model, benchmark, and a written decision on the first connector.

### Phase 1: Read-only vulnerability Q&A (4-6 weeks)

**Status (2026-11-18): implemented through SA1-13; demo/review (SA1-14) outstanding.**

Deliverables:

- Import scanner exports and CVE/advisory data into structured tables with provenance.
- Index advisory and playbook text for retrieval; keep exact fields in tables.
- Add read-only tools: `lookup_cve`, `get_finding`, `list_affected_assets`, `find_patch`.
- Extend the agent and MCP surface with the same authorization predicate.
- Add a vulnerability answer panel with citations, finding cards, and asset cards.
- Add tests for ACL bypass, stale data, missing CVE, conflicting advisories, and prompt injection.
- Run the benchmark on the real local model and publish the report.

Exit criteria: an analyst can answer the target questions with citations; restricted assets never appear; zero
unauthorized answers; benchmark accuracy and refusal quality are recorded.

### Phase 2: Scan summaries and explainable prioritization (4-6 weeks)

**Status (2026-11-18): implemented through SA2-8; SA2-9's ranking machinery is ready but awaits analyst labels.
Heldout/repeats (SA2-10), pilot (SA2-11) and go/no-go (SA2-12) are outstanding.**

Deliverables:

- Batch summary of a scan: top findings, affected assets, severity, exploit signals, and recommended next step.
- Deterministic risk score combining CVSS, exploit evidence, asset criticality, exposure, and data sensitivity.
- Explanation of every score factor; the model narrates but does not compute the score.
- Risk queue with filters, sorting, and export.
- Evaluation of ranking quality (precision@k, NDCG) and analyst agreement.

Exit criteria: an analyst can triage a scan from one view; score explanations are accepted by pilot analysts; no
automatic action is taken.

### Phase 3: Remediation advisor and feedback loop (4-6 weeks)

**Status (2026-12-17): partially implemented. Advisory/patch import and SA3-4..6 (feedback capture, encrypted answer
traces with retention purge, and the administrator-only review queue) exist; remediation recommendation and
approval/export workflows, calibration and evaluation remain.**

Deliverables:

- Ingest trusted vendor advisories and internal remediation playbooks.
- Recommend patches/configuration changes with citations, prerequisites, validation steps, and confidence.
- Reuse the signed-approval pattern for creating a ticket or exporting a remediation task; never execute a change.
- Capture per-answer feedback (useful/not useful, corrected answer, reason) with provenance.
- Add a review queue for low-confidence or disputed answers.

Exit criteria: every recommendation is cited and human-approved; pilot analysts report time saved; feedback is stored
without leaking sensitive content.

### Phase 4: Alert triage and SIEM/EDR integration (6-8 weeks)

**Status (2026-11-18): not started. The firewall telemetry workspace is adjacent tooling, not a SIEM/EDR connector.**

Deliverables:

- One read-only SIEM/EDR connector with allow-listed endpoints, secret storage, sync cursors, and backoff.
- Normalize alerts, correlate them to assets and findings, and deduplicate.
- Alert triage assistant: summarize, explain, link evidence, and suggest next steps; no automatic response.
- Background sync, incremental ingestion, rate limits, observability, and retention policy.
- Extend authorization and audit to alert records.

Exit criteria: pilot on one alert source; ingestion lag and p95 latency meet agreed targets; no unauthorized alert
access; analysts can triage faster than the manual baseline.

### Phase 5: Hardening and pilot (4-6 weeks)

**Status (2026-11-18): not started.**

Deliverables:

- Move to PostgreSQL/pgvector or Qdrant if scale requires it; add a durable job queue.
- Red-team the system: prompt injection in advisories, ACL bypass, secret leakage, malicious CVE text, SSRF, and
  approval replay.
- Load and cost test; document retention, backup, and recovery.
- Pilot with a small analyst group; measure MTTD/MTTR, critical-vulnerability SLA closure, time saved, accuracy, and
  satisfaction.

Exit criteria: go/no-go decision with measured results, not a demo.

Total: roughly 24-32 weeks for one vertical slice through pilot, with a small team. The implementation plan's six-month
timeline is plausible only for a narrower MVP; the full nine-feature plan is a multi-quarter program.

## Success metrics

Product and analyst outcomes:

- MTTD and MTTR, with a baseline measured before launch.
- Percentage of critical/high findings remediated within SLA.
- Time saved per triage or investigation.
- Adoption: weekly active analysts and questions per analyst.
- Answer usefulness and analyst satisfaction.
- Expert-rated correctness and citation quality.
- Unauthorized answers, restricted-asset exposure, and injection leaks: target zero.

Retrieval and model quality:

- Answer-key accuracy on answerable questions.
- Correct no-answer/refusal rate on unanswerable questions.
- Recall@k, MRR, citation linkage, and evidence accuracy.
- Hallucination rate on structured facts, measured against the source record.
- Calibration of confidence and refusal behavior.

Operations:

- Ingestion lag and connector uptime.
- Retrieval and generation p50/p95 latency.
- Cost per query and per analyst.
- Audit coverage for answers, tool calls, approvals, and connector syncs.

## Architecture decisions (recorded)

**Status (2026-11-18): decisions 1-7 are recorded in ADR-022 to ADR-029. Decision 8 remains the local-first default.**

1. **Structured plus unstructured data.** Do not force exact facts into embeddings. Use tables for facts and retrieval
   for narrative, with a shared provenance model.
2. **Deterministic tools first.** CVE lookup, affected assets, patch mapping, and risk scoring are code paths. The model
   explains their output.
3. **Authorization model.** Assets need an owner and an ACL story. Reuse folder/document ACLs where possible, but do not
   assume a document ACL is an asset ACL.
4. **Connector boundary.** Connectors are read-only, allow-listed, credential-isolated, rate-limited, audited, and
   replaceable. They must not become a general egress path.
5. **Advisory-only remediation.** The assistant may recommend and draft, but a human approves any ticket, export, or
   change. Reuse the existing signed-approval pattern.
6. **Evaluation before prompts.** Build the frozen security benchmark before tuning prompts or adding rules. Keep a
   held-out split.
7. **Deployment path.** SQLite is fine for the prototype; plan PostgreSQL/pgvector or Qdrant before multi-analyst pilot
   with real telemetry.
8. **Model strategy.** Local-first RAG plus tools; optional BYOK already exists. Fine-tuning is a later experiment only
   if evaluation shows a persistent gap that RAG and tools cannot close.

## Risks and mitigations

| Risk | Mitigation |
|---|---|
| The assistant invents a CVE, patch, or affected asset | Exact facts come from deterministic lookups; the model must cite the source record; answer-support and refusal checks remain. |
| The plan assumes missing security modules | Phase 0 explicitly chooses the first data source and builds the minimum schema; do not claim integrations that do not exist. |
| Sensitive telemetry leaks to a model provider | Local-first default; optional BYOK is per-user, acknowledged, encrypted, and audited; no raw telemetry in prompts unless necessary. |
| Asset ACLs are weaker than document ACLs | Design asset authorization in Phase 0; test restricted assets in Phase 1; use deny-wins and pre-ranking filters. |
| Connector credentials or egress are abused | Read-only allow-listed connectors, secret storage, no arbitrary URLs, rate limits, audit by host/connector. |
| Prompt injection in advisories or scanner text | Reuse the instruction quarantine and untrusted-data framing; add security-corpus injection cases; never let retrieved text trigger tools. |
| Analysts over-trust the assistant | Show citations, confidence, provenance, and "advisory only" language; require human approval for actions; capture feedback. |
| Small model quality is insufficient | Use tools and structured data for facts; evaluate larger local models and BYOK; do not hide accuracy limits. |
| Scope creep across nine features | One vertical slice, explicit non-goals, phase exit criteria, and a go/no-go review after each phase. |
| The generic executive summary drives the roadmap | Use its method, not its conclusions; validate with real analyst interviews and usage data. |

## What not to build yet

- Autonomous patching, isolation, or account disablement.
- A SIEM/EDR replacement or a general log lake.
- Fine-tuning on customer data.
- Real-time alert delivery before alert ingestion and ownership exist.
- A multi-tenant SaaS control plane.
- A mobile app, localization, or Zapier integration from the executive summary; none is tied to the security use case.
- Dashboards with no decision behind them.

## Open questions

- Which scanner and export format is first?
- Which SIEM/EDR, if any, is in scope for the pilot?
- Who are the pilot analysts, and what does their current triage workflow look like?
- Is the product internal-only or customer-facing?
- What data residency, retention, and deletion requirements apply to security telemetry?
- Is there an authoritative asset/CMDB source, and who owns asset criticality?
- What is the baseline MTTD/MTTR, and how will it be measured?
- Is there budget for a larger local model or cloud inference, or must the pilot stay on the current laptop-class runtime?
- Which answer would analysts trust enough to act on, and what evidence must accompany it?

## Bottom line

The repository is a good foundation for a security assistant because it already solves authorization, grounded
retrieval, citations, safe tool use, audit, and evaluation. The missing piece is the security domain: structured data,
connectors, risk logic, and analyst workflow. Build that domain one narrow slice at a time. Treat the implementation
plan as a product vision, the executive summary as a prioritization method, and the current codebase as the constraint
that determines the order.
