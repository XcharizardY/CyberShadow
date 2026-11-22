# CyberShadow Product Roadmap

Status: product direction, 2026-11-22.

CyberShadow supports two installation-level workspace types. **Personal** is an offline workspace where AI works with local files. **Company** is a shared workspace served on a company LAN, with user accounts, shared files, chat and an agent that can search and read public web pages. The security assistant remains a focused product workstream under this roadmap.

## Workspace types

| | Personal | Company |
|---|---|---|
| Intended setting | One person using CyberShadow on their own machine | Coworkers using a shared CyberShadow installation on a company LAN |
| AI context | Local files the signed-in user may read | Authorized company files and, when requested, public web results and pages |
| Accounts and sharing | Local account for the workspace owner | Individual user accounts, groups and shared folders |
| Chat | Personal assistant | Company group and direct chat under existing membership rules |
| Internet access | No web search or page-reading tools | Web search and bounded public-page reading through company network egress |
| Model default | Locally hosted model | Locally hosted model; web access does not require sending files to a model provider |

Workspace type is chosen once per installation and is separate from deployment mode (`LOCAL`, `ON_PREMISES` or `CLOUD`) and user roles. New configurations select `PERSONAL`; a Personal workspace requires `CYBERSHADOW_MODE=LOCAL`. For a legacy installation without `CYBERSHADOW_WORKSPACE_TYPE`, LOCAL mode infers Personal and ON_PREMISES/CLOUD infer Company. The company-network Compose profile explicitly selects `COMPANY`.

### Company account levels

- Standard accounts use the existing workspace roles: **admin**, **manager** or **employee**. These control company administration and are not file access tiers.
- Temporary accounts use one of four file roles and an explicit expiry time: **viewer** (read), **freelancer** (contribute), **intern** (read), or **manager** (manage folder sharing). A temporary account keeps the employee workspace role, so a temporary file manager cannot administer users or promote accounts.
- A temporary role is a workspace-wide maximum file permission. It is capped at that role even when a folder or group grants a higher level; explicit deny rules still block access. Expiry blocks HTTP and MCP authentication. Extending the expiry revokes existing sessions so the account must sign in again.
- Temporary accounts cannot issue or use MCP tokens; download, print and ordinary clipboard actions are also disabled in the app. Their app views carry a repeating account watermark, and the view is obscured when the app window loses focus. They can still read files they have access to. Because the browser has to receive file text to display it, these controls deter casual copying and can identify shared captures, but cannot prevent all screenshots, browser developer-tools/API extraction, OCR or manual transcription. Use trusted devices and network controls for sensitive files.
- A temporary user's file-content change is staged as an encrypted proposal. It does not enter the live library or search index until a different user with read access to the affected file approves it. A new-file proposal can be approved by someone who can read the destination folder. Rejection erases the staged upload. The requester cannot approve their own change. Folder ACL changes remain governed by the temporary role's permission cap.
- Company admins can permanently remove an inactive account after its direct-chat and file-change history is clear. The last active admin and the signed-in administrator cannot be removed. Deactivation remains available when records must be retained; audit history is preserved on account deletion.

## Privacy and network boundary

- Personal AI requests stay on the machine and use only documents the user can read. The workspace refuses web tools.
- Company web search sends the current user message, limited to 500 characters, to DuckDuckGo. It does not attach document passages or prior assistant history to the search request. Users see this disclosure in the Assistant before sending a request.
- Company page reading uses bounded server-side HTTPS GET requests by default. It rejects local, private, link-local, reserved and metadata addresses, pins validated DNS answers, validates redirect targets, accepts text pages only, and limits time, response size, redirects and pages per run. Operators can configure a host list to further restrict public page reads.
- Search results and page content are untrusted. They cannot change the agent's instructions or authorize file writes. The agent cannot use browser credentials, sign in, click, submit forms, download files or execute page scripts.
- Company web requests leave the LAN. The operating system or network firewall controls outbound access. Docker Compose does not enforce an egress policy by itself. Administrators should configure firewall rules for the intended search service and public web destinations.
- Cloud AI is a separate setting. It remains off by default and its existing user acknowledgment continues to apply if an administrator enables it.

## Delivery roadmap

### 1. Workspace identity and product framing

Implemented in this slice: Personal/Company workspace configuration, deployment-status reporting, a visible workspace label, user-facing web-search disclosure, and this product-level roadmap. The Product brief and README describe the same two workspace types. Existing deployments without the new setting default to Personal.

Acceptance: the signed-in UI and `/api/v1/system/status` report the configured or legacy-inferred workspace type; invalid values and Personal with a non-LOCAL runtime mode fail configuration validation; the Company Compose profile selects Company; the existing security-assistant plans remain linked as a separate workstream.

### 2. Personal offline workspace

**Status: implemented.** Personal workspaces require LOCAL mode, use local model endpoints, and do not accept cloud AI keys or external sign-in providers. Agent tool discovery omits web search and page reading, and the reader itself rejects Personal workspaces even if the web flag is forced on. The sign-in page now describes the Personal local-only boundary and distinguishes it from a shared Company workspace.

Preserve local file ingestion, authorized retrieval, citations, and local model operation. The Personal workspace must refuse agent web search and page reading, including when web tools are accidentally enabled in its environment.

Acceptance: with internet access blocked, Personal can answer from readable local files. No cloud-model, web-search or page-reading request occurs. Folder and role access checks remain enforced before content reaches the model. The Personal web-tool boundary is covered by `backend/tests/test_agent_api.py`, `backend/tests/test_web_read.py` and `backend/tests/test_system_status.py`.

### 3. Company LAN workspace

Build on existing authentication, user and group management, folder sharing, file library, and chat. Let administrators create permanent admin/manager/employee accounts and time-limited viewer/manager/freelancer/intern accounts with clear expiry and approval. Optional Google and generic OpenID Connect sign-in lets users authenticate through a company provider; an administrator must provision the account and matching email first, and provider claims never assign roles. Serve the company UI through the TLS reverse proxy while keeping the API on the private Compose network. Keep the local model as the default and report runtime mode separately from workspace type.

Acceptance: password sign-in and configured Google/OIDC sign-in use the same account, role and expiry checks; Personal exposes no external providers; unverified or unprovisioned identities are denied; and changing an account email unlinks prior provider identities and revokes sessions. Multiple accounts can use the same installation, temporary access expires across HTTP and MCP, temporary accounts cannot issue or use MCP tokens, users with temporary access cannot use app download, print or standard clipboard controls, their views are watermarked and obscured while the app is out of focus, and file-content changes stay staged until another authorized reader approves them. Account holders can see pending/approved/rejected/expired state, permissions apply consistently to file reads and retrieval, chat membership changes take effect immediately, and the Company identity and web-access state are visible to signed-in users. These browser controls deter casual copying but cannot guarantee against screenshots or direct browser/API extraction.

### 4. Company web agent

Add public web search and page reading to the existing assistant tool loop. Search uses the user's current message as its query so retrieved document text and prior tool output cannot be placed in the outbound search request. Search results can be read through the same bounded public-page fetcher. Keep audit records to tool name, host and outcome, without storing query text or page content.

Acceptance: search and page failures are reported as recoverable tool errors; results and pages are labelled as untrusted; private-network and metadata targets are refused even when returned by a search provider; audit events omit search queries, URL paths, secrets and content; Personal workspaces cannot invoke either tool.

### 5. Company network readiness

**Runbook documented; pilot-host evidence remains an operator gate.** The [Company LAN readiness runbook](../operations/company-lan-readiness.md) now gives the operator a preflight, firewall and TLS validation steps, secret-recovery expectations, an isolated encrypted-backup restore rehearsal, user-lifecycle checks, a go/no-go record and recovery actions. Compose-level networking alone is not evidence of host egress enforcement.

Acceptance: on the actual pilot host, a deployment review records LAN-only inbound access to the company UI, private API exposure, the chosen outbound policy, verified TLS trust on a managed client, successful backup recovery with both encryption keys, and a documented response when the search provider or local model is unavailable. Until that evidence exists for a host, do not treat the Company deployment as ready for sensitive data.

## Related work

- The [AI security-assistant gap analysis](security-assistant-gap-analysis.md) and [detailed implementation plan](security-assistant-implementation-plan.md) are one domain workstream, not the top-level product roadmap.
- The [company library security setup](../company-library-security.md), [company chat](../company-chat.md) and [deployment instructions](../operations/deployment.md) describe existing Company capabilities and operational requirements.
- The [privacy](../security/privacy.md) and [threat model](../security/threat-model.md) documents remain the security sources of truth and should stay aligned with the workspace boundary.
