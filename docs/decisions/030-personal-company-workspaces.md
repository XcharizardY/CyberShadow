# ADR-030: Personal and Company workspaces

**Status:** Accepted
**Date:** 2026-11-22
**Deciders:** Said

**Update 2026-12-03:** the Company web-search and page-reading tools described below were removed by [ADR-033](033-offline-only-assistant.md). The workspace-type boundary remains in force.

## Context

CyberShadow serves two operating settings: one person using local files without internet tools, and coworkers sharing files and chat on a company LAN with an internet-enabled assistant. Runtime mode currently controls model-provider and transport policy. User roles and file ACLs control authorization. Neither value alone describes which product experience an installation offers.

## Decision

- Add an installation-level `CYBERSHADOW_WORKSPACE_TYPE` with `PERSONAL` and `COMPANY`. It is independent of deployment mode and individual user roles.
- New configurations choose `PERSONAL`, which requires `CYBERSHADOW_MODE=LOCAL` and refuses web tools. The company-network Compose profile explicitly selects `COMPANY`.
- For backward compatibility, if the workspace type is absent, infer Personal from LOCAL mode and Company from ON_PREMISES or CLOUD mode. Operators can set the value explicitly to remove the inference.
- Expose the effective workspace type from `GET /api/v1/system/status` and display it in the signed-in UI.
- In Company workspaces, web search and page reading require `CYBERSHADOW_WEB_TOOL_ENABLED=1`. Search sends the current user message, capped at 500 characters, to the configured HTTPS search endpoint (DuckDuckGo HTML by default). The tool accepts no model-generated query argument, which prevents the model from copying retrieved documents or prior tool output into a search request.
- Page reading is bounded and public-only by default. It uses DNS/IP validation, address pinning, redirect revalidation and response caps. `CYBERSHADOW_WEB_ALLOWED_HOSTS` remains optional and narrows page-reading destinations when set. The host or network firewall is responsible for outbound egress policy.
- Keep cloud AI as a separate deployment feature. The Company workspace uses local inference by default. The web-search service receives the query, not retrieved file content.
- Company standard roles remain admin, manager and employee. Temporary viewer, freelancer, intern and manager accounts use the employee application role, a time-limited file-access tier and a required expiry. Temporary tiers cap file permission (viewer/intern = viewer, freelancer = contributor, manager = folder manager); explicit deny rules remain authoritative. A temporary folder manager cannot administer user accounts.
- Temporary account authentication stops at expiry for both the HTTP API and MCP. An administrator can extend an expiry; changing it revokes existing login and MCP sessions. Moving a temporary user to a standard role clears the temporary role and expiry.

## Consequences

- The product UI and status response distinguish workspace type from runtime mode.
- The company-network Compose profile has outbound web capability when enabled. Deployment instructions must call out the external search query and the need for host/network egress controls.
- Personal offline behavior is enforced in configuration validation and again at the web-tool service boundary.
- Existing LOCAL deployments infer Personal. Existing ON_PREMISES and CLOUD deployments infer Company until configured explicitly, preserving their existing web and BYOK deployments.
- Search results and page text remain untrusted inputs. Search and read audit events store host and outcome only, without queries, paths or content.
- Temporary account approval is required from someone with main access. The workflow must identify where approval occurs and which permanent roles are authorized to approve before this is considered complete.

## Verification

- Configuration tests cover explicit values, legacy inference, invalid workspace/runtime combinations, and web-tool enablement.
- Service tests cover public result extraction, instruction quarantine, unsafe result URLs, private-address refusal and Personal-mode refusal.
- Agent/API tests verify search uses only the current user message, ignores model-supplied search arguments, and omits query and page content from audit events.
- Frontend verification confirms the workspace label and web-search disclosure render in the Company UI.

## Clarification (2026-11-24)

A temporary tier only **caps** the folder level that ACL rules grant (viewer/intern = viewer, freelancer = contributor, manager = folder manager). It never grants access on its own: a temporary account sees a folder, its files, its security assets and its ACL screen only after an explicit allow rule, and an explicit deny still wins. The first implementation added the tier as a grant on every folder; `_effective_folder_access` now applies it as a cap only, with regression tests in `backend/tests/test_admin_api.py`.

## Product scope clarification (2026-11-26)

The product is now a Windows desktop app. The Company workspace is local to the current computer; the company-network Compose profile, browser UI deployment and LAN readiness runbook were removed. Company public-web tools, when enabled, are outbound assistant features and do not expose a hosted app.

## Product scope clarification (2026-11-27)

The Company workspace is now shared through a central HTTPS server so employees can connect from different computers using the CyberShadow desktop app. Personal remains local to one computer. See [ADR-032](032-shared-company-server.md) and [Company server operations](../operations/company-server.md). This supersedes the 2026-11-26 Company-local clarification.
