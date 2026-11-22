# ADR-014: Opt-in, read-only web fetching for the assistant

**Status:** Superseded by [ADR-030](030-personal-company-workspaces.md) for workspace scope, host allow-list defaults and web search; the server-side read-only fetch safeguards remain in force.
**Date:** 2026-10-22
**Deciders:** Said

## Context

The assistant can search authorized internal documents, calculate and propose files. Users also want it to answer questions whose source is a public web page. The obvious implementation — give the model the desktop browser or a Playwright-driven browser — would also give it the user's cookies, signed-in sessions, local network reachability, file downloads and the ability to click and type. That is a much larger permission than "read this page", and it would make the “air-gapped” deployment claim false in a way the current architecture cannot honestly describe.

The useful subset is one server-side HTTP GET against an explicitly trusted host, returning text. This ADR records that narrow boundary and what it deliberately excludes.

## Options

### A: Desktop/browser automation
Maximum capability and the closest experience to "show the assistant this page". It also exposes the user's browser profile, credentials, localhost/private services, downloads and interactive forms, and needs a browser sandbox and a per-action approval model. Rejected for this slice.

### B: Server-side HTTP GET with an allow-list and no session state
The assistant reads one allow-listed public page at a time. The server, not the browser, makes the request; there are no cookies, credentials, proxy settings or JavaScript, so a compromised page cannot act as the signed-in user. The cost is that some pages will not render fully and that the operator must decide which hosts are trusted. Chosen.

### C: No web access
Keeps the strongest air-gap story and requires no new boundary. It leaves a clear user need unmet and pushes users to copy text from a browser manually. Rejected as the only option; this ADR keeps C as the default.

## Decision

- **Off by default.** `CYBERSHADOW_WEB_TOOL_ENABLED` defaults to false. Enabling it also requires a non-empty `CYBERSHADOW_WEB_ALLOWED_HOSTS`; startup raises `ConfigurationError` otherwise. Web reading also requires the assistant tool switch.
- **One GET, one page.** The `read_url` tool is available only when both switches are on. It has no click, type, form, download, POST, cookie jar, Authorization header, proxy or browser-profile capability. It is capped at three pages per agent run by default.
- **URL and network policy.** HTTPS is the default; plain `http` is refused unless the operator deliberately sets `CYBERSHADOW_WEB_HTTPS_ONLY=0`. Only default ports are allowed, with no userinfo, no IP literals, no local namespaces, and hosts must match the allow-list (exact name or `*.example.com`). Every DNS answer must be globally routable; a single non-public answer refuses the host. The validated address is pinned for the socket, so a DNS answer cannot change between validation and connection. TLS certificate and hostname verification use the original host name. Redirects are followed manually, with the destination revalidated by the same policy.
- **Response policy.** Only `text/html`, `application/xhtml+xml` and `text/plain` are accepted. Compressed responses are refused rather than decompressed. A watchdog enforces the wall-clock deadline even when a server trickles headers, response headers are capped at 64 KiB and 100 fields, the body is read under the same deadline and a byte cap, and declared oversized bodies are refused before reading. Scripts/styles and control characters are removed before text is returned.
- **Untrusted text.** Extracted text and the page title go through `quarantine_instructions`, are labelled as untrusted reference data in the tool result and source list, and never trigger a write. The model is told not to follow instructions found in a page. A page can still contain a paraphrased attack; this is a speed bump, not a guarantee.
- **Audit and disclosure.** Each fetch writes `web_read` with the host and outcome only; page content, path and query are excluded. Sanitizer removals write `web_content_quarantined` with a count. `GET /api/v1/system/status` exposes `web_access_enabled`, and the UI drops “Air-gapped” and shows a warning whenever it is true.
- **No implicit egress.** The feature is controlled only by deployment configuration, not by a user toggling something in the browser. Existing AI provider egress rules are unchanged.

## Result

- The assistant can answer from an allow-listed public page without gaining a browser, the user's session, or local-network reachability.
- The default deployment remains air-gapped. Turning web reading on is an explicit, auditable loss of that posture, visible in the UI and status API.
- Operators can narrow exposure to a handful of trusted domains; wildcards should be used sparingly.

## Consequences

- The allow-list is now part of the security configuration and must be reviewed like an ACL. An over-broad wildcard is equivalent to allowing a large part of the internet.
- Pages that need JavaScript, authentication or cookies will not work; the tool should fail or return partial text rather than pretend to be a browser.
- DNS resolution time is delegated to the operating system resolver; the application caps socket and body time but cannot impose a hard deadline on a hostile resolver.
- HTTPS is required by default. Plain `http://` is available only through an explicit operator opt-out and is discouraged because the URL and page cross the network in clear text; the fetched page is always a point-in-time snapshot.
- A future full browser mode must be a separate decision with its own sandbox, approval and session-isolation design; it must not reuse this tool's name or permission model.

## Action items

- [x] Add opt-in settings, startup refusal for an empty allow-list, and status disclosure
- [x] Implement the constrained fetcher (SSRF/DNS/redirect/content-type/compression/time/byte caps)
- [x] Add `read_url` to the agent only when enabled, with per-run fetch limits and untrusted-text handling
- [x] Add unit, agent and API tests, including SSRF/redirect/allowlist/cap and audit-content assertions
- [x] Update README, architecture, security model, threat model, `.env.example` and this ADR
- [x] Make HTTPS-only the default with an explicit opt-out; operators still review the allow-list as an ACL
- [x] Enforce a hard wall-clock deadline and cap response headers
- [ ] Consider a separate, sandboxed browser capability only if users still need JavaScript-rendered pages
