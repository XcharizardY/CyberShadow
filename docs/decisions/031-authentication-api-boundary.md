# ADR-031: Authentication API boundary

**Status:** Accepted  
**Date:** 2026-11-26  
**Deciders:** Project owner and engineering

## Context

`backend/app/main.py` had grown into both the application composition root and the implementation site for authentication, account setup, password changes, external sign-in, and MCP-token routes. That mixed application startup with an independently testable API area and made the entry point harder to navigate.

The repository already uses FastAPI routers for administration, chat, firewall, and security endpoints. Authentication belongs at the same interface layer, while password hashing, session validation, and throttling remain in shared security services.

## Decision

- Put authentication and workspace identity HTTP routes and their request models in `backend/app/auth_api.py`.
- Keep `backend/app/main.py` responsible for application startup, middleware, shared routes, static UI serving, and router composition.
- Treat `auth_api` as interface layer 7 in the architecture fitness test. It may depend on lower-level configuration, database, model, security, and service modules; other interface routers must not depend on it.
- Keep the existing endpoint paths, request/response shapes, authentication rules, and session behavior unchanged during this extraction.

## Consequences

- Authentication routes can be found and reviewed without scanning the application entry point.
- Tests should exercise routes through the assembled application; module-level compatibility aliases are temporary composition conveniences, not new cross-interface dependencies.
- Further route extractions should follow one domain at a time, with the architecture fitness test updated in the same change.
- The application remains a single FastAPI process and deployment; this change does not add services or alter persistence.

## Verification

- Focused authentication and account API tests.
- Architecture fitness test, including the no-import-cycle and layer-boundary checks.
- Related API tests and the backend suite before treating the extraction as complete.
