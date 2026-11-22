# AI implementation evaluation

The initial implementation provides a coherent local prototype: authentication, coarse role authorization, ingestion, local retrieval, citations, audit trail, MCP stdio access, UI, tests, and an offline benchmark scaffold. It needs human review before any production deployment.

Known defects/weaknesses include coarse roles rather than group/document ACLs, no Alembic migrations, no Ollama-backed generation yet, no background watcher/indexing queue, no streaming output, no virus scanning/rate limits, and baseline vector quality. The benchmark is intentionally small and synthetic. Future evaluation should record real test coverage and benchmark outcomes after each substantial change.

Phase 2 added Ollama-backed embedding/generation and SSE implementation, but Phase 3 found no Ollama or Docker installation on this host. Real model claims remain unverified. The deterministic `company_v1` benchmark deliberately exposes a paraphrase miss (Recall@3 0.8571), illustrating why its results must not be described as semantic-model quality.

> **Update, 2026-10-20.** The unverified state above is closed on this host: Ollama (`llama3.2:3b` + `nomic-embed-text`) is installed and serving, `python -m evaluation.runtime_check` passes all 8 checks (migrations, endpoint config, both models, real index/retrieval/generation, real SSE with grounded tokens, real MCP role ACL), and `company_v4` has been measured on the real model with `scripts/evaluation/compare.ps1` — current numbers in [results for company_v4](results-company-v4.md). The `company_v1` sentence stays true: its deterministic benchmark measures fixed-vector behavior, not the local model.
