# CyberShadow runtime validation

Generated: 2026-11-23T15:49:00.486364+00:00

| Check | Status | Detail |
| --- | --- | --- |
| migration_empty_database | PASS | empty-schema migration and idempotent rerun succeeded |
| configured_local_endpoint | PASS | provider configuration accepted; cloud fallback is not configured |
| ollama_embedding | ENVIRONMENT-BLOCKED | Ollama unavailable: [WinError 10061] No connection could be made because the target machine actively refused it |
| ollama_generation | ENVIRONMENT-BLOCKED | Ollama unavailable: [WinError 10061] No connection could be made because the target machine actively refused it |
| real_index_retrieval_generation | ENVIRONMENT-BLOCKED | configured local Ollama models are unavailable |
| real_sse_streaming | ENVIRONMENT-BLOCKED | configured local Ollama models are unavailable |
| real_mcp_search_acl | ENVIRONMENT-BLOCKED | real semantic MCP validation requires available Ollama |
| acl_indexing_rate_limit | PASS | covered by deterministic backend regression suite; run python -m pytest backend/tests -q |
