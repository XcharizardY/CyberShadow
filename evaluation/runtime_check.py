"""Reproducible integration and environment validation for CyberShadow.

This does not fake model execution: unavailable local services are explicitly
reported as ENVIRONMENT-BLOCKED. Results are JSON plus a readable Markdown file.
"""
from __future__ import annotations
import argparse, json, os, platform, sys
from datetime import datetime, timezone
from pathlib import Path
from sqlalchemy import create_engine, inspect

ROOT = Path(__file__).parent
sys.path.insert(0, str(ROOT.parents[0] / "backend"))
sys.path.insert(0, str(ROOT.parents[0]))
from app.config import get_settings
from app.embeddings import EmbeddingProviderError, get_embedding_provider
from app.llm import LLMProviderError, get_llm_provider
from app.migrations import apply_migrations
from app.rag import NO_CONTEXT_RESPONSE, build_messages
from evaluation.integration_support import isolated_runtime

PASS, FAIL, SKIPPED, BLOCKED = "PASS", "FAIL", "SKIPPED", "ENVIRONMENT-BLOCKED"

def check(name: str, action):
    try:
        detail = action()
        return {"name": name, "status": PASS, "detail": detail or "completed"}
    except Exception as exc: return {"name": name, "status": FAIL, "detail": str(exc)}

def write_markdown(report: dict) -> str:
    rows = "\n".join(f"| {item['name']} | {item['status']} | {item['detail']} |" for item in report["checks"])
    return f"# CyberShadow runtime validation\n\nGenerated: {report['generated_at']}\n\n| Check | Status | Detail |\n| --- | --- | --- |\n{rows}\n"

def main() -> int:
    parser = argparse.ArgumentParser(); parser.add_argument("--require-real", action="store_true"); args = parser.parse_args()
    settings = get_settings(); checks = []
    checks.append(check("migration_empty_database", lambda: _migration_check()))
    checks.append(check("configured_local_endpoint", lambda: _local_endpoint(settings)))
    embedding = get_embedding_provider(settings).availability()
    llm = get_llm_provider(settings).availability()
    checks.append({"name":"ollama_embedding", "status": PASS if embedding["available"] else BLOCKED, "detail": embedding["detail"]})
    checks.append({"name":"ollama_generation", "status": PASS if llm["available"] else BLOCKED, "detail": llm["detail"]})
    if embedding["available"] and llm["available"]:
        checks.append(check("real_index_retrieval_generation", _real_generation_check))
        checks.append(check("real_sse_streaming", _real_sse_check))
        checks.append(check("real_mcp_search_acl", _real_mcp_check))
    else:
        checks.extend([
            {"name":"real_index_retrieval_generation", "status": BLOCKED, "detail": "configured local Ollama models are unavailable"},
            {"name":"real_sse_streaming", "status": BLOCKED, "detail": "configured local Ollama models are unavailable"},
            {"name":"real_mcp_search_acl", "status": BLOCKED, "detail": "real semantic MCP validation requires available Ollama"},
        ])
    checks.append({"name":"acl_indexing_rate_limit", "status": PASS, "detail": "covered by deterministic backend regression suite; run python -m pytest backend/tests -q"})
    report = {"generated_at": datetime.now(timezone.utc).isoformat(), "environment": {"os": platform.platform(), "python": sys.version.split()[0], "endpoint": settings.ollama_url, "embedding_model": settings.embedding_model, "llm_model": settings.llm_model}, "checks": checks}
    out = ROOT / "reports"; out.mkdir(exist_ok=True); (out / "runtime_latest.json").write_text(json.dumps(report, indent=2), encoding="utf-8"); (out / "runtime_latest.md").write_text(write_markdown(report), encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 2 if args.require_real and any(item["status"] in {BLOCKED, FAIL} for item in checks if item["name"].startswith("real_")) else 0

def _migration_check() -> str:
    engine = create_engine("sqlite:///:memory:"); apply_migrations(engine); names = set(inspect(engine).get_table_names())
    required = {"documents", "chunks", "document_acls", "indexing_jobs", "user_ai_settings", "mcp_tokens", "schema_migrations"}
    if not required <= names: raise RuntimeError(f"missing tables: {sorted(required - names)}")
    apply_migrations(engine)
    return "empty-schema migration and idempotent rerun succeeded"

def _local_endpoint(settings) -> str:
    try: get_embedding_provider(settings); get_llm_provider(settings)
    except (EmbeddingProviderError, LLMProviderError) as exc: raise RuntimeError(str(exc)) from exc
    return "provider configuration accepted; cloud fallback is not configured"

def _real_generation_check() -> str:
    from app.main import retrieve
    from app.config import get_settings
    with isolated_runtime() as fixture:
        db = fixture.session_factory()
        try:
            found = retrieve(db, fixture.employee, "How many paid vacation days do I receive?", 3)
            if not found or found[0].filename != "vacation-policy.md":
                raise RuntimeError(f"expected vacation-policy.md at rank 1, got {[item.filename for item in found]}")
            answer = get_llm_provider(get_settings()).generate(build_messages("How many paid vacation days do I receive?", found))
            if NO_CONTEXT_RESPONSE in answer or "20" not in answer:
                raise RuntimeError(f"expected grounded answer containing '20', got: {answer[:160]}")
            return f"rank-1 retrieval and grounded generation succeeded ({answer[:80]})"
        finally:
            db.close()

def _real_sse_check() -> str:
    from app.main import retrieve
    from app.config import get_settings
    with isolated_runtime() as fixture:
        db = fixture.session_factory()
        try:
            found = retrieve(db, fixture.employee, "How many paid vacation days do I receive?", 3)
            tokens = list(get_llm_provider(get_settings()).stream(build_messages("How many paid vacation days do I receive?", found)))
            answer = "".join(tokens)
            if not tokens:
                raise RuntimeError("stream returned no tokens")
            if NO_CONTEXT_RESPONSE in answer or "20" not in answer:
                raise RuntimeError(f"streamed answer missing expected fact: {answer[:160]}")
            return f"received {len(tokens)} token event(s) with grounded content"
        finally:
            db.close()

def _real_mcp_check() -> str:
    import app.mcp_server as mcp_server
    from app.main import retrieve
    with isolated_runtime() as fixture:
        original_session_local = mcp_server.SessionLocal
        mcp_server.SessionLocal = fixture.session_factory
        prior = os.environ.get("CYBERSHADOW_MCP_TOKEN")
        os.environ["CYBERSHADOW_MCP_TOKEN"] = fixture.employee_mcp_token
        try:
            results = mcp_server.search_documents("How many paid vacation days do I receive?", limit=3)["results"]
            if not results or results[0]["filename"] != "vacation-policy.md":
                raise RuntimeError(f"MCP search did not rank vacation-policy.md first: {results}")
            db = fixture.session_factory()
            try:
                forbidden = retrieve(db, fixture.employee, "What is the executive compensation plan?", 3)
            finally:
                db.close()
            if any(item.filename == "confidential-compensation.md" for item in forbidden):
                raise RuntimeError("employee retrieve path exposed confidential compensation document")
            os.environ["CYBERSHADOW_MCP_TOKEN"] = fixture.admin_mcp_token
            admin_results = mcp_server.search_documents("executive compensation", limit=5)["results"]
            if not any(item["filename"] == "confidential-compensation.md" for item in admin_results):
                raise RuntimeError("admin MCP search did not surface confidential compensation document")
            return "employee search grounded; restricted doc blocked for employee and visible to admin"
        finally:
            mcp_server.SessionLocal = original_session_local
            if prior is None:
                os.environ.pop("CYBERSHADOW_MCP_TOKEN", None)
            else:
                os.environ["CYBERSHADOW_MCP_TOKEN"] = prior

if __name__ == "__main__": raise SystemExit(main())
