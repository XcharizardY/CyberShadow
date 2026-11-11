"""Tests for server-sent event responses and the scoped MCP interface."""

import json
import os
import uuid
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

os.environ["CYBERSHADOW_DATABASE_URL"] = "sqlite:///:memory:"
os.environ["CYBERSHADOW_EMBEDDING_PROVIDER"] = "deterministic"

import jwt
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from unittest.mock import patch

from app.db import get_db
from app.config import get_settings
from app.embeddings import DeterministicEmbeddingProvider
from app.ingestion import index_upload
from app.llm import LLMProviderError
from app.main import app
from app.migrations import apply_migrations
from app.models import AuditEvent, IndexingJob, McpToken, User
from app.rag import NO_CONTEXT_RESPONSE, Retrieved
from app.security import MCP_AUDIENCE, MCP_SCOPE, hash_password, issue_mcp_token, token_for, utcnow


@pytest.fixture()
def env():
    # Use a distinct database for each test: application-level tests elsewhere
    # may have initialized the module-global engine before this module loads.
    get_settings.cache_clear()
    test_engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    session_local = sessionmaker(bind=test_engine, autoflush=False, autocommit=False)
    apply_migrations(test_engine)
    db = session_local()
    user = User(username="employee", password_hash=hash_password("employee-password-12"), role="employee")
    db.add(user)
    db.commit()
    db.refresh(user)
    provider = DeterministicEmbeddingProvider()
    vacation, _ = index_upload(db, "vacation-policy.md", "text/markdown", b"Every employee receives 20 paid vacation days.", "HR", ["employee"], provider)
    payroll, _ = index_upload(db, "payroll.md", "text/markdown", b"Executive payroll bonus schedule is confidential.", "Finance", ["admin"], provider)
    token = token_for(user)
    mcp_token, _ = issue_mcp_token(user, db)
    vacation_id, payroll_id = vacation.id, payroll.id
    db.close()

    import app.mcp_server as mcp_module
    original_session_local = mcp_module.SessionLocal

    def override_db():
        session = session_local()
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db] = override_db
    mcp_module.SessionLocal = session_local
    try:
        with TestClient(app) as test_client:
            yield SimpleNamespace(client=test_client, token=token, mcp_token=mcp_token, session=session_local, vacation_id=vacation_id, payroll_id=payroll_id, mcp=mcp_module)
    finally:
        app.dependency_overrides.clear()
        mcp_module.SessionLocal = original_session_local
        test_engine.dispose()


def _events(response):
    return [block for block in response.text.split("\n\n") if block.strip()]


def _data(block):
    return json.loads(block.split("data: ", 1)[1])


def test_chat_stream_emits_citations_tokens_and_done(env):
    with patch("app.main.get_llm_provider") as provider_factory:
        provider_factory.return_value.stream.return_value = iter(["You receive ", "20 days."])
        response = env.client.post("/api/v1/chat/stream", headers={"Authorization": f"Bearer {env.token}"}, json={"query": "How many vacation days?", "limit": 3})
    assert response.status_code == 200
    events = _events(response)
    assert any(block.startswith("event: citations") for block in events)
    assert any(block.startswith("event: done") for block in events)
    assert "20" in "".join(_data(block) for block in events if block.startswith("event: token"))
    first_citations = _data(next(block for block in events if block.startswith("event: citations")))
    assert len(first_citations) <= get_settings().llm_context_limit  # only what the model saw is cited


def test_chat_stream_refusal_is_json_encoded_and_uncited(env):
    response = env.client.post("/api/v1/chat/stream", headers={"Authorization": f"Bearer {env.token}"}, json={"query": "quantum xylophone zeppelin", "limit": 3})
    events = _events(response)
    assert _data(next(block for block in events if block.startswith("event: citations"))) == []
    assert _data(next(block for block in events if block.startswith("event: token"))) == NO_CONTEXT_RESPONSE


def test_chat_declined_by_model_returns_no_citations(env):
    with patch("app.main.get_llm_provider") as provider_factory:
        provider_factory.return_value.generate.return_value = NO_CONTEXT_RESPONSE
        body = env.client.post("/api/v1/chat", headers={"Authorization": f"Bearer {env.token}"}, json={"query": "How many vacation days?", "limit": 3}).json()
    assert body["citations"] == []
    assert body["considered"] and body["considered"][0]["filename"] == "vacation-policy.md"


def test_chat_citations_match_prompt_context(env):
    with patch("app.main.get_llm_provider") as provider_factory:
        provider_factory.return_value.generate.return_value = "You receive 20 days."
        body = env.client.post("/api/v1/chat", headers={"Authorization": f"Bearer {env.token}"}, json={"query": "How many vacation days?", "limit": 5}).json()
    assert [c["filename"] for c in body["citations"]] == ["vacation-policy.md"]


def test_chat_uses_the_deterministic_threshold_rule_before_calling_the_model(env, monkeypatch):
    policy = "Purchases from 5,000 to 50,000 SAR need director approval and two quotes."
    monkeypatch.setattr("app.main.retrieve", lambda *args, **kwargs: [Retrieved(1, "procurement.md", 1, policy, .9)])
    with patch("app.main.get_llm_provider") as provider_factory:
        response = env.client.post(
            "/api/v1/chat", headers={"Authorization": f"Bearer {env.token}"},
            json={"query": "A purchase costs exactly 5,000 SAR. Which role approves it, and how many quotes are required?", "limit": 3},
        )
    body = response.json()
    provider_factory.assert_not_called()
    assert response.status_code == 200
    assert "director approval and two quotes" in body["answer"]
    assert body["generation_mode"] == "deterministic policy rule"
    assert [citation["filename"] for citation in body["citations"]] == ["procurement.md"]


def test_chat_composes_compound_procurement_and_nda_rules_without_calling_the_model(env, monkeypatch):
    evidence = [
        Retrieved(1, "finance/procurement-policy.md", 1,
                  "Purchases from 5,000 to 50,000 SAR need director approval and two quotes.", .9),
        Retrieved(2, "legal/nda-policy.md", 2,
                  "Only the Legal department may sign an NDA on behalf of the company.", .8),
    ]
    monkeypatch.setattr("app.main.retrieve", lambda *args, **kwargs: evidence)
    with patch("app.main.get_llm_provider") as provider_factory:
        response = env.client.post(
            "/api/v1/chat", headers={"Authorization": f"Bearer {env.token}"},
            json={"query": "I want to buy a 20,000 SAR service, and the vendor must sign our NDA. Who approves the purchase, and who signs the NDA?", "limit": 3},
        )
    body = response.json()
    provider_factory.assert_not_called()
    assert response.status_code == 200
    assert "director approval" in body["answer"] and "Legal department" in body["answer"]
    assert {citation["filename"] for citation in body["citations"]} == {
        "finance/procurement-policy.md", "legal/nda-policy.md"
    }


def test_chat_stream_emits_deterministic_threshold_answer_without_model_call(env, monkeypatch):
    policy = "Purchases from 5,000 to 50,000 SAR need director approval and two quotes."
    monkeypatch.setattr("app.main.retrieve", lambda *args, **kwargs: [Retrieved(1, "procurement.md", 1, policy, .9)])
    with patch("app.main.get_llm_provider") as provider_factory:
        response = env.client.post(
            "/api/v1/chat/stream", headers={"Authorization": f"Bearer {env.token}"},
            json={"query": "Who approves a 5,000 SAR purchase?", "limit": 3},
        )
    events = _events(response)
    provider_factory.assert_not_called()
    token = _data(next(block for block in events if block.startswith("event: token")))
    assert "director approval and two quotes" in token
    assert any(block.startswith("event: done") for block in events)


def test_rate_limit_returns_429_not_500(env, monkeypatch):
    monkeypatch.setattr(get_settings(), "rate_limit_per_minute", 1)
    from app.main import rate_windows
    rate_windows.clear()
    headers = {"Authorization": f"Bearer {env.token}"}
    assert env.client.get("/api/v1/auth/me", headers=headers).status_code == 200
    limited = env.client.get("/api/v1/auth/me", headers=headers)
    assert limited.status_code == 429 and "X-Request-ID" in limited.headers
    rate_windows.clear()


def test_oversized_request_id_is_replaced(env):
    response = env.client.get("/health", headers={"X-Request-ID": "x" * 200})
    assert response.headers["X-Request-ID"] != "x" * 200


def test_mcp_search_requires_token(env, monkeypatch):
    monkeypatch.delenv("CYBERSHADOW_MCP_TOKEN", raising=False)
    with pytest.raises(PermissionError, match="CYBERSHADOW_MCP_TOKEN is not set"):
        env.mcp.search_documents("vacation days", limit=3)


def test_mcp_refuses_a_temporary_account_even_with_an_existing_token(env, monkeypatch):
    monkeypatch.setenv("CYBERSHADOW_WORKSPACE_TYPE", "COMPANY")
    get_settings.cache_clear()
    with env.session() as db:
        user = db.query(User).filter_by(username="employee").one()
        user.temporary_role = "viewer"
        user.expires_at = utcnow() + timedelta(days=1)
        db.commit()
    monkeypatch.setenv("CYBERSHADOW_MCP_TOKEN", env.mcp_token)
    with pytest.raises(PermissionError, match="Temporary accounts cannot use MCP"):
        env.mcp.search_documents("vacation days", limit=3)


def test_mcp_expired_token_gives_actionable_error(env, monkeypatch):
    settings = get_settings()
    expired = jwt.encode({"sub": "1", "aud": MCP_AUDIENCE, "scope": MCP_SCOPE, "exp": datetime.now(timezone.utc) - timedelta(minutes=1)}, settings.jwt_secret, algorithm=settings.jwt_algorithm)
    monkeypatch.setenv("CYBERSHADOW_MCP_TOKEN", expired)
    with pytest.raises(PermissionError, match="expired"):
        env.mcp.search_documents("vacation days", limit=3)


def test_mcp_search_returns_authorized_results_only(env, monkeypatch):
    monkeypatch.setenv("CYBERSHADOW_MCP_TOKEN", env.mcp_token)
    result = env.mcp.search_documents("How many vacation days?", limit=3)
    assert result["results"] and result["results"][0]["filename"] == "vacation-policy.md"
    assert result["has_more"] is False and result["next_offset"] is None
    everything = env.mcp.search_documents("executive payroll bonus confidential", limit=10)
    assert "payroll.md" not in {hit["filename"] for hit in everything["results"]}


def test_mcp_search_paginates(env, monkeypatch):
    monkeypatch.setenv("CYBERSHADOW_MCP_TOKEN", env.mcp_token)
    with env.session() as db:
        index_upload(db, "remote.md", "text/markdown", b"Remote work is allowed three days a week.", "HR", ["employee"], DeterministicEmbeddingProvider())
    first = env.mcp.search_documents("work days", limit=1)
    assert first["count"] == 1 and first["has_more"] is True and first["next_offset"] == 1
    second = env.mcp.search_documents("work days", limit=1, offset=first["next_offset"])
    assert second["results"][0]["document_id"] != first["results"][0]["document_id"]


def test_mcp_read_document_truncates_and_pages(env, monkeypatch):
    monkeypatch.setenv("CYBERSHADOW_MCP_TOKEN", env.mcp_token)
    page = env.mcp.read_document(env.vacation_id, offset=0, max_chars=10)
    assert page["truncated"] is True and page["returned_chars"] == 10 and page["next_offset"] == 10
    rest = env.mcp.read_document(env.vacation_id, offset=page["next_offset"], max_chars=5000)
    assert rest["truncated"] is False and (page["content"] + rest["content"]).startswith("Every employee")


def test_mcp_read_and_metadata_refuse_restricted_document(env, monkeypatch):
    monkeypatch.setenv("CYBERSHADOW_MCP_TOKEN", env.mcp_token)
    with pytest.raises(LookupError):
        env.mcp.read_document(env.payroll_id)
    with pytest.raises(LookupError):
        env.mcp.get_document_metadata(env.payroll_id)
    with pytest.raises(LookupError):
        env.mcp.read_document(999_999)  # nonexistent is indistinguishable from forbidden


def test_mcp_lists_only_authorized_sources_and_documents(env, monkeypatch):
    monkeypatch.setenv("CYBERSHADOW_MCP_TOKEN", env.mcp_token)
    assert [(s["name"], s["document_count"]) for s in env.mcp.list_sources()["sources"]] == [("HR", 1)]
    listed = env.mcp.list_documents()
    assert [d["filename"] for d in listed["documents"]] == ["vacation-policy.md"] and listed["total"] == 1


def test_mcp_calls_are_audited_without_query_text(env, monkeypatch):
    monkeypatch.setenv("CYBERSHADOW_MCP_TOKEN", env.mcp_token)
    env.mcp.search_documents("very sensitive question text", limit=2)
    with pytest.raises(LookupError):
        env.mcp.read_document(env.payroll_id)
    with env.session() as db:
        events = db.query(AuditEvent).filter(AuditEvent.request_id == "mcp").all()
    assert {(e.action, e.outcome) for e in events} >= {("mcp_search", "success"), ("mcp_read", "denied")}
    assert not any("sensitive" in (e.target or "") for e in events)


# --- scoped MCP tokens (ADR-004) -------------------------------------------------------------------------------

def _signed(claims, **overrides):
    settings = get_settings()
    base = {"sub": "1", "aud": MCP_AUDIENCE, "scope": MCP_SCOPE, "exp": datetime.now(timezone.utc) + timedelta(minutes=5)}
    return jwt.encode({**base, **claims, **overrides}, settings.jwt_secret, algorithm=settings.jwt_algorithm)


def test_mcp_refuses_an_ordinary_login_token(env, monkeypatch):
    monkeypatch.setenv("CYBERSHADOW_MCP_TOKEN", env.token)
    with pytest.raises(PermissionError, match="normal login token"):
        env.mcp.search_documents("vacation days", limit=3)


def test_mcp_refuses_a_token_without_the_read_scope(env, monkeypatch):
    monkeypatch.setenv("CYBERSHADOW_MCP_TOKEN", _signed({}, scope="knowledge:write"))
    with pytest.raises(PermissionError, match="knowledge:read"):
        env.mcp.search_documents("vacation days", limit=3)


def test_mcp_refuses_a_token_for_another_audience(env, monkeypatch):
    monkeypatch.setenv("CYBERSHADOW_MCP_TOKEN", _signed({}, aud="some-other-service"))
    with pytest.raises(PermissionError, match="not a valid"):
        env.mcp.search_documents("vacation days", limit=3)


def test_mcp_refuses_a_token_without_a_token_identifier(env, monkeypatch):
    monkeypatch.setenv("CYBERSHADOW_MCP_TOKEN", _signed({}))
    with pytest.raises(PermissionError, match="token identifier"):
        env.mcp.search_documents("vacation days", limit=3)


def test_mcp_refuses_an_untracked_token_even_when_otherwise_well_formed(env, monkeypatch):
    monkeypatch.setenv("CYBERSHADOW_MCP_TOKEN", _signed({}, jti=str(uuid.uuid4())))
    with pytest.raises(PermissionError, match="revoked or is no longer valid"):
        env.mcp.search_documents("vacation days", limit=3)


def test_a_scoped_mcp_token_is_useless_on_the_http_api(env):
    assert env.client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {env.mcp_token}"}).status_code == 401
    assert env.client.post("/api/v1/search", headers={"Authorization": f"Bearer {env.mcp_token}"}, json={"query": "vacation days"}).status_code == 401


def test_issued_mcp_token_works_for_mcp_expires_soon_and_is_audited(env, monkeypatch):
    response = env.client.post("/api/v1/auth/mcp-token", headers={"Authorization": f"Bearer {env.token}"})
    assert response.status_code == 200
    body = response.json()
    settings = get_settings()
    claims = jwt.decode(body["access_token"], settings.jwt_secret, algorithms=[settings.jwt_algorithm], audience=MCP_AUDIENCE)
    assert claims["scope"] == MCP_SCOPE == body["scope"] and "role" not in claims
    remaining = claims["exp"] - datetime.now(timezone.utc).timestamp()
    assert 0 < remaining <= settings.mcp_token_minutes * 60 + 5 and body["expires_in_minutes"] == settings.mcp_token_minutes
    monkeypatch.setenv("CYBERSHADOW_MCP_TOKEN", body["access_token"])
    assert env.mcp.search_documents("How many vacation days?", limit=3)["results"][0]["filename"] == "vacation-policy.md"
    with env.session() as db:
        assert db.query(AuditEvent).filter(AuditEvent.action == "mcp_token_issued").count() == 1


def test_mcp_token_can_be_revoked(env, monkeypatch):
    response = env.client.post("/api/v1/auth/mcp-token", headers={"Authorization": f"Bearer {env.token}"})
    assert response.status_code == 200
    body = response.json()
    assert body["token_id"]
    revoke = env.client.delete(f"/api/v1/auth/mcp-tokens/{body['token_id']}", headers={"Authorization": f"Bearer {env.token}"})
    assert revoke.status_code == 200 and revoke.json()["revoked"] == body["token_id"]
    monkeypatch.setenv("CYBERSHADOW_MCP_TOKEN", body["access_token"])
    with pytest.raises(PermissionError, match="revoked"):
        env.mcp.search_documents("How many vacation days?", limit=3)


def test_mcp_token_endpoint_needs_a_login_token_so_an_mcp_token_cannot_mint_another(env):
    assert env.client.post("/api/v1/auth/mcp-token").status_code == 401
    assert env.client.post("/api/v1/auth/mcp-token", headers={"Authorization": f"Bearer {env.mcp_token}"}).status_code == 401


def test_issued_tokens_are_listed_with_labels_and_utc_times_but_never_the_secret(env):
    headers = {"Authorization": f"Bearer {env.token}"}
    issued = env.client.post("/api/v1/auth/mcp-token", headers=headers, json={"label": "  laptop CLI  "}).json()
    listed = env.client.get("/api/v1/auth/mcp-tokens", headers=headers).json()["tokens"]
    assert len(listed) == 2  # the fixture token plus the one just issued
    fresh = next(token for token in listed if token["id"] == issued["token_id"])
    assert fresh["label"] == "laptop CLI" and fresh["active"] is True and fresh["revoked_at"] is None
    assert fresh["created_at"].endswith("+00:00") and fresh["expires_at"].endswith("+00:00")
    assert issued["access_token"] not in json.dumps(listed)


def test_revoked_and_expired_tokens_are_listed_as_inactive(env):
    headers = {"Authorization": f"Bearer {env.token}"}
    revoked = env.client.post("/api/v1/auth/mcp-token", headers=headers).json()["token_id"]
    expired = env.client.post("/api/v1/auth/mcp-token", headers=headers).json()["token_id"]
    assert env.client.delete(f"/api/v1/auth/mcp-tokens/{revoked}", headers=headers).status_code == 200
    with env.session() as db:
        db.get(McpToken, expired).expires_at = utcnow() - timedelta(minutes=1)
        db.commit()
    status = {token["id"]: token["active"] for token in env.client.get("/api/v1/auth/mcp-tokens", headers=headers).json()["tokens"]}
    assert status[revoked] is False and status[expired] is False
    with env.session() as db:
        assert db.query(AuditEvent).filter(AuditEvent.action == "mcp_token_revoked").count() == 1


def test_chat_records_a_failed_generation_as_a_failure(env):
    with patch("app.main.get_llm_provider") as provider_factory:
        provider_factory.return_value.generate.side_effect = LLMProviderError("local model unavailable")
        response = env.client.post("/api/v1/chat", headers={"Authorization": f"Bearer {env.token}"}, json={"query": "How many vacation days?", "limit": 3})
    assert response.status_code == 503
    with env.session() as db:
        outcomes = [event.outcome for event in db.query(AuditEvent).filter_by(action="chat").order_by(AuditEvent.id)]
    assert outcomes == ["failure"]


def test_chat_stream_setup_failure_is_audited_and_reported_before_streaming(env):
    with patch("app.main.get_llm_provider", side_effect=LLMProviderError("no generation model")):
        response = env.client.post("/api/v1/chat/stream", headers={"Authorization": f"Bearer {env.token}"}, json={"query": "How many vacation days?", "limit": 3})
    errors = [_data(block) for block in _events(response) if block.startswith("event: error")]
    assert errors == ["no generation model"]
    with env.session() as db:
        outcomes = [event.outcome for event in db.query(AuditEvent).filter_by(action="chat_stream").order_by(AuditEvent.id)]
    assert outcomes == ["failure"]


# --- MCP listings are authorized and paged in SQL ---------------------------------------------------------------

def test_mcp_list_documents_pages_with_a_stable_order_and_an_exact_total(env, monkeypatch):
    monkeypatch.setenv("CYBERSHADOW_MCP_TOKEN", env.mcp_token)
    with env.session() as db:
        for name in ("b-notes.md", "a-notes.md", "c-notes.md"):
            index_upload(db, name, "text/markdown", f"{name} holds unique reference text.".encode(), "HR", ["employee"], DeterministicEmbeddingProvider())
    first = env.mcp.list_documents(limit=2)
    assert first["total"] == 4 and first["count"] == 2 and first["has_more"] is True and first["next_offset"] == 2
    second = env.mcp.list_documents(limit=2, offset=first["next_offset"])
    assert second["count"] == 2 and second["has_more"] is False and second["next_offset"] is None
    names = [d["filename"] for d in first["documents"] + second["documents"]]
    assert names == sorted(names) and len(set(names)) == 4


def test_mcp_list_documents_source_filter_never_counts_restricted_documents(env, monkeypatch):
    monkeypatch.setenv("CYBERSHADOW_MCP_TOKEN", env.mcp_token)
    restricted = env.mcp.list_documents(source="Finance")  # the only Finance document is admin-only
    assert restricted["total"] == 0 and restricted["documents"] == [] and restricted["has_more"] is False
    allowed = env.mcp.list_documents(source="HR")
    assert allowed["total"] == 1 and allowed["documents"][0]["filename"] == "vacation-policy.md"


def test_mcp_list_sources_counts_only_readable_documents(env, monkeypatch):
    monkeypatch.setenv("CYBERSHADOW_MCP_TOKEN", env.mcp_token)
    with env.session() as db:
        index_upload(db, "remote.md", "text/markdown", b"Remote work is allowed three days a week.", "HR", ["employee"], DeterministicEmbeddingProvider())
        index_upload(db, "audit.md", "text/markdown", b"Internal audit workpapers are admin only.", "HR", ["admin"], DeterministicEmbeddingProvider())
    assert [(s["name"], s["document_count"]) for s in env.mcp.list_sources()["sources"]] == [("HR", 2)]


# --- administrative mutations are audited --------------------------------------------------------------------

def test_cancelling_an_indexing_job_is_audited_and_a_repeat_is_recorded_as_ignored(env):
    with env.session() as db:
        admin = User(username="ops-admin", password_hash=hash_password("admin-password-1234"), role="admin")
        job = IndexingJob(source_name="HR", filename="queued.md")
        db.add_all([admin, job])
        db.commit()
        admin_token, job_id = token_for(admin), job.id
    url = f"/api/v1/admin/indexing-jobs/{job_id}/cancel"
    headers = {"Authorization": f"Bearer {admin_token}"}
    first = env.client.post(url, headers=headers)
    assert first.status_code == 200 and first.json() == {"id": job_id, "status": "CANCELLED"}
    assert env.client.post(url, headers=headers).json()["status"] == "CANCELLED"
    with env.session() as db:
        events = db.query(AuditEvent).filter_by(action="indexing_job_cancel").order_by(AuditEvent.id).all()
    assert [(e.actor, e.target, e.outcome) for e in events] == [("ops-admin", str(job_id), "success"), ("ops-admin", str(job_id), "ignored")]


def test_an_employee_cannot_cancel_an_indexing_job(env):
    with env.session() as db:
        job = IndexingJob(source_name="HR", filename="queued.md")
        db.add(job)
        db.commit()
        job_id = job.id
    response = env.client.post(f"/api/v1/admin/indexing-jobs/{job_id}/cancel", headers={"Authorization": f"Bearer {env.token}"})
    assert response.status_code == 403
    with env.session() as db:
        assert db.get(IndexingJob, job_id).status == "PENDING"
