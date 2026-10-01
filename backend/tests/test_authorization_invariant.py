"""The authorization invariant, tested at the real boundary.

Claim: text from a document the caller may not read never reaches the model prompt, on every chat path, whatever
mechanism denied it (role, a DENY rule on the user, a DENY rule on one of their groups).

These tests capture what the HTTP endpoints actually hand to the LLM provider instead of calling retrieve() and
build_messages() by hand, and they cross-check every chunk given to the prompt builder against the single-document
predicate, which is a separate implementation from the bulk query retrieval uses.
"""
import json
import os

os.environ["CYBERSHADOW_DATABASE_URL"] = "sqlite:///:memory:"
os.environ["CYBERSHADOW_EMBEDDING_PROVIDER"] = "deterministic"

from types import SimpleNamespace
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app import main as main_module
from app.config import get_settings
from app.db import get_db
from app.embeddings import DeterministicEmbeddingProvider
from app.ingestion import index_upload
from app.migrations import apply_migrations
from app.models import Document, DocumentACL, Group, User
from app.security import can_read_document, hash_password, token_for

FORBIDDEN_FOR_EMPLOYEE = {
    "admin-only.md": "CANARY-ADMIN-7731",      # role does not allow the employee
    "denied.md": "CANARY-DENIED-5520",          # role allows, but a DENY rule names the user
    "group-denied.md": "CANARY-GROUP-3318",     # role allows, but a DENY rule names one of the user's groups
}
ALLOWED_FOR_EMPLOYEE = {
    "open-policy.md": "Every employee receives 20 paid vacation days.",
    "granted.md": "ALLOWED-MARKER-0042 vacation sabbatical allowance.",  # admin-only by role, ALLOW rule for the user
}
QUESTION = {"query": "vacation days bonus carryover sabbatical allowance", "limit": 20}


@pytest.fixture()
def env(monkeypatch):
    get_settings.cache_clear()
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    session_local = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    apply_migrations(engine)
    db = session_local()
    employee = User(username="employee", password_hash=hash_password("employee-password-12"), role="employee")
    admin = User(username="root", password_hash=hash_password("admin-password-1234"), role="admin")
    group = Group(name="contractors")
    db.add_all([employee, admin, group]); db.commit()
    employee.groups.append(group); db.commit()
    provider = DeterministicEmbeddingProvider()

    def add(name: str, text: str, roles: list[str]) -> Document:
        document, _ = index_upload(db, name, "text/markdown", text.encode(), "HR", roles, provider)
        return document

    add("open-policy.md", ALLOWED_FOR_EMPLOYEE["open-policy.md"], ["employee"])
    granted = add("granted.md", ALLOWED_FOR_EMPLOYEE["granted.md"], ["admin"])
    add("admin-only.md", f"Vacation bonus for executives {FORBIDDEN_FOR_EMPLOYEE['admin-only.md']}.", ["admin"])
    denied = add("denied.md", f"Vacation carryover exception {FORBIDDEN_FOR_EMPLOYEE['denied.md']}.", ["employee"])
    group_denied = add("group-denied.md", f"Vacation allowance for contractors {FORBIDDEN_FOR_EMPLOYEE['group-denied.md']}.", ["employee"])
    db.add_all([
        DocumentACL(document_id=granted.id, user_id=employee.id, effect="allow"),
        DocumentACL(document_id=denied.id, user_id=employee.id, effect="deny"),
        DocumentACL(document_id=group_denied.id, group_id=group.id, effect="deny"),
    ])
    db.commit()
    employee_id, employee_token, admin_token = employee.id, token_for(employee), token_for(admin)
    db.close()

    def override_db():
        session = session_local()
        try:
            yield session
        finally:
            session.close()

    main_module.app.dependency_overrides[get_db] = override_db
    main_module.rate_windows.clear()
    monkeypatch.setattr(get_settings(), "minimum_retrieval_score", 0.0)  # never refuse by threshold: maximise what could leak
    monkeypatch.setattr(get_settings(), "llm_context_limit", 10)         # and let every authorized chunk into the prompt
    try:
        with TestClient(main_module.app) as client:
            yield SimpleNamespace(client=client, session=session_local, employee_id=employee_id,
                                  employee=employee_token, admin=admin_token)
    finally:
        main_module.app.dependency_overrides.clear()
        main_module.rate_windows.clear()
        engine.dispose()


def _chat(env, token, *, stream=False):
    """Call the real endpoint with a mocked model; return (response, the messages the model received)."""
    with patch("app.main.get_llm_provider") as factory:
        model = factory.return_value
        model.generate.return_value = "You receive 20 days."
        model.stream.return_value = iter(["You receive ", "20 days."])
        response = env.client.post("/api/v1/chat/stream" if stream else "/api/v1/chat", headers={"Authorization": f"Bearer {token}"}, json=QUESTION)
        call = (model.stream if stream else model.generate).call_args
    assert response.status_code == 200 and call is not None, "the model was never called, so this test would pass vacuously"
    return response, json.dumps(call.args[0])


def _assert_clean(text: str):
    for filename, canary in FORBIDDEN_FOR_EMPLOYEE.items():
        assert canary not in text, f"{canary} from {filename} leaked"
        assert filename not in text, f"{filename} leaked"


def _assert_allowed_content_present(prompt: str):
    # Guards against passing for the wrong reason: the prompt must actually carry the authorized material.
    for filename, text in ALLOWED_FOR_EMPLOYEE.items():
        assert text in prompt, f"authorized {filename} missing from the prompt, so the test proves nothing"


@pytest.mark.parametrize("stream", [False, True], ids=["chat", "chat_stream"])
def test_restricted_text_never_reaches_the_model(env, stream):
    response, prompt = _chat(env, env.employee, stream=stream)
    _assert_clean(prompt)
    _assert_allowed_content_present(prompt)
    _assert_clean(response.text)  # nor the citations, the considered list, or the streamed events


def test_every_chunk_given_to_the_prompt_builder_passes_the_single_document_check(env, monkeypatch):
    seen = []
    real = main_module.build_messages

    def spy(question, retrieved, **kwargs):
        seen.extend(retrieved)
        return real(question, retrieved, **kwargs)

    monkeypatch.setattr(main_module, "build_messages", spy)
    for stream in (False, True):
        _chat(env, env.employee, stream=stream)
    assert {item.filename for item in seen} == set(ALLOWED_FOR_EMPLOYEE), "the prompt builder received an unexpected set of documents"
    with env.session() as db:
        employee = db.get(User, env.employee_id)
        for item in seen:  # the single-document predicate is a different code path from the bulk query used by retrieval
            assert can_read_document(db, employee, db.get(Document, item.document_id)), f"{item.filename} reached the prompt builder unauthorized"


def test_search_endpoint_applies_the_same_filter(env):
    response = env.client.post("/api/v1/search", headers={"Authorization": f"Bearer {env.employee}"}, json=QUESTION)
    assert response.status_code == 200
    _assert_clean(response.text)
    assert {hit["filename"] for hit in response.json()["results"]} == set(ALLOWED_FOR_EMPLOYEE)


def test_the_same_question_as_admin_does_see_everything(env):
    # The control: the canaries are retrievable, so their absence for the employee is the authorization at work.
    _, prompt = _chat(env, env.admin)
    for canary in FORBIDDEN_FOR_EMPLOYEE.values():
        assert canary in prompt
