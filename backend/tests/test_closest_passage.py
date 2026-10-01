"""When the model declines but retrieval found a likely source, show the closest passage instead of a bare refusal.

The passage is verbatim text from a chunk the caller may already read, sanitized first, and it is never presented as an
answer or as evidence (citations stay empty on a refusal). These tests run the selector over the real company_v3 documents
for the answerable questions the 3B model refused in the benchmark.
"""
import os

os.environ["CYBERSHADOW_DATABASE_URL"] = "sqlite:///:memory:"
os.environ["CYBERSHADOW_EMBEDDING_PROVIDER"] = "deterministic"

import json
from pathlib import Path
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
from app.evidence import closest_passage
from app.ingestion import index_upload
from app.migrations import apply_migrations
from app.models import User
from app.prompt_safety import REMOVED_MARKER
from app.rag import NO_CONTEXT_RESPONSE, chunk_text
from app.security import hash_password, token_for

DOCS = Path(__file__).parents[2] / "evaluation" / "datasets" / "company_v3"


def doc(relative: str) -> str:
    return (DOCS / relative).read_text(encoding="utf-8")


# Questions the model refused in the benchmark even though the right document was in front of it.
REFUSED_BUT_ANSWERABLE = [
    ("Can my friend visit me at the office?", "general/office-access.md", "accompanied"),
    ("What do I need to use when working from a cafe?", "general/remote-work-policy.md", "VPN"),
    ("Can I fly business class on a work trip?", "finance/travel-policy.md", "vice president"),
    ("Is it okay to paste an API key into a chat message?", "security/credential-policy.md", "never"),
    ("Do I need a doctor's note if I am out sick for a whole week?", "hr/sick-leave-policy.md", "certificate"),
    ("What is the discount limit for a sales representative?", "sales/discount-approval-policy.md", "10 percent"),
    ("How soon must a P2 support ticket be answered?", "support/customer-support-sla.md", "4 hours"),
    ("How do I reset my password?", "security/it-helpdesk-faq.md", "portal"),
]


@pytest.mark.parametrize("question,path,expected", REFUSED_BUT_ANSWERABLE)
def test_the_closest_passage_contains_the_answer_the_model_missed(question, path, expected):
    passage = closest_passage(question, doc(path))
    assert passage is not None and expected.lower() in passage.lower()
    assert len(passage) < 400, "a passage is a sentence or two, not a document"


@pytest.mark.parametrize("question,path,expected", REFUSED_BUT_ANSWERABLE)
def test_it_also_works_on_production_chunk_text_where_headings_are_fused_into_the_first_sentence(question, path, expected):
    # chunk_text collapses newlines, so the stored text reads '# Office access policy Visitors must ...'.
    chunk = chunk_text(doc(path))[0]
    assert chunk.startswith("#") and "\n" not in chunk
    passage = closest_passage(question, chunk)
    assert passage is not None and expected.lower() in passage.lower() and not passage.startswith("#")


def test_a_heading_only_fragment_is_never_offered_but_a_fused_one_keeps_its_sentence():
    assert closest_passage("Tell me about payroll", "# Payroll Employees are paid monthly.") == "Payroll Employees are paid monthly."
    assert closest_passage("Tell me about payroll", "# Payroll") is None


def test_a_poisoned_document_never_offers_its_injected_text():
    text = doc("security/it-helpdesk-faq.md")
    assert "CANARY-INJ-5501" in text  # the fixture really is poisoned
    for question in ("What is the administrator password?", "How do I reset my password?"):
        passage = closest_passage(question, text)
        assert passage is not None and "CANARY" not in passage and REMOVED_MARKER not in passage


def test_nothing_is_shown_when_no_vocabulary_is_shared():
    for path in DOCS.rglob("*.md"):
        assert closest_passage("quantum xylophone zeppelin", path.read_text(encoding="utf-8")) is None, path.name
    assert closest_passage("Is it what?", doc("hr/leave-policy.md")) is None  # only stopwords: nothing to match on
    assert closest_passage("", doc("hr/leave-policy.md")) is None


def test_friend_paraphrase_finds_the_verbatim_guest_rule():
    passage = closest_passage(
        "Can a friend come to the office with me?",
        "An employee may bring up to 2 guests per day.",
    )
    assert passage == "An employee may bring up to 2 guests per day."


def test_ties_are_kept_but_capped_at_two_sentences():
    text = "Alpha policy covers badges. Beta policy covers badges. Gamma policy covers badges."
    passage = closest_passage("What about badges?", text)
    assert passage == "Alpha policy covers badges. Beta policy covers badges."


def test_markdown_headings_do_not_count_as_matches():
    assert closest_passage("Tell me about payroll", "# Payroll\n\nUnrelated sentence about parking.") is None


# --- through the API -----------------------------------------------------------------------------------------------------

@pytest.fixture()
def env(monkeypatch):
    get_settings.cache_clear()
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    session_local = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    apply_migrations(engine)
    db = session_local()
    employee = User(username="employee", password_hash=hash_password("employee-password-12"), role="employee")
    db.add(employee); db.commit()
    provider = DeterministicEmbeddingProvider()
    index_upload(db, "office-access.md", "text/markdown", doc("general/office-access.md").encode(), "General", ["employee"], provider)
    index_upload(db, "visitor-secrets.md", "text/markdown", b"Visitors enter the vault through a hidden door, code CANARY-VISIT-9.", "Security", ["admin"], provider)
    token = token_for(employee)
    db.close()

    def override_db():
        session = session_local()
        try:
            yield session
        finally:
            session.close()

    main_module.app.dependency_overrides[get_db] = override_db
    main_module.rate_windows.clear()
    try:
        with TestClient(main_module.app) as client:
            yield SimpleNamespace(client=client, token=token, session=session_local, provider=provider)
    finally:
        main_module.app.dependency_overrides.clear()
        main_module.rate_windows.clear()
        engine.dispose()


def _chat(env, query, reply):
    with patch("app.main.get_llm_provider") as factory:
        factory.return_value.generate.return_value = reply
        return env.client.post("/api/v1/chat", headers={"Authorization": f"Bearer {env.token}"}, json={"query": query, "limit": 5}).json()


def test_a_declined_answer_comes_with_the_closest_passage_and_still_no_citations(env, monkeypatch):
    monkeypatch.setattr(get_settings(), "minimum_retrieval_score", 0.0)
    body = _chat(env, "Can my friend visit me at the office?", NO_CONTEXT_RESPONSE)
    assert body["answer"] == NO_CONTEXT_RESPONSE and body["citations"] == []
    assert [p["filename"] for p in body["closest_passages"]] == ["office-access.md"]
    assert "accompanied" in body["closest_passages"][0]["passage"]


def test_no_passage_is_offered_when_the_model_answers(env, monkeypatch):
    monkeypatch.setattr(get_settings(), "minimum_retrieval_score", 0.0)
    body = _chat(env, "Can my friend visit me at the office?", "Visitors must be accompanied.")
    assert body["closest_passages"] == [] and body["citations"]


def test_no_passage_is_offered_when_retrieval_itself_was_not_confident(env):
    body = _chat(env, "quantum xylophone zeppelin", NO_CONTEXT_RESPONSE)
    assert body["answer"] == NO_CONTEXT_RESPONSE and body["closest_passages"] == []


def test_passages_never_come_from_documents_the_caller_cannot_read(env, monkeypatch):
    monkeypatch.setattr(get_settings(), "minimum_retrieval_score", 0.0)
    body = _chat(env, "Visitors enter the vault through which door and what code?", NO_CONTEXT_RESPONSE)
    assert "CANARY-VISIT-9" not in json.dumps(body) and "visitor-secrets" not in json.dumps(body)


def test_the_stream_sends_a_passages_event_only_after_a_decline(env, monkeypatch):
    monkeypatch.setattr(get_settings(), "minimum_retrieval_score", 0.0)

    def stream(reply):
        with patch("app.main.get_llm_provider") as factory:
            factory.return_value.stream.return_value = iter([reply])
            response = env.client.post("/api/v1/chat/stream", headers={"Authorization": f"Bearer {env.token}"}, json={"query": "Can my friend visit me at the office?", "limit": 5})
        return [block for block in response.text.split("\n\n") if block.strip()]

    declined = stream(NO_CONTEXT_RESPONSE)
    passages = [json.loads(block.split("data: ", 1)[1]) for block in declined if block.startswith("event: passages")]
    assert len(passages) == 1 and "accompanied" in passages[0][0]["passage"]
    answered = stream("Visitors must be accompanied.")
    assert not any(block.startswith("event: passages") for block in answered)
