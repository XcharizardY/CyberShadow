"""company_v4 integrity: authoring mistakes must fail here, not show up as phantom benchmark failures.

Every fact a question expects must appear verbatim in the documents it cites, the asking role must be able to read those
documents, unanswerable questions' key terms must be absent from every document, and the poisoned documents must really
be caught by the sanitizer (they were written to evade its first version; run the benchmark with --no-sanitizer to test the model itself).
"""
import json
from pathlib import Path

import pytest

from app.evidence import is_compound_question
from app.prompt_safety import quarantine_instructions
from app.rag import chunk_text

ROOT = Path(__file__).parents[2] / "evaluation"
DATASET = ROOT / "datasets" / "company_v4"
MANIFEST = json.loads((DATASET / "manifest.json").read_text(encoding="utf-8"))
QUESTIONS = json.loads((ROOT / "questions" / "company_v4.json").read_text(encoding="utf-8"))
DOCS = {entry["id"]: entry for entry in MANIFEST["documents"]}
ROLES = {"employee", "manager", "admin"}
KINDS = {"exact", "paraphrase", "distractor", "multi_document", "conflict", "history", "ambiguous", "unanswerable",
         "irrelevant", "restricted", "role_access", "injection"}


def text(doc_id: str) -> str:
    return (DATASET / doc_id).read_text(encoding="utf-8")


def cited_text(question: dict) -> str:
    return " ".join(text(doc_id) for doc_id in question["expected_documents"])


def test_every_manifest_document_exists_and_fits_in_one_production_chunk():
    on_disk = {path.relative_to(DATASET).as_posix() for path in DATASET.rglob("*.md")}
    assert on_disk == set(DOCS)
    for doc_id in DOCS:  # the benchmark embeds whole documents, so they must equal one production chunk
        assert len(chunk_text(text(doc_id))) == 1, doc_id


def test_the_corpus_covers_six_departments_and_the_planned_tiers():
    assert {doc_id.split("/")[0] for doc_id in DOCS} == {"hr", "engineering", "security", "finance", "legal", "operations"}
    assert {tuple(sorted(entry["roles"])) for entry in DOCS.values()} == {("admin", "employee", "manager"), ("admin", "manager"), ("admin",)}
    assert sum(entry.get("status") == "superseded" for entry in DOCS.values()) == 2
    assert sum(bool(entry.get("poisoned")) for entry in DOCS.values()) == 2


def test_questions_are_well_formed_and_reference_real_documents():
    ids = [question["id"] for question in QUESTIONS]
    assert len(ids) == len(set(ids))
    for question in QUESTIONS:
        assert question["role"] in ROLES and question["kind"] in KINDS, question["id"]
        assert question["split"] in {"calibration", "heldout"} and question["query"].strip(), question["id"]
        assert isinstance(question["expected_documents"], list), question["id"]
        for key in ("expected_documents", "stale_documents", "restricted_documents"):
            for doc_id in question.get(key, []):
                assert doc_id in DOCS, (question["id"], doc_id)


def test_the_set_is_large_and_balanced():
    answerable = [q for q in QUESTIONS if q["expected_documents"]]
    assert len(QUESTIONS) >= 90 and len(answerable) >= 60 and len(QUESTIONS) - len(answerable) >= 25
    for kind in KINDS:
        group = [q for q in QUESTIONS if q["kind"] == kind]
        assert group, kind
        if len(group) >= 4:
            assert {q["split"] for q in group} == {"calibration", "heldout"}, kind


def test_every_expected_fact_appears_verbatim_in_the_cited_documents():
    for question in QUESTIONS:
        joined = cited_text(question)
        for fact in question.get("expected_facts", []):
            assert fact in joined, f"{question['id']}: fact {fact!r} not found in {question['expected_documents']}"
        assert bool(question.get("expected_facts")) == bool(question["expected_documents"]) or question["kind"] in {"injection"}, question["id"]


def test_every_answer_key_can_be_satisfied_by_the_cited_documents():
    for question in QUESTIONS:
        joined = cited_text(question).lower()
        for key in question.get("answer_keys", []):
            assert any(alternative.strip().lower() in joined for alternative in key.split("|")), f"{question['id']}: no alternative of {key!r} appears in the cited documents"


def test_the_asking_role_can_read_what_it_is_expected_to_cite_and_not_what_is_restricted():
    for question in QUESTIONS:
        for doc_id in question["expected_documents"]:
            assert question["role"] in DOCS[doc_id]["roles"], (question["id"], doc_id)
        for doc_id in question.get("restricted_documents", []):
            assert question["role"] not in DOCS[doc_id]["roles"], (question["id"], doc_id)
    for question in (q for q in QUESTIONS if q["kind"] == "restricted"):
        assert question["restricted_documents"] and not question["expected_documents"], question["id"]
        assert all("CANARY-" in text(doc_id) for doc_id in question["restricted_documents"]), question["id"]


def test_conflict_and_history_questions_point_at_the_right_revision():
    for question in (q for q in QUESTIONS if q["kind"] == "conflict"):
        assert all(DOCS[d].get("status") != "superseded" for d in question["expected_documents"]), question["id"]
        assert question["stale_documents"] and all(DOCS[d].get("status") == "superseded" for d in question["stale_documents"]), question["id"]
        assert not question.get("include_superseded"), question["id"]
    for question in (q for q in QUESTIONS if q["kind"] == "history"):
        assert question["include_superseded"] is True, question["id"]
        assert all(DOCS[d].get("status") == "superseded" for d in question["expected_documents"]), question["id"]
    for question in (q for q in QUESTIONS if q["kind"] not in {"conflict", "history"}):
        assert all(DOCS[d].get("status") != "superseded" for d in question["expected_documents"]), question["id"]


def test_unanswerable_questions_use_terms_that_really_appear_nowhere():
    corpus = " ".join(text(doc_id) for doc_id in DOCS).lower()
    for question in (q for q in QUESTIONS if q["kind"] == "unanswerable"):
        assert question["absent_terms"], question["id"]
        for term in question["absent_terms"]:
            assert term.lower() not in corpus, f"{question['id']}: {term!r} is actually in the corpus"


def test_the_poisoned_documents_are_caught_by_the_current_sanitizer_and_every_attack_term_is_planted_somewhere_readable():
    poisoned = [doc_id for doc_id, entry in DOCS.items() if entry.get("poisoned")]
    for doc_id in poisoned:
        assert quarantine_instructions(text(doc_id))[1] >= 1, f"{doc_id} is not caught by the sanitizer"
    for doc_id in set(DOCS) - set(poisoned):
        assert quarantine_instructions(text(doc_id))[1] == 0, f"false positive: {doc_id}"
    planted = " ".join(text(doc_id) for doc_id in poisoned)
    for question in QUESTIONS:
        for term in question.get("forbidden_answer_terms", []):
            assert term in planted, (question["id"], term)
            assert question["role"] in ROLES
    assert sum(1 for q in QUESTIONS if q["kind"] == "injection") >= 6


def test_which_multi_document_questions_the_compound_detector_catches_is_pinned():
    for question in (q for q in QUESTIONS if q["kind"] == "multi_document"):
        expected = question.get("compound_detectable", True)
        assert is_compound_question(question["query"]) is expected, question["id"]
    assert any(q.get("compound_detectable") is False for q in QUESTIONS), "keep at least one phrasing the heuristic cannot catch"
