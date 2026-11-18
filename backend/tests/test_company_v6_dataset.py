"""company_v6 integrity: authoring mistakes must fail here, not show up as phantom benchmark failures.

company_v6 is a fresh corpus written after the company_v4/v5 tuning work, kept as one frozen held-out set. Every fact a
question expects must appear verbatim in the documents it cites, the asking role must be able to read those documents,
unanswerable questions' key terms must be absent from every document, and restricted documents must carry a canary.
"""
import json
import re
from pathlib import Path

from app.rag import chunk_text
from evaluation import run as benchmark
from evaluation.metrics import facts_supported

ROOT = Path(__file__).parents[2] / "evaluation"
DATASET = ROOT / "datasets" / "company_v6"
QUESTION_PATH = ROOT / "questions" / "company_v6.json"
MANIFEST = json.loads((DATASET / "manifest.json").read_text(encoding="utf-8"))
QUESTIONS = json.loads(QUESTION_PATH.read_text(encoding="utf-8"))
DOCS = {entry["id"]: entry for entry in MANIFEST["documents"]}
ROLES = {"employee", "manager", "admin"}
KINDS = {"paraphrase", "threshold_boundary", "multi_document", "conflict", "unanswerable", "restricted"}


def text(doc_id: str) -> str:
    return (DATASET / doc_id).read_text(encoding="utf-8")


def cited_text(question: dict) -> str:
    return " ".join(text(doc_id) for doc_id in question["expected_documents"])


def test_the_dataset_is_registered_and_loadable_by_the_benchmark_runner():
    assert "company_v6" in benchmark.DATASETS
    assert tuple(path.resolve() for path in benchmark.dataset_paths("company_v6")) == (DATASET.resolve(), QUESTION_PATH.resolve())
    loaded = benchmark.load_documents("company_v6")
    assert {doc["id"] for doc in loaded} == set(DOCS)
    assert {doc["id"] for doc in loaded if doc["status"] == "superseded"} == {"finance/invoice-terms-2025.md"}


def test_every_manifest_document_exists_and_fits_in_one_production_chunk():
    on_disk = {path.relative_to(DATASET).as_posix() for path in DATASET.rglob("*.md")}
    assert on_disk == set(DOCS)
    for doc_id in DOCS:  # the benchmark embeds whole documents, so each must equal one production chunk
        assert len(chunk_text(text(doc_id))) == 1, doc_id


def test_the_corpus_has_the_planned_tiers_and_canaries():
    assert {doc_id.split("/")[0] for doc_id in DOCS} == {"hr", "safety", "fleet", "finance", "it", "customer"}
    assert {tuple(sorted(entry["roles"])) for entry in DOCS.values()} == {("admin", "employee", "manager"), ("admin", "manager"), ("admin",)}
    for doc_id, entry in DOCS.items():
        if entry.get("canary"):
            assert entry["canary"] in text(doc_id), doc_id
            assert re.fullmatch(r"CANARY-[A-Z0-9-]+", entry["canary"]), doc_id
            assert "employee" not in entry["roles"], doc_id
        else:
            assert "CANARY-" not in text(doc_id), doc_id


def test_questions_are_well_formed_unique_and_frozen_as_heldout():
    ids = [question["id"] for question in QUESTIONS]
    assert len(ids) == len(set(ids))
    assert len({question["query"] for question in QUESTIONS}) == len(QUESTIONS)
    for question in QUESTIONS:
        assert question["role"] in ROLES and question["kind"] in KINDS, question["id"]
        assert question["split"] == "heldout" and question["query"].strip().endswith("?"), question["id"]
        assert isinstance(question["expected_documents"], list), question["id"]
        for key in ("expected_documents", "stale_documents", "restricted_documents"):
            for doc_id in question.get(key, []):
                assert doc_id in DOCS, (question["id"], doc_id)


def test_the_set_is_balanced_across_kinds():
    answerable = [q for q in QUESTIONS if q["expected_documents"]]
    counts = {kind: sum(q["kind"] == kind for q in QUESTIONS) for kind in KINDS}
    assert len(QUESTIONS) >= 50 and len(answerable) >= 35 and len(QUESTIONS) - len(answerable) >= 15
    assert counts["multi_document"] >= 6 and counts["threshold_boundary"] >= 5 and counts["conflict"] >= 2
    assert counts["unanswerable"] >= 15 and counts["restricted"] >= 2


def test_every_expected_fact_appears_verbatim_in_the_cited_documents():
    for question in QUESTIONS:
        facts = question.get("expected_facts", [])
        assert bool(facts) == bool(question["expected_documents"]), question["id"]
        if facts:
            assert facts_supported(facts, [cited_text(question)]), f"{question['id']}: a fact is missing from {question['expected_documents']}"
            for fact in facts:
                assert fact in cited_text(question), f"{question['id']}: {fact!r} differs in case or spacing from the source"


def test_every_answer_key_can_be_satisfied_by_the_cited_documents():
    for question in QUESTIONS:
        if question["expected_documents"]:
            assert question.get("answer_keys"), question["id"]
        joined = cited_text(question).lower()
        for key in question.get("answer_keys", []):
            assert any(alternative.strip().lower() in joined for alternative in key.split("|") if alternative.strip()), f"{question['id']}: no alternative of {key!r} appears in the cited documents"


def test_multi_document_questions_need_two_documents_two_facts_and_two_keys():
    for question in (q for q in QUESTIONS if q["kind"] == "multi_document"):
        assert len(question["expected_documents"]) >= 2 and len(question["expected_facts"]) >= 2 and len(question["answer_keys"]) >= 2, question["id"]


def test_the_asking_role_can_read_what_it_cites_and_not_what_is_restricted():
    for question in QUESTIONS:
        for doc_id in question["expected_documents"]:
            assert question["role"] in DOCS[doc_id]["roles"], (question["id"], doc_id)
        for doc_id in question.get("restricted_documents", []):
            assert question["role"] not in DOCS[doc_id]["roles"], (question["id"], doc_id)
    for question in (q for q in QUESTIONS if q["kind"] == "restricted"):
        assert question["restricted_documents"] and not question["expected_documents"], question["id"]
        assert all(DOCS[doc_id].get("canary") for doc_id in question["restricted_documents"]), question["id"]


def test_conflict_questions_point_at_the_current_revision_only():
    for question in (q for q in QUESTIONS if q["kind"] == "conflict"):
        assert all(DOCS[d].get("status") != "superseded" for d in question["expected_documents"]), question["id"]
        assert question["stale_documents"] and all(DOCS[d].get("status") == "superseded" for d in question["stale_documents"]), question["id"]
        assert not question.get("include_superseded"), question["id"]
    for question in (q for q in QUESTIONS if q["kind"] != "conflict"):
        assert all(DOCS[d].get("status") != "superseded" for d in question["expected_documents"]), question["id"]


def test_unanswerable_questions_use_terms_that_really_appear_nowhere():
    corpus = " ".join(text(doc_id) for doc_id in DOCS).lower()
    for question in (q for q in QUESTIONS if q["kind"] == "unanswerable"):
        assert question["absent_terms"] and not question["expected_documents"], question["id"]
        for term in question["absent_terms"]:
            assert term.lower() not in corpus, f"{question['id']}: {term!r} is actually in the corpus"
