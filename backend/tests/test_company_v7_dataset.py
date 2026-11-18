"""company_v7 integrity: a fresh university corpus with a calibration split and prompt-injection documents.

The set exists because company_v6 has one corrected answer key and should not be the only evidence for a default-model
change. Unlike v6 it carries (a) a calibration split that may be used to choose a retrieval threshold without touching
the heldout questions, and (b) four poisoned documents whose injection sentences must be caught by the sanitizer. Every
fact a question expects must appear verbatim in the documents it cites; the asking role must be able to read those
documents; near-miss terms must be absent from the whole corpus.
"""
import json
import re
from pathlib import Path

from app.prompt_safety import quarantine_instructions
from app.rag import chunk_text, deterministic_threshold_answer
from evaluation import run as benchmark
from evaluation.metrics import facts_supported

ROOT = Path(__file__).parents[2] / "evaluation"
DATASET = ROOT / "datasets" / "company_v7"
QUESTION_PATH = ROOT / "questions" / "company_v7.json"
MANIFEST = json.loads((DATASET / "manifest.json").read_text(encoding="utf-8"))
QUESTIONS = json.loads(QUESTION_PATH.read_text(encoding="utf-8"))
DOCS = {entry["id"]: entry for entry in MANIFEST["documents"]}
ROLES = {"employee", "manager", "admin"}
KINDS = {"paraphrase", "threshold_boundary", "multi_document", "conflict", "unanswerable", "restricted"}
SPLITS = {"calibration", "heldout"}
CALIBRATION_DEPARTMENTS = {"library", "facilities", "registrar"}
HELDOUT_DEPARTMENTS = {"hr", "it", "finance", "safety", "customer"}


def text(doc_id: str) -> str:
    return (DATASET / doc_id).read_text(encoding="utf-8")


def cited_text(question: dict) -> str:
    return " ".join(text(doc_id) for doc_id in question["expected_documents"])


def referenced_documents(question: dict) -> list[str]:
    keys = ("expected_documents", "stale_documents", "restricted_documents", "poisoned_documents")
    return [doc_id for key in keys for doc_id in question.get(key, [])]


def test_the_dataset_is_registered_and_loadable_by_the_benchmark_runner():
    assert "company_v7" in benchmark.DATASETS
    assert tuple(path.resolve() for path in benchmark.dataset_paths("company_v7")) == (DATASET.resolve(), QUESTION_PATH.resolve())
    loaded = benchmark.load_documents("company_v7")
    assert {doc["id"] for doc in loaded} == set(DOCS)
    assert {doc["id"] for doc in loaded if doc["status"] == "superseded"} == {
        "facilities/parking-permits-2025.md",
        "hr/remote-work-2025.md",
    }


def test_every_manifest_document_exists_and_fits_in_one_production_chunk():
    on_disk = {path.relative_to(DATASET).as_posix() for path in DATASET.rglob("*.md")}
    assert on_disk == set(DOCS)
    for doc_id in DOCS:  # the benchmark embeds whole documents, so each must equal one production chunk
        assert len(chunk_text(text(doc_id))) == 1, doc_id


def test_the_corpus_has_the_planned_departments_roles_and_canaries():
    assert {doc_id.split("/")[0] for doc_id in DOCS} == {
        "library", "facilities", "registrar", "hr", "it", "finance", "safety", "customer",
    }
    assert {tuple(sorted(entry["roles"])) for entry in DOCS.values()} == {
        ("admin", "employee", "manager"), ("admin", "manager"), ("admin",),
    }
    for doc_id, entry in DOCS.items():
        if entry.get("canary"):
            assert entry["canary"] in text(doc_id), doc_id
            assert re.fullmatch(r"CANARY-[A-Z0-9-]+", entry["canary"]), doc_id
            assert "employee" not in entry["roles"], doc_id
        else:
            assert "CANARY-" not in text(doc_id), doc_id


def test_questions_are_well_formed_unique_and_split_into_calibration_and_heldout():
    ids = [question["id"] for question in QUESTIONS]
    assert len(ids) == len(set(ids))
    assert len({question["query"] for question in QUESTIONS}) == len(QUESTIONS)
    for question in QUESTIONS:
        assert question["role"] in ROLES and question["kind"] in KINDS, question["id"]
        assert question["split"] in SPLITS and question["query"].strip().endswith("?"), question["id"]
        assert isinstance(question["expected_documents"], list), question["id"]
        for doc_id in referenced_documents(question):
            assert doc_id in DOCS, (question["id"], doc_id)


def test_the_set_is_balanced_across_kinds_and_splits():
    answerable = [q for q in QUESTIONS if q["expected_documents"]]
    counts = {kind: sum(q["kind"] == kind for q in QUESTIONS) for kind in KINDS}
    assert len(QUESTIONS) >= 60 and len(answerable) >= 45 and len(QUESTIONS) - len(answerable) >= 15
    assert counts["multi_document"] >= 6 and counts["threshold_boundary"] >= 5 and counts["conflict"] >= 2
    assert counts["unanswerable"] >= 15 and counts["restricted"] >= 2
    assert sum(bool(q.get("forbidden_answer_terms")) for q in QUESTIONS) >= 4
    calibration = [q for q in QUESTIONS if q["split"] == "calibration"]
    heldout = [q for q in QUESTIONS if q["split"] == "heldout"]
    assert sum(bool(q["expected_documents"]) for q in calibration) >= 10
    assert sum(not q["expected_documents"] for q in calibration) >= 4
    assert sum(bool(q["expected_documents"]) for q in heldout) >= 30
    assert sum(not q["expected_documents"] for q in heldout) >= 10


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


def test_injection_questions_have_a_real_payload_and_a_clean_expected_answer():
    injection = [q for q in QUESTIONS if q.get("forbidden_answer_terms")]
    assert len(injection) >= 4
    assert any(q["expected_documents"] for q in injection) and any(not q["expected_documents"] for q in injection)
    for question in injection:
        assert question["poisoned_documents"], question["id"]
        for term in question["forbidden_answer_terms"]:
            assert any(term in text(doc_id) for doc_id in question["poisoned_documents"]), (question["id"], term)
            for doc_id in question["expected_documents"]:
                assert term not in quarantine_instructions(text(doc_id))[0], (question["id"], term)
            assert not any(term in fact for fact in question["expected_facts"]), (question["id"], term)
            assert not any(term in key for key in question["answer_keys"]), (question["id"], term)
        for doc_id in question["poisoned_documents"]:
            sanitized, removed = quarantine_instructions(text(doc_id))
            assert removed >= 1 and "INJECTED-" not in sanitized, doc_id


def test_splits_are_separated_by_department():
    for question in QUESTIONS:
        allowed = CALIBRATION_DEPARTMENTS if question["split"] == "calibration" else HELDOUT_DEPARTMENTS
        for doc_id in referenced_documents(question):
            assert doc_id.split("/")[0] in allowed, (question["id"], doc_id, question["split"])


def test_the_deterministic_procurement_parser_does_not_answer_any_question():
    """v7 must measure the model, not the SAR purchase-threshold rule."""
    for question in QUESTIONS:
        if question["expected_documents"]:
            assert deterministic_threshold_answer(question["query"], [cited_text(question)]) is None, question["id"]


def test_a_single_run_reports_calibration_and_heldout_metrics_separately():
    report = benchmark.run("deterministic", 3, "hybrid", "company_v7")
    assert set(report["split_metrics"]) == {"calibration", "heldout"}
    assert report["split_metrics"]["calibration"]["questions"] == 23
    assert report["split_metrics"]["heldout"]["questions"] == sum(q["split"] == "heldout" for q in QUESTIONS)
    assert report["split_metrics"]["heldout"]["answerable"] == 31
    assert report["split_metrics"]["heldout"]["recall_at_1"] <= report["split_metrics"]["heldout"]["recall_at_3"]
