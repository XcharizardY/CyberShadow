"""Tests for benchmark metric calculations and result summaries."""

import sys
import json
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from evaluation.metrics import NO_CONTEXT, answer_contains_expected, citation_evidence_correct, citation_linkage_correct, no_context_answer
from evaluation.run import load_documents


def test_citation_linkage_distinguishes_missing_expected_doc():
    assert citation_linkage_correct("hr/vacation-policy.md", ["hr/vacation-policy.md"], False)
    assert not citation_linkage_correct("hr/vacation-policy.md", ["finance/expense-policy.md"], False)


def test_answer_keyword_match_requires_expected_terms():
    assert answer_contains_expected("You receive 20 paid vacation days.", "20 paid vacation days")
    assert not answer_contains_expected(NO_CONTEXT, "20 paid vacation days")


def test_no_context_detection():
    assert no_context_answer(NO_CONTEXT)
    assert not no_context_answer("You receive 20 paid vacation days.")


def test_citation_evidence_is_scored_from_cited_text_not_answer_text():
    expected = "20 paid vacation days"
    assert citation_evidence_correct(expected, ["Every employee receives 20 paid vacation days."])
    assert not citation_evidence_correct(expected, ["Remote work is available three days a week."])


def test_company_v2_is_versioned_and_has_multiple_documents_per_department():
    docs = load_documents("company_v2")
    departments = {doc["id"].split("/", 1)[0] for doc in docs}
    assert {"engineering", "finance", "general", "hr", "legal", "security"} <= departments
    assert len(docs) >= 12
    questions_path = Path(__file__).resolve().parents[2] / "evaluation" / "questions" / "company_v2.json"  # not relative to the working directory
    questions = json.loads(questions_path.read_text(encoding="utf-8"))
    kinds = {question["kind"] for question in questions}
    assert {"exact", "synonym", "related", "restricted", "ambiguous", "unanswerable", "irrelevant"} <= kinds
