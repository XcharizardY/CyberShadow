"""Evidence selection: one chunk by default, a second source only for compound questions.

The company_v3 sweep showed extra chunks help multi-document questions (0.0 -> 0.6) and badly hurt ordinary ones
(exact 1.0 -> 0.5, paraphrase 0.625 -> 0.125) on the small local model, so widening must stay narrow and measured.
"""
import json
from pathlib import Path

import pytest

from app.evidence import COMPOUND_MIN_SCORE_RATIO, decompose_question, is_compound_question, select_evidence
from app.rag import Retrieved, build_messages, context_window

QUESTIONS = Path(__file__).parents[2] / "evaluation" / "questions" / "company_v3.json"

# Single-source questions whose wording looks compound. They only cost one extra, near-relevant chunk (the score gate still
# applies) and are listed so any change to the heuristic that adds or removes one is a deliberate decision.
KNOWN_OVER_TRIGGERS = {"v3-para-wfh", "v3-restricted-acquisition-manager"}


def chunk(document_id: int, score: float, name: str | None = None) -> Retrieved:
    return Retrieved(document_id, name or f"doc{document_id}.md", document_id * 10, f"text of document {document_id}", score, "S", 0)


@pytest.mark.parametrize("question", [
    "How fast must support answer a P1 ticket, and who coordinates the incident?",
    "A customer wants a 25 percent discount plus a custom liability clause. Who has to approve each?",
    "How many paid vacation days and paid sick days do employees get?",
    "Can I deploy an emergency fix, and what must be recorded afterwards?",
    "What is the vendor security review time and the NDA validity period?",
    "What is the leave policy as well as the sick policy?",
    "Who approves travel? Who approves expenses?",
])
def test_compound_questions_are_recognised(question):
    assert is_compound_question(question)


@pytest.mark.parametrize("question", [
    "How many days off can I take each year?",
    "Who coordinates a severity-one incident?",
    "What do I need to use when working from a cafe?",
    "Terms and conditions for contractors?",
    "What is the capital of Canada?",
])
def test_ordinary_questions_are_not(question):
    assert not is_compound_question(question)


def test_the_real_question_set_is_classified_as_expected():
    questions = json.loads(QUESTIONS.read_text(encoding="utf-8"))
    flagged = {q["id"] for q in questions if is_compound_question(q["query"])}
    multi = {q["id"] for q in questions if q["kind"] == "multi_document"}
    assert multi <= flagged, f"multi-document questions not recognised as compound: {sorted(multi - flagged)}"
    assert flagged - multi == KNOWN_OVER_TRIGGERS


def test_an_ordinary_question_with_a_clear_winner_gets_exactly_one_chunk():
    found = [chunk(1, 0.6), chunk(2, 0.5), chunk(3, 0.45)]  # a near-tie would widen it too: see test_close_call_evidence.py
    assert select_evidence(found, 1, "How many days off can I take each year?") == [found[0]]
    assert select_evidence(found, 1) == [found[0]]  # no question, no widening


def test_a_compound_question_adds_the_best_other_document():
    found = [chunk(1, 0.60), chunk(2, 0.52), chunk(3, 0.45)]
    assert select_evidence(found, 1, "Who approves the discount, and who reviews the contract?") == [found[0], found[1]]


def test_chunks_from_the_same_document_do_not_count_as_a_second_source():
    found = [chunk(1, 0.60), chunk(1, 0.59), chunk(2, 0.50)]
    assert select_evidence(found, 1, "A, and what about B?") == [found[0], found[2]]


def test_the_second_source_must_be_nearly_as_relevant():
    weak = chunk(2, 0.60 * COMPOUND_MIN_SCORE_RATIO - 0.01)
    assert select_evidence([chunk(1, 0.60), weak], 1, "A, and what about B?") == [chunk(1, 0.60)]
    assert select_evidence([chunk(1, 0.60), chunk(2, 0.60 * COMPOUND_MIN_SCORE_RATIO)], 1, "A, and what about B?")[1].document_id == 2


def test_an_explicit_larger_limit_is_respected_and_never_shrunk():
    found = [chunk(1, 0.6), chunk(2, 0.55), chunk(3, 0.5)]
    assert select_evidence(found, 3, "A, and what about B?") == found
    assert select_evidence(found, 2, "ordinary question") == found[:2]


def test_empty_and_single_result_lists_are_safe():
    assert select_evidence([], 1, "A, and what about B?") == []
    only = [chunk(1, 0.6)]
    assert select_evidence(only, 1, "A, and what about B?") == only


def test_shared_preposition_decomposition_keeps_the_detector_contract():
    question = "What deadlines apply to a data subject access request and to employment records?"
    assert decompose_question(question) == (
        "What deadlines apply to a data subject access request",
        "What deadlines apply to employment records",
    )
    assert not is_compound_question(question)
    assert decompose_question("What deadlines apply to a data subject access request?") == ()


def test_independently_phrased_question_clauses_are_decomposed():
    question = "Do I need CFO approval for business class, and what is the daily meal limit on a trip?"
    assert decompose_question(question) == (
        "Do I need CFO approval for business class",
        "what is the daily meal limit on a trip",
    )
    assert decompose_question("What is the daily meal limit on a trip?") == ()


def test_decomposed_question_selects_the_best_chunk_for_each_part():
    question = "What deadlines apply to a data subject access request and to employment records?"
    found = [
        Retrieved(1, "privacy-requests.md", 10, "DSAR response deadline is 30 days.", .62, part_scores=(.62, .08)),
        Retrieved(3, "data-classification.md", 30, "Customer personal data is Confidential.", .55, part_scores=(.53, .09)),
        Retrieved(2, "records-retention.md", 20, "Employment records are retained for 7 years.", .52, part_scores=(.07, .56)),
    ]

    assert [item.document_id for item in select_evidence(found, 1, question, minimum_score=.18)] == [1, 2]


def test_decomposed_question_does_not_add_a_below_threshold_part():
    question = "What deadlines apply to a data subject access request and to employment records?"
    found = [
        Retrieved(1, "privacy-requests.md", 10, "DSAR response deadline is 30 days.", .62, part_scores=(.62, .08)),
        Retrieved(2, "records-retention.md", 20, "Employment records are retained for 7 years.", .17, part_scores=(.07, .17)),
    ]

    assert select_evidence(found, 1, question, minimum_score=.18) == [found[0]]


def test_context_window_and_the_prompt_agree_on_what_the_model_sees():
    found = [chunk(1, 0.60, "sales.md"), chunk(2, 0.55, "legal.md"), chunk(3, 0.50, "other.md")]
    compound = "A customer wants a discount plus a liability clause. Who approves each?"
    assert [item.filename for item in context_window(found, 1, compound)] == ["sales.md", "legal.md"]
    content = build_messages(compound, found, context_limit=1)[1]["content"]
    assert "sales.md" in content and "legal.md" in content and "other.md" not in content
    simple = build_messages("How many days off do I get?", found, context_limit=1)[1]["content"]
    assert "sales.md" in simple and "legal.md" not in simple
