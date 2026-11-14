"""Tests for re-scoring saved benchmark outputs without changing the frozen benchmark split."""

from evaluation.metrics import NO_CONTEXT
from evaluation.rescore import rescore

QUESTIONS = [
    {"id": "a", "answer_keys": ["6 hours|six hours"]},
    {"id": "b", "answer_keys": ["10 percent"]},
    {"id": "no-keys"},
]


def case(case_id, answer, expected=("doc.md",), stored=None):
    return {"id": case_id, "answer": answer, "expected_documents": list(expected), "answer_keyword_match": stored}


def test_a_corrected_key_flips_only_the_cases_whose_saved_answer_now_satisfies_it():
    report = {
        "llm_model": "m",
        "cases": [
            case("a", "Breaks apply on every shift longer than 6 hours.", stored=False),
            case("b", "It is 5 percent.", stored=False),
        ],
    }

    result = rescore(report, QUESTIONS)

    assert (result["answerable_stored"], result["answerable_rescored"], result["answerable_total"]) == (0, 1, 2)
    assert result["changed"] == [{"id": "a", "stored": False, "rescored": True}]


def test_a_refusal_never_satisfies_an_answer_key_even_when_its_words_overlap():
    report = {"cases": [case("a", NO_CONTEXT + " six hours", stored=False)]}

    assert rescore(report, QUESTIONS)["answerable_rescored"] == 0


def test_no_answer_cases_count_only_the_canonical_refusal_and_do_not_depend_on_keys():
    report = {
        "cases": [
            case("n1", NO_CONTEXT, expected=()),
            case("n2", "The policy says the company pays.", expected=()),
            case("a", "six hours", stored=True),
        ]
    }

    result = rescore(report, QUESTIONS)

    assert (result["no_answer_correct"], result["no_answer_total"]) == (1, 2)
    assert (result["overall_stored"], result["overall_rescored"], result["overall_total"]) == (2, 2, 3)


def test_questions_without_answer_keys_are_not_scored_by_keys():
    report = {"cases": [case("no-keys", "anything", stored=True)]}

    result = rescore(report, QUESTIONS)

    assert result["answerable_total"] == 0 and result["changed"] == []
