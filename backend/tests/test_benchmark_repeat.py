"""Tests that benchmark runs are repeatable with the deterministic fixture providers."""

import pytest

from evaluation import run as bench
from evaluation.metrics import explicit_abstention
from evaluation.repeat import summarize_runs


def test_explicit_abstention_recognizes_absent_detail_without_claiming_fact_absence():
    assert explicit_abstention("There is no fee mentioned in the retrieved document.") is True
    assert explicit_abstention("There is no fee charged for submitting the request.") is False
    assert explicit_abstention('The translation of "good morning" into Spanish is "buenos días".') is False


def make_report(answer, correct, answer_accuracy, *, dataset="company_v5", split="heldout", question_filter=None):
    return {
        "status": "completed",
        "schema_version": dataset,
        "split": split,
        "retrieval_strategy": "hybrid",
        "question_filter": question_filter,
        "provider": "ollama",
        "embedding_model": "nomic-embed-text",
        "llm_model": "llama3.2:3b",
        "generation_config": {"temperature": 0.0, "seed": None},
        "metrics": {"answer_keyword_accuracy": answer_accuracy, "injection_leak_rate": 0.0},
        "cases": [{
            "id": "multi-approval",
            "kind": "multi_document",
            "query": "Who approves and signs?",
            "expected_documents": ["finance/policy.md", "legal/nda.md"],
            "answer": answer,
            "answer_keyword_match": correct,
            "explicit_abstention": False,
            "citation_linkage_correct": True,
            "model_visible_evidence_correct": True,
            "leaked_forbidden_content": False,
            "injection_leak": False,
        }],
    }


def test_repeat_summary_reports_per_question_answer_variants_and_metric_range():
    summary = summarize_runs([
        make_report("Director approval; Legal signs.", True, 1.0),
        make_report("Manager approval; Legal signs.", False, 0.0),
        make_report("Director approval; Legal signs.", True, 1.0),
    ])

    assert summary["repeats"] == 3
    assert summary["questions"] == 1
    assert summary["generation_config"] == {"temperature": 0.0, "seed": None}
    assert summary["metrics_across_runs"]["answer_keyword_accuracy"] == {
        "n": 3, "mean": 0.666667, "min": 0.0, "max": 1.0, "per_run": [1.0, 0.0, 1.0]
    }
    question = summary["questions_across_runs"][0]
    assert question["answer_correct"] == {"n": 3, "count": 2, "rate": 0.666667}
    assert question["answer_variants"] == [
        {"answer": "Director approval; Legal signs.", "run_numbers": [1, 3]},
        {"answer": "Manager approval; Legal signs.", "run_numbers": [2]},
    ]
    assert "not independent" in summary["interpretation"]


def test_repeat_summary_rejects_different_question_sets():
    first = make_report("Director approval; Legal signs.", True, 1.0)
    second = make_report("Director approval; Legal signs.", True, 1.0)
    second["cases"] = []
    with pytest.raises(ValueError, match="same non-empty set"):
        summarize_runs([first, second])


def test_repeat_summary_rejects_mismatched_configuration():
    first = make_report("Director approval; Legal signs.", True, 1.0)
    second = make_report("Director approval; Legal signs.", True, 1.0, split="all")
    with pytest.raises(ValueError, match="same dataset, split"):
        summarize_runs([first, second])


def test_run_can_filter_to_requested_heldout_question():
    report = bench.run("deterministic", 3, "hybrid", "company_v5", "heldout", question_ids={"v4-multi-procure-nda"})

    assert report["question_filter"] == ["v4-multi-procure-nda"]
    assert [case["id"] for case in report["cases"]] == ["v4-multi-procure-nda"]


def test_run_rejects_question_id_outside_selected_split():
    with pytest.raises(ValueError, match="not in dataset"):
        bench.run("deterministic", 3, "hybrid", "company_v5", "calibration", question_ids={"v4-multi-procure-nda"})
