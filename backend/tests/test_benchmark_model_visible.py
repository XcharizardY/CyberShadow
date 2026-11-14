"""Evidence metrics must be scored on what the model was actually shown, not on everything retrieved.

Production sends only the first `llm_context_limit` chunks to the model (and citations come from exactly that list),
so a benchmark that scores all top-k chunks can report "correct evidence" the model never saw.
"""
import json

import pytest

from app import evidence
from app.config import get_settings
from evaluation import run as bench


@pytest.fixture()
def two_doc_dataset(tmp_path, monkeypatch):
    docs = tmp_path / "datasets" / "company_v2"
    (docs / "a").mkdir(parents=True)
    (docs / "b").mkdir()
    (docs / "c").mkdir()
    (docs / "a" / "one.md").write_text("alpha policy covers apples and oranges fruit", encoding="utf-8")
    (docs / "b" / "two.md").write_text("beta procedure covers apples and bananas fruit", encoding="utf-8")
    (docs / "c" / "three.md").write_text("gamma standard about rockets and engines", encoding="utf-8")
    (tmp_path / "questions").mkdir()
    question = {"id": "m", "role": "employee", "query": "apples and fruit", "kind": "multi_document",
                "expected_documents": ["a/one.md", "b/two.md"], "expected_facts": ["apples and oranges", "apples and bananas"]}
    (tmp_path / "questions" / "company_v2.json").write_text(json.dumps([question]), encoding="utf-8")
    monkeypatch.setattr(bench, "ROOT", tmp_path)
    monkeypatch.setattr(get_settings(), "minimum_retrieval_score", 0.0)  # never refuse by threshold in these tests


def test_model_visible_metrics_follow_the_context_limit(two_doc_dataset, monkeypatch):
    monkeypatch.setattr(get_settings(), "llm_context_limit", 1)
    monkeypatch.setattr(evidence, "CLOSE_CALL_MARGIN", -1.0)  # the two documents are nearly tied, which would widen the window; this test needs one chunk
    report = bench.run("deterministic", 2, "hybrid", "company_v2")
    case = report["cases"][0]
    # Retrieval-level numbers are unchanged: both documents were retrieved and both support the facts.
    assert case["recall_at_k"] == 1.0 and case["citation_linkage_correct"] is True and case["citation_evidence_correct"] is True
    # But the model only saw one chunk, so model-visible numbers must say so.
    assert len(case["model_visible_documents"]) == 1
    assert case["model_visible_recall"] == 0.5
    assert case["model_visible_linkage_correct"] is False
    assert case["model_visible_evidence_correct"] is False
    metrics = report["citation_metrics"]
    assert metrics["model_visible_linkage_accuracy"] == 0.0 and metrics["model_visible_recall"] == 0.5


def test_a_near_tie_shows_both_documents_even_at_context_limit_one(two_doc_dataset, monkeypatch):
    monkeypatch.setattr(get_settings(), "llm_context_limit", 1)
    case = bench.run("deterministic", 2, "hybrid", "company_v2")["cases"][0]
    assert len(case["model_visible_documents"]) == 2 and case["model_visible_recall"] == 1.0


def test_a_wider_context_limit_restores_model_visible_evidence(two_doc_dataset, monkeypatch):
    monkeypatch.setattr(get_settings(), "llm_context_limit", 2)
    case = bench.run("deterministic", 2, "hybrid", "company_v2")["cases"][0]
    assert case["model_visible_recall"] == 1.0
    assert case["model_visible_linkage_correct"] is True and case["model_visible_evidence_correct"] is True


def test_a_threshold_refusal_shows_the_model_nothing(two_doc_dataset, monkeypatch):
    monkeypatch.setattr(get_settings(), "llm_context_limit", 2)
    monkeypatch.setattr(get_settings(), "minimum_retrieval_score", 0.99)  # refuses by threshold, as production would
    case = bench.run("deterministic", 2, "hybrid", "company_v2")["cases"][0]
    assert case["refused_by_threshold"] is True
    assert case["model_visible_documents"] == [] and case["model_visible_recall"] == 0.0
