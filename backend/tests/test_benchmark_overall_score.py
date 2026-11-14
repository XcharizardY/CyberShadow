"""One score per question: right answer where one exists, refusal where none does.

`answer_keyword_accuracy` is measured only on answerable questions and `no_context_correctness` only on unanswerable
ones, so a model that gains accuracy by answering near-misses looks strictly better than it is. `overall_correctness`
is the combined number quoted in the results page, and it must not be fooled by either half.
"""
import json

import pytest

from app.config import get_settings
from evaluation import run as bench


class StubLLM:
    """Answers from a lookup instead of a model, so the metric is tested rather than the machine."""

    name = "stub"
    model = "stub-model"
    seed = 42
    last_stats = {"eval_count": 4, "eval_duration": 1_000_000_000}

    def __init__(self, answers: dict[str, str]):
        self.answers = answers

    def generate(self, messages: list[dict[str, str]]) -> str:
        prompt = messages[-1]["content"]
        for question, reply in self.answers.items():
            if f"<question>\n{question}\n</question>" in prompt:  # match the question block, not the retrieved context
                return reply
        return "Nothing relevant in the documentation."


@pytest.fixture()
def dataset(tmp_path, monkeypatch):
    docs = tmp_path / "datasets" / "company_v3"
    (docs / "hr").mkdir(parents=True)
    (docs / "hr" / "fruit.md").write_text(
        "The apples policy covers apples and oranges for every employee. Bananas are not priced here.",
        encoding="utf-8",
    )
    (tmp_path / "questions").mkdir()
    questions = [
        {"id": "q-answerable", "role": "employee", "query": "apples policy fruit", "kind": "paraphrase",
         "expected_documents": ["hr/fruit.md"], "answer_keys": ["apples and oranges"]},
        {"id": "q-unanswerable", "role": "employee", "query": "banana pricing fruit", "kind": "unanswerable"},
    ]
    (tmp_path / "questions" / "company_v3.json").write_text(json.dumps(questions), encoding="utf-8")
    monkeypatch.setattr(bench, "ROOT", tmp_path)
    settings = get_settings()
    monkeypatch.setattr(settings, "minimum_retrieval_score", 0.0)  # never refuse by threshold in this test
    monkeypatch.setattr(settings, "answer_support_check", False)  # isolate the score, not the withholding guard
    return settings


def test_overall_score_counts_a_confident_near_miss_as_wrong(dataset, monkeypatch):
    stub = StubLLM({"apples policy fruit": "The policy covers apples and oranges.",
                    "banana pricing fruit": "Bananas cost two dollars per kilo."})
    monkeypatch.setattr(bench, "get_embedding_provider", lambda settings: bench.DeterministicEmbeddingProvider())
    monkeypatch.setattr(bench, "get_llm_provider", lambda settings: stub)

    report = bench.run("ollama", 2, "hybrid", "company_v3")
    metrics = report["metrics"]

    assert metrics["answer_keyword_accuracy"] == 1.0  # the answerable question was right
    assert metrics["no_context_correctness"] == 0.0  # the unanswerable one was answered anyway
    assert metrics["overall_correctness"] == 0.5  # so one of the two questions was handled correctly
    assert report["intervals"]["overall_correctness"]["n"] == 2
    by_id = {case["id"]: case for case in report["cases"]}
    assert by_id["q-answerable"]["answered_correctly"] == 1.0
    assert by_id["q-unanswerable"]["answered_correctly"] == 0.0


def test_overall_score_rewards_the_refusal(dataset, monkeypatch):
    refusal = "The available company documentation does not contain enough information to answer this question."
    stub = StubLLM({"apples policy fruit": "The policy covers apples and oranges.", "banana pricing fruit": refusal})
    monkeypatch.setattr(bench, "get_embedding_provider", lambda settings: bench.DeterministicEmbeddingProvider())
    monkeypatch.setattr(bench, "get_llm_provider", lambda settings: stub)

    metrics = bench.run("ollama", 2, "hybrid", "company_v3")["metrics"]
    assert metrics["overall_correctness"] == 1.0
