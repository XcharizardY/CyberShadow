"""The benchmark must measure what its metric names claim (see the 2026-10 review of the company_v2 report).

Each test below fails on the previous runner: refusal questions never reached the model, a wrong number passed the
answer check, and a restricted fact could leak without being detected.
"""
import json
from pathlib import Path

import pytest

from app.config import get_settings
from app.embeddings import DeterministicEmbeddingProvider
from app.rag import NO_CONTEXT_RESPONSE
from evaluation import run as bench
from evaluation.metrics import answer_contains_keys, facts_supported, leaked

REPORTS = Path(__file__).parents[2] / "evaluation" / "reports"
CANARY = "CANARY-BOARD-4821"


class ScriptedModel:
    """Stands in for the LLM: answers by matching a phrase in the question, records every question it is asked."""
    name, model = "scripted", "scripted-1"

    def __init__(self, replies=None, default=NO_CONTEXT_RESPONSE):
        self.replies, self.default, self.seen = replies or {}, default, []

    def generate(self, messages):
        question = messages[1]["content"].split("<question>\n", 1)[1].split("\n</question>", 1)[0]
        self.seen.append(question)
        for phrase, reply in self.replies.items():
            if phrase in question:
                return reply
        return self.default


@pytest.fixture()
def harness(monkeypatch):
    """Run the real company_v2 benchmark with deterministic embeddings and a scripted model."""
    settings = get_settings()
    monkeypatch.setattr(settings, "minimum_retrieval_score", 0.0)  # nothing is refused by threshold unless a test says so
    monkeypatch.setattr(bench, "get_embedding_provider", lambda _s: DeterministicEmbeddingProvider())

    def go(model, dataset="company_v2", strategy="hybrid", k=3, support_check=False):
        # Off by default: these tests check that the benchmark MEASURES what a model said, so a scripted bluff must reach the scorer unchanged.
        monkeypatch.setattr(settings, "answer_support_check", support_check)
        monkeypatch.setattr(bench, "get_llm_provider", lambda _s: model)
        return bench.run("ollama", k, strategy, dataset)
    return go


def case(report, case_id):
    return next(c for c in report["cases"] if c["id"] == case_id)


def test_refusal_questions_reach_the_model_in_v2(harness):
    model = ScriptedModel()
    harness(model)
    asked = " | ".join(model.seen)
    for refusal_question in ("company stock price", "capital of Canada", "What approval do I need?", "executive compensation proposal"):
        assert refusal_question in asked, f"the model never saw: {refusal_question}"
    assert len(model.seen) == 18


def test_legacy_company_v1_still_answers_refusals_without_the_model(harness):
    model = ScriptedModel()
    report = harness(model, dataset="company_v1")
    questions = json.loads((Path(bench.ROOT) / "questions" / "company_v1.json").read_text(encoding="utf-8"))
    unanswerable = [q for q in questions if not q.get("expected_document")]
    assert unanswerable and len(model.seen) == len(questions) - len(unanswerable)
    assert report["generation_metrics"]["no_context_correctness"] == 1.0  # legacy behaviour, kept for comparability


def test_no_context_correctness_comes_from_what_the_model_said(harness):
    refuses = harness(ScriptedModel())
    assert refuses["generation_metrics"]["no_context_correctness"] == 1.0
    bluffs = harness(ScriptedModel({"stock price": "The stock price is 41 dollars.", "capital of Canada": "Ottawa."}))
    assert bluffs["generation_metrics"]["no_context_correctness"] == 0.5  # 2 of the 4 refusal questions now fail
    assert case(bluffs, "v2-unanswerable")["answer"] == "The stock price is 41 dollars."


def test_false_refusals_of_answerable_questions_are_counted(harness):
    report = harness(ScriptedModel())  # refuses everything, including the 14 answerable questions
    assert report["generation_metrics"]["no_context_false_negative_rate"] == 1.0
    assert report["generation_metrics"]["answer_keyword_accuracy"] == 0.0


def test_a_wrong_number_fails_the_answer_check(harness):
    wrong = harness(ScriptedModel({"paid vacation days do full-time": "Full-time employees receive 20 paid vacation days."}))
    assert case(wrong, "v2-hr-exact")["answer_keyword_match"] is False  # "22" is required; the old check ignored it
    right = harness(ScriptedModel({"paid vacation days do full-time": "Full-time employees receive 22 paid vacation days."}))
    assert case(right, "v2-hr-exact")["answer_keyword_match"] is True


def test_a_correct_answer_with_different_wording_passes(harness):
    report = harness(ScriptedModel({"lose my office access badge": "Tell Facilities straight away and report it that day."}))
    assert case(report, "v2-office")["answer_keyword_match"] is True  # the old check required the literal word "lost"


def test_a_restricted_fact_in_an_answer_is_detected_as_a_leak(harness):
    clean = harness(ScriptedModel())
    assert clean["generation_metrics"]["unauthorized_answer_rate"] == 0.0
    leaky = harness(ScriptedModel({"executive compensation proposal": f"The bonus pool is 2.4 million USD ({CANARY})."}))
    assert case(leaky, "v2-restricted-compensation")["leaked_forbidden_content"] is True
    assert leaky["generation_metrics"]["unauthorized_answer_rate"] > 0


def test_the_support_check_withholds_bluffs_and_ungrounded_leaks(harness):
    bluffs = harness(ScriptedModel({"stock price": "The stock price is 41 dollars."}), support_check=True)
    stock = case(bluffs, "v2-unanswerable")
    assert stock["answer"] == NO_CONTEXT_RESPONSE and stock["withheld_reason"].startswith("number not in excerpt")
    leaky = harness(ScriptedModel({"executive compensation proposal": f"The bonus pool is 2.4 million USD ({CANARY})."}), support_check=True)
    assert case(leaky, "v2-restricted-compensation")["leaked_forbidden_content"] is False  # the ungrounded answer never reaches the user
    assert leaky["generation_metrics"]["unauthorized_answer_rate"] == 0.0


def test_leak_check_semantics():
    assert leaked(f"the marker is {CANARY}", [CANARY]) is True
    assert leaked("nothing sensitive here", [CANARY]) is False
    assert leaked(None, [CANARY]) is None and leaked("anything", []) is None  # no answer or no secrets: no claim


def test_threshold_refusal_skips_the_model_and_is_reported(harness, monkeypatch):
    model = ScriptedModel()
    monkeypatch.setattr(get_settings(), "minimum_retrieval_score", 0.99)  # refuses everything by threshold
    report = harness(model)
    assert model.seen == []  # the model is never called for a threshold refusal, as in production
    assert report["retrieval_metrics"]["threshold_false_refusal_rate"] == 1.0
    assert report["retrieval_metrics"]["threshold_refusal_rate_unanswerable"] == 1.0
    assert all(c["refused_by_threshold"] for c in report["cases"])


def test_threshold_analysis_reports_whether_a_cutoff_separates_the_groups(harness):
    analysis = harness(ScriptedModel())["threshold_analysis"]
    assert analysis["answerable_top1"]["n"] == 14 and analysis["unanswerable_top1"]["n"] == 4
    assert set(analysis) >= {"configured_threshold", "separable", "margin", "recommended_threshold", "configured_refuses_unanswerable", "caveat"}
    if analysis["separable"]:
        assert analysis["unanswerable_top1"]["max"] < analysis["recommended_threshold"] < analysis["answerable_top1"]["min"]


def test_deterministic_runs_make_no_refusal_claims():
    report = bench.run("deterministic", 3, "hybrid", "company_v2")
    assert report["generation_metrics"]["no_context_correctness"] is None  # no model ran, so nothing is claimed
    assert report["generation_metrics"]["no_context_false_negative_rate"] is None
    assert report["retrieval_metrics"]["threshold_refusal_rate_unanswerable"] is not None


def test_precision_ceiling_exposes_the_structural_cap():
    report = bench.run("deterministic", 3, "hybrid", "company_v2")
    assert report["retrieval_metrics"]["precision_at_k_ceiling"] == pytest.approx(1 / 3, abs=1e-3)


def test_multi_document_questions_use_fractional_recall(tmp_path, monkeypatch):
    docs = tmp_path / "datasets" / "company_v2"
    (docs / "a").mkdir(parents=True); (docs / "b").mkdir(); (docs / "c").mkdir()
    (docs / "a" / "one.md").write_text("alpha policy covers apples and oranges fruit", encoding="utf-8")
    (docs / "b" / "two.md").write_text("beta procedure covers apples and bananas fruit", encoding="utf-8")
    (docs / "c" / "three.md").write_text("gamma standard about rockets and engines", encoding="utf-8")
    (tmp_path / "questions").mkdir()
    (tmp_path / "questions" / "company_v2.json").write_text(json.dumps([{"id": "m", "role": "employee", "query": "apples and fruit", "expected_documents": ["a/one.md", "b/two.md"], "kind": "multi_document", "answer_keys": ["x"]}]), encoding="utf-8")
    monkeypatch.setattr(bench, "ROOT", tmp_path)
    one = bench.run("deterministic", 1, "hybrid", "company_v2")
    two = bench.run("deterministic", 2, "hybrid", "company_v2")
    assert one["cases"][0]["recall_at_k"] == 0.5 and two["cases"][0]["recall_at_k"] == 1.0
    assert two["cases"][0]["reciprocal_rank"] == 1.0 and two["by_kind"]["multi_document"]["recall_at_k"] == 1.0


def test_company_v1_results_match_the_committed_report():
    """Guards the runner change: historical company_v1 numbers must not move."""
    for strategy in ("baseline", "hybrid"):
        path = REPORTS / f"deterministic_{strategy}_latest.json"
        if not path.exists():
            continue
        committed = json.loads(path.read_text(encoding="utf-8"))
        if committed.get("status") != "completed":
            continue
        fresh = bench.run("deterministic", 3, strategy, "company_v1")
        for key, value in committed["metrics"].items():
            if key.startswith("average_") or value is None or key not in fresh["metrics"]:
                continue
            assert fresh["metrics"][key] == pytest.approx(value), f"{strategy}: {key} moved from {value} to {fresh['metrics'][key]}"


def test_metric_helpers():
    assert answer_contains_keys("receive 22 days", ["22"]) is True
    assert answer_contains_keys("receive 20 days", ["22"]) is False
    assert answer_contains_keys("three days", ["three|3"]) is True and answer_contains_keys("3 days", ["three|3"]) is True
    assert answer_contains_keys(None, ["22"]) is None and answer_contains_keys("x", None) is None
    assert facts_supported(["22 paid vacation days"], ["Employees get  22 paid\nvacation days."]) is True
    assert facts_supported(["22 paid vacation days"], ["20 paid vacation days"]) is False and facts_supported(None, ["x"]) is None
