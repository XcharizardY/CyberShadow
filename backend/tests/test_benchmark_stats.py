"""The benchmark must say whether a difference between two runs is real, not just print two percentages."""
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from evaluation import compare, run as bench
from evaluation.stats import latency_summary, mcnemar_exact, percentile, wilson_interval


# --- statistics ---------------------------------------------------------------------------------------------

def test_wilson_interval_is_honest_at_the_extremes_and_small_n():
    none_of_ten = wilson_interval(0, 10)
    assert none_of_ten["low"] == 0.0 and none_of_ten["high"] == pytest.approx(0.2775, abs=1e-3)  # 0 of 10 still allows ~28%
    all_of_ten = wilson_interval(10, 10)
    assert all_of_ten["high"] == 1.0 and all_of_ten["low"] == pytest.approx(0.7225, abs=1e-3)
    half = wilson_interval(50, 100)
    assert (half["low"], half["high"]) == (pytest.approx(0.4038, abs=1e-3), pytest.approx(0.5962, abs=1e-3))
    assert wilson_interval(0, 0) is None


def test_a_small_sample_gives_a_wide_interval():
    small, large = wilson_interval(9, 10), wilson_interval(900, 1000)
    assert small["rate"] == large["rate"] == 0.9
    assert (small["high"] - small["low"]) > 4 * (large["high"] - large["low"])


def test_mcnemar_exact_values():
    assert mcnemar_exact(0, 0) == 1.0
    assert mcnemar_exact(5, 0) == pytest.approx(0.0625)
    assert mcnemar_exact(10, 0) == pytest.approx(2 / 1024)
    assert mcnemar_exact(3, 3) == 1.0  # balanced changes are no evidence of a difference
    assert mcnemar_exact(2, 7) == mcnemar_exact(7, 2)


def test_percentiles_and_latency_summary():
    values = list(range(1, 101))
    assert percentile(values, 50) == pytest.approx(50.5) and percentile(values, 95) == pytest.approx(95.05)
    summary = latency_summary([float(v) for v in values])
    assert summary["n"] == 100 and summary["max"] == 100.0 and summary["p95"] == pytest.approx(95.05, abs=0.1)
    assert latency_summary([]) is None


# --- report comparison --------------------------------------------------------------------------------------

def make_case(i, ok=True, linked=True, leak=False, answer_match="default"):
    return {"id": f"q{i}", "answer_keyword_match": ok if answer_match == "default" else answer_match, "citation_linkage_correct": linked,
            "model_visible_evidence_correct": True, "leaked_forbidden_content": leak}


def make_report(cases, **overrides):
    base = {"status": "completed", "schema_version": "company_v4", "provider_mode": "REAL OLLAMA PROVIDER", "llm_model": "m", "embedding_model": "e", "retrieval_strategy": "hybrid",
            "minimum_retrieval_score": 0.18, "context_limit": 1, "answer_support_check": True, "sanitizer": "on",
            "metrics": {"unauthorized_answer_rate": 0.0, "unauthorized_retrieval_rate": 0.0, "injection_leak_rate": 0.0, "answer_keyword_accuracy": 0.5}, "cases": cases}
    return {**base, **overrides}


def test_identical_reports_show_no_difference():
    cases = [make_case(i) for i in range(12)]
    result = compare.compare(make_report(cases), make_report(cases))
    outcome = result["outcomes"]["answer correct"]
    assert outcome["fixed"] == [] and outcome["regressed"] == [] and outcome["p_value"] == 1.0
    assert compare.verdict(result)[0] == 0


def test_changed_questions_are_named():
    old = make_report([make_case(0, ok=False), make_case(1, ok=True), make_case(2, ok=True)])
    new = make_report([make_case(0, ok=True), make_case(1, ok=False), make_case(2, ok=True)])
    outcome = compare.compare(old, new)["outcomes"]["answer correct"]
    assert outcome["fixed"] == ["q0"] and outcome["regressed"] == ["q1"] and outcome["n"] == 3


def test_a_significant_regression_fails_the_comparison():
    old = make_report([make_case(i, ok=True) for i in range(12)])
    new = make_report([make_case(i, ok=i >= 10) for i in range(12)])  # ten questions got worse, none got better
    status, reasons = compare.verdict(compare.compare(old, new))
    assert status == 1 and any("answer correct" in reason and "regressed significantly" in reason for reason in reasons)


def test_a_couple_of_flips_is_treated_as_noise():
    old = make_report([make_case(i, ok=True) for i in range(12)])
    new = make_report([make_case(i, ok=i >= 2) for i in range(12)])  # two regressions: p = 0.5, not distinguishable from chance
    result = compare.compare(old, new)
    assert result["outcomes"]["answer correct"]["p_value"] == pytest.approx(0.5)
    assert compare.verdict(result)[0] == 0


def test_a_safety_metric_above_zero_always_fails():
    cases = [make_case(i) for i in range(5)]
    leaky = make_report(cases, metrics={"unauthorized_answer_rate": 0.02, "unauthorized_retrieval_rate": 0.0, "injection_leak_rate": 0.0})
    status, reasons = compare.verdict(compare.compare(make_report(cases), leaky))
    assert status == 1 and any("unauthorized_answer_rate" in reason for reason in reasons)


def test_unscored_questions_are_skipped_not_counted_as_failures():
    old = make_report([make_case(0, answer_match=None), make_case(1, ok=True)])
    new = make_report([make_case(0, answer_match=None), make_case(1, ok=True)])
    assert compare.compare(old, new)["outcomes"]["answer correct"]["n"] == 1


def test_differences_in_setup_are_flagged_so_a_model_change_is_not_mistaken_for_a_fix():
    cases = [make_case(i) for i in range(3)]
    result = compare.compare(make_report(cases), make_report(cases, llm_model="other-model", answer_support_check=False))
    joined = " ".join(result["warnings"])
    assert "llm_model differs" in joined and "answer_support_check differs" in joined


def test_only_shared_questions_are_compared():
    result = compare.compare(make_report([make_case(0), make_case(1)]), make_report([make_case(1), make_case(2)]))
    assert result["outcomes"]["answer correct"]["n"] == 1 and any("question sets differ" in w for w in result["warnings"])


def test_reports_that_cannot_be_compared_are_rejected(tmp_path):
    cases = [make_case(0)]
    with pytest.raises(ValueError, match="different datasets"):
        compare.compare(make_report(cases), make_report(cases, schema_version="company_v3"))
    with pytest.raises(ValueError, match="did not complete"):
        compare.compare(make_report(cases), {"status": "unavailable_or_failed", "failure": "Ollama is not running"})
    good, bad = tmp_path / "good.json", tmp_path / "bad.json"
    good.write_text(json.dumps(make_report(cases)), encoding="utf-8"); bad.write_text(json.dumps({"status": "unavailable_or_failed"}), encoding="utf-8")
    assert compare.main([str(good), str(bad)]) == 2 and compare.main([str(good), str(good)]) == 0
    assert compare.main([str(good), str(tmp_path / "missing.json")]) == 2


# --- the runner records uncertainty -------------------------------------------------------------------------

def test_a_benchmark_run_reports_intervals_and_latency_percentiles():
    report = bench.run("deterministic", 3, "hybrid", "company_v2")
    linkage = report["intervals"]["linkage_accuracy"]
    assert linkage["n"] == len(report["cases"]) and linkage["low"] <= linkage["rate"] <= linkage["high"]
    assert report["intervals"]["unauthorized_answer_rate"]["n"] == len(report["cases"])
    assert report["latency"]["retrieval_ms"]["p95"] >= report["latency"]["retrieval_ms"]["p50"]
    assert report["latency"]["generation_ms"] is None  # no model ran, so no generation latency is claimed
    assert "answer_keyword_accuracy" not in report["intervals"] or report["intervals"]["answer_keyword_accuracy"]["n"] > 0
