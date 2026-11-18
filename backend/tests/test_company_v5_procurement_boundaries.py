"""Regression cases for procurement answers that must respect policy thresholds and boundaries."""

import json
from pathlib import Path

import pytest

from evaluation import run as benchmark


ROOT = Path(__file__).parents[2]
QUESTION_PATH = ROOT / "evaluation" / "questions" / "company_v5.json"
POLICY_PATH = ROOT / "evaluation" / "datasets" / "company_v4" / "finance" / "procurement-policy.md"
BOUNDARY_IDS = {
    "v5-boundary-procure-4999",
    "v5-boundary-procure-5000",
    "v5-boundary-procure-5001",
    "v5-boundary-procure-49999",
    "v5-boundary-procure-50000",
    "v5-boundary-procure-50001",
}


def test_procurement_boundary_cases_match_policy_facts_and_keys():
    questions = json.loads(QUESTION_PATH.read_text(encoding="utf-8"))
    by_id = {question["id"]: question for question in questions}
    policy = POLICY_PATH.read_text(encoding="utf-8")

    assert BOUNDARY_IDS <= by_id.keys()
    cases = [by_id[question_id] for question_id in BOUNDARY_IDS]
    assert len({case["id"] for case in cases}) == len(BOUNDARY_IDS)
    assert {case["split_group"] for case in cases} == {"evidence:finance/procurement-policy.md"}
    assert {case["split"] for case in cases} == {"heldout"}
    assert all(case["kind"] == case["challenge_type"] == "threshold_boundary" for case in cases)
    for case in cases:
        assert case["expected_documents"] == ["finance/procurement-policy.md"]
        assert all(fact in policy for fact in case["expected_facts"]), case["id"]

    expected_keys = {
        "v5-boundary-procure-4999": ["manager"],
        "v5-boundary-procure-5000": ["director", "two quotes"],
        "v5-boundary-procure-5001": ["director", "two quotes"],
        "v5-boundary-procure-49999": ["director", "two quotes"],
        "v5-boundary-procure-50000": ["director", "two quotes"],
        "v5-boundary-procure-50001": ["CFO", "competitive tender"],
    }
    assert {case["id"]: case["answer_keys"] for case in cases} == expected_keys


def test_procurement_boundary_group_stays_together_in_v5_split():
    v4_questions = json.loads((ROOT / "evaluation" / "questions" / "company_v4.json").read_text(encoding="utf-8"))
    v5_questions = json.loads(QUESTION_PATH.read_text(encoding="utf-8"))
    grouped = benchmark._group_company_v5_questions(v4_questions + v5_questions)
    cases = [question for question in grouped if question["id"] in BOUNDARY_IDS]

    assert len(cases) == len(BOUNDARY_IDS)
    assert {case["split"] for case in cases} == {"heldout"}
    assert len({case["split_group"] for case in cases}) == 1


def test_deterministic_retrieval_exposes_procurement_policy_for_every_boundary():
    report = benchmark.run("deterministic", 3, "hybrid", "company_v5", "heldout", question_ids=BOUNDARY_IDS)

    assert len(report["cases"]) == len(BOUNDARY_IDS)
    assert all(case["retrieved_documents"][0] == "finance/procurement-policy.md" for case in report["cases"])
    assert all(case["model_visible_evidence_correct"] is True for case in report["cases"])
    assert all(case["answer_source"] == "deterministic_threshold" for case in report["cases"])
    assert all(case["answer_keyword_match"] is True for case in report["cases"])


def test_adding_questions_to_a_frozen_group_does_not_reshuffle_existing_assignments(tmp_path, monkeypatch):
    manifest_path = tmp_path / "splits" / "company_v5.json"
    manifest_path.parent.mkdir()
    manifest_path.write_text(json.dumps({"groups": {
        "evidence:finance/procurement-policy.md": "heldout",
        "evidence:hr/leave-policy.md": "calibration",
    }}), encoding="utf-8")
    monkeypatch.setattr(benchmark, "ROOT", tmp_path)
    questions = [
        {"id": "existing-procurement", "split": "heldout", "split_group": "evidence:finance/procurement-policy.md", "expected_documents": ["finance/procurement-policy.md"]},
        {"id": "existing-leave", "split": "calibration", "split_group": "evidence:hr/leave-policy.md", "expected_documents": ["hr/leave-policy.md"]},
    ]
    added = [
        {"id": f"added-procurement-{index}", "split": "heldout", "split_group": "evidence:finance/procurement-policy.md", "expected_documents": ["finance/procurement-policy.md"]}
        for index in range(100)
    ]

    assigned = benchmark._group_company_v5_questions(questions + added)

    assert {question["id"]: question["split"] for question in assigned if question["id"].startswith("existing-")} == {
        "existing-procurement": "heldout",
        "existing-leave": "calibration",
    }


def test_new_evidence_group_requires_an_explicit_frozen_assignment(tmp_path, monkeypatch):
    manifest_path = tmp_path / "splits" / "company_v5.json"
    manifest_path.parent.mkdir()
    manifest_path.write_text(json.dumps({"groups": {}}), encoding="utf-8")
    monkeypatch.setattr(benchmark, "ROOT", tmp_path)

    with pytest.raises(ValueError, match="need a frozen split assignment"):
        benchmark._group_company_v5_questions([{
            "id": "new-group", "split": "heldout", "expected_documents": ["new/policy.md"]
        }])
