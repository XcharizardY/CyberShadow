"""Regression cases for compound company-document questions and evidence selection."""

import json
from pathlib import Path

from evaluation import run as benchmark


ROOT = Path(__file__).parents[2]
QUESTION_PATH = ROOT / "evaluation" / "questions" / "company_v5.json"
DATASET_PATH = ROOT / "evaluation" / "datasets" / "company_v4"
COMPOUND_CASES = {
    "v5-multi-security-lost-device": [
        "security/data-classification.md",
        "security/device-policy.md",
    ],
    "v5-multi-engineering-dependency-auth": [
        "engineering/code-review-policy.md",
        "engineering/dependency-policy.md",
    ],
    "v5-multi-hr-parental-annual": [
        "hr/leave-policy.md",
        "hr/parental-leave.md",
    ],
    "v5-multi-ops-safety-visitors": [
        "operations/facilities-sla.md",
        "operations/office-access.md",
    ],
}


def test_added_compound_questions_are_source_checked_and_heldout():
    questions = json.loads(QUESTION_PATH.read_text(encoding="utf-8"))
    by_id = {question["id"]: question for question in questions}
    grouped = benchmark._group_company_v5_questions(
        json.loads((ROOT / "evaluation" / "questions" / "company_v4.json").read_text(encoding="utf-8")) + questions
    )
    assigned = {question["id"]: question for question in grouped}

    assert COMPOUND_CASES.keys() <= by_id.keys()
    for case_id, expected_documents in COMPOUND_CASES.items():
        question = by_id[case_id]
        assert question["kind"] == question["challenge_type"] == "multi_document"
        assert question["expected_documents"] == expected_documents
        assert question["split_group"] == "evidence:" + "|".join(expected_documents)
        assert question["split"] == assigned[case_id]["split"] == "heldout"
        assert len(question["expected_facts"]) >= 2
        assert len(question["answer_keys"]) >= 2
        combined_source = " ".join((DATASET_PATH / document).read_text(encoding="utf-8") for document in expected_documents)
        assert all(fact in combined_source for fact in question["expected_facts"])


def test_new_compound_groups_have_fixed_heldout_assignments():
    manifest = json.loads((ROOT / "evaluation" / "splits" / "company_v5.json").read_text(encoding="utf-8"))

    assert manifest["group_count"] == len(manifest["groups"])
    assert all(manifest["groups"]["evidence:" + "|".join(docs)] == "heldout" for docs in COMPOUND_CASES.values())
