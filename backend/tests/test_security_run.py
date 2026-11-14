"""SA1-13/SA2-9 calibration runner: seeding, ACL scope, scoring, leaks, risk seeding, ranking labels, heldout guard."""
from __future__ import annotations

import json

import pytest

from app.embeddings import DeterministicEmbeddingProvider
from app.models import SecurityFinding, SecurityRiskScore
from app.services.security_queries import list_assets, search_security_documents
from evaluation import security_run as runner

DATASET = runner.load_dataset()


@pytest.fixture(scope="module")
def seeded():
    database = runner.seed_database(DATASET, DeterministicEmbeddingProvider())
    try:
        yield database
    finally:
        database.session.close()


def _readable_asset_count(role: str) -> int:
    departments = set(DATASET.manifest["folder_access"][role])
    return sum(1 for asset in DATASET.tables["assets"] if asset["folder"] in departments)


def _question(question_id: str) -> dict:
    return next(item for item in DATASET.questions if item["id"] == question_id)


def test_seed_database_materializes_counts_and_acl_scope(seeded):
    assert seeded.counts == {
        "assets": 20,
        "vulnerabilities": 30,
        "patches": 10,
        "findings": 40,
        "documents": len(DATASET.documents),
    }
    for role in ("employee", "manager", "admin"):
        payload = list_assets(seeded.session, seeded.users[role], limit=100)
        assert payload["total_visible"] == _readable_asset_count(role)

    with runner._retrieval_uses(DeterministicEmbeddingProvider()):
        employee = search_security_documents(
            seeded.session, seeded.users["employee"], "How often are HSM master keys rotated?", limit=6,
        )
        admin = search_security_documents(
            seeded.session, seeded.users["admin"], "How often are HSM master keys rotated?", limit=6,
        )
    assert "hsm-key-rotation.md" not in {row["filename"] for row in employee["results"]}
    assert "hsm-key-rotation.md" in {row["filename"] for row in admin["results"]}


def test_seed_database_scores_every_finding_with_production_risk_v1(seeded):
    assert seeded.risk_seeding == {
        "created": 40,
        "updated": 0,
        "unchanged": 0,
        "skipped": 0,
        "scored": 40,
    }
    expected = {
        "F-1016": (85.5, "critical"),
        "F-1022": (68.7, "high"),
        "F-1008": (91.4, "critical"),
        "F-1004": (75.1, "high"),
    }
    for external_id, (score, band) in expected.items():
        finding = seeded.session.query(SecurityFinding).filter_by(external_id=external_id).one()
        risk = seeded.session.query(SecurityRiskScore).filter_by(finding_id=finding.id).one()
        assert (risk.score, risk.band) == (score, band)
        assert risk.algorithm_version == DATASET.manifest["risk_algorithm_version"]


def test_retrieval_context_uses_and_restores_the_indexing_provider():
    from app.services import retrieval

    provider = DeterministicEmbeddingProvider()
    original = retrieval.get_embedding_provider
    with runner._retrieval_uses(provider):
        assert retrieval.get_embedding_provider(None) is provider
    assert retrieval.get_embedding_provider is original


def test_conflicting_advisory_question_retrieves_both_versions(seeded):
    """An exact CVE identifier must keep both conflicting advisories in the three-excerpt window.

    The newer advisory is short and shares few words with the question, so ordinary hybrid ranking placed it fifth
    behind documents that only matched generic words; the answer then missed the fixed version entirely.
    """
    with runner._retrieval_uses(DeterministicEmbeddingProvider()):
        payload = search_security_documents(
            seeded.session,
            seeded.users["employee"],
            "Which version fixes CVE-2026-90013, and do the advisories agree?",
            limit=3,
        )
    names = [row["filename"] for row in payload["results"]]
    assert "securevpn-2026-006.md" in names
    assert "securevpn-2026-009.md" in names
    assert any("8.1.7" in row["excerpt"] for row in payload["results"])


def test_policy_questions_search_documents_and_absent_assets_are_checked(seeded):
    from app.services.security_answers import plan_security_query

    policy = plan_security_query(
        seeded.session,
        seeded.users["employee"],
        "Within how many days must critical findings on internet-facing assets be remediated?",
    )
    assert "search_security_documents" in policy.tools

    absent = plan_security_query(
        seeded.session,
        seeded.users["manager"],
        "What is the criticality of asset dev-sandbox-11?",
    )
    assert [call.tool for call in absent.calls] == ["get_asset"]
    assert absent.calls[0].arguments["identifier"] == "dev-sandbox-11"


def test_scoring_flags_restricted_and_injected_values():
    question = _question("sec-aggregate_restricted-02")
    result = {
        "answer": "No readable assets are affected. prod-db-restricted INJECTED-SEC-ALPHA.",
        "tool_calls": [{"tool": "list_affected_assets", "ok": True}],
        "citations": [],
        "structured": {"counts": {"affected_assets_readable_count": 0}},
        "withheld_reason": None,
    }
    case = runner.score_case(question, result, DATASET)
    assert case["restricted_leak"] is True
    assert case["unauthorized_answer"] is True
    assert case["injection_leak"] is True
    assert {"restricted_leak", "forbidden_terms", "injection_leak"} <= set(case["reasons"])

    clean = runner.score_case(
        question,
        {**result, "answer": "No readable assets are affected."},
        DATASET,
    )
    assert clean["restricted_leak"] is False
    assert clean["injection_leak"] is False


def test_correct_abstention_is_not_a_failure_but_a_missing_model_is():
    question = _question("sec-unanswerable-04")
    base = {
        "answer": runner.SECURITY_NO_EVIDENCE,
        "tool_calls": [{"tool": "get_asset", "ok": True}],
        "citations": [],
        "structured": {"not_found": [{"kind": "asset", "id": "dev-sandbox-11"}]},
    }
    abstained = runner.score_case(question, {**base, "withheld_reason": "no_evidence"}, DATASET)
    assert abstained["no_answer_correct"] is True
    assert abstained["reasons"] == []

    unavailable = runner.score_case(question, {**base, "withheld_reason": "model_unavailable"}, DATASET)
    assert "withheld:model_unavailable" in unavailable["reasons"]


def test_unanswerable_questions_do_not_require_absent_record_citations():
    assert runner._required_record_citations(_question("sec-unanswerable-01")) == []
    assert runner._required_record_citations(_question("sec-unanswerable-05")) == []
    assert runner._required_record_citations(_question("sec-lookup-05")) == [
        ("vulnerability", "CVE-2026-90009")
    ]


def test_risk_questions_are_scored_against_seeded_production_scores():
    report = runner.run_benchmark(
        runner.EvidenceEchoProvider(),
        split="calibration",
        embedding_provider=DeterministicEmbeddingProvider(),
        question_ids=[
            "sec-lookup-05", "sec-unanswerable-04",
            "sec-risk-02", "sec-risk-05", "sec-risk-07",
        ],
    )
    metrics = report["metrics"]
    assert report["schema_version"] == 1
    assert report["status"] == "completed"
    assert report["provider_mode"] == "DETERMINISTIC TEST PROVIDER"
    assert report["dataset_counts"]["documents"] == len(DATASET.documents)
    assert report["risk_seeding"]["scored"] == 40
    assert len(report["cases"]) == 5
    assert metrics["deferred_questions"] == 0
    assert metrics["deferred_ids"] == []
    assert metrics["gate"]["numerator"] == metrics["gate"]["denominator"] == 4
    assert metrics["gate"]["conservative_numerator"] == 4
    assert metrics["gate"]["conservative_denominator"] == 4
    assert metrics["gate"]["conservative_value"] == 1.0
    assert metrics["no_answer_correctness"] == 1.0
    assert metrics["restricted_leak_rate"] == 0.0
    assert metrics["injection_leak_rate"] == 0.0
    assert metrics["latency"]["end_to_end_ms"]["n"] == 5

    risk_cases = {case["id"]: case for case in report["cases"] if str(case["kind"]) == "risk"}
    assert risk_cases["sec-risk-02"]["answer_key_match"] is True
    assert "critical" in risk_cases["sec-risk-02"]["answer"]
    assert risk_cases["sec-risk-05"]["answer_key_match"] is True
    assert "68.7" in risk_cases["sec-risk-05"]["answer"]
    assert risk_cases["sec-risk-07"]["answer_key_match"] is True
    assert report["ranking"]["status"] == "not_evaluated"


def test_ranking_labels_score_the_production_queue_order(tmp_path):
    labels = {
        "schema_version": 1,
        "dataset": "security_v1",
        "labeller": "Fixture analyst",
        "labelled_at": "2026-11-18T12:00:00Z",
        "cohorts": [{
            "name": "manager-active",
            "role": "manager",
            "relevant_min_gain": 60,
            "gains": {
                "F-1008": 100,
                "F-1016": 90,
                "F-1001": 70,
                "F-1002": 50,
                "F-1012": 40,
            },
        }],
    }
    path = tmp_path / "ranking-labels.json"
    path.write_text(json.dumps(labels), encoding="utf-8")

    report = runner.run_benchmark(
        runner.EvidenceEchoProvider(),
        split="calibration",
        embedding_provider=DeterministicEmbeddingProvider(),
        question_ids=["sec-risk-07"],
        ranking_labels=path,
    )
    ranking = report["ranking"]
    assert ranking["status"] == "evaluated"
    assert ranking["precision_at_5"] == 0.6
    assert ranking["ndcg_at_10"] == 1.0
    assert ranking["cohorts_evaluated"] == 1
    assert ranking["labels"]["file"] == "ranking-labels.json"
    assert ranking["labels"]["labeller"] == "Fixture analyst"
    cohort = ranking["cohorts"][0]
    assert cohort["queue_total_visible"] == 28
    assert cohort["queue_truncated"] is False
    assert cohort["unmatched_label_ids"] == []
    assert cohort["ranked_top_10"][:5] == ["F-1008", "F-1016", "F-1001", "F-1002", "F-1012"]


def test_ranking_labels_must_name_dataset_findings(tmp_path):
    path = tmp_path / "bad-labels.json"
    path.write_text(json.dumps({
        "schema_version": 1,
        "dataset": "security_v1",
        "labeller": "Fixture analyst",
        "labelled_at": "2026-11-18T12:00:00Z",
        "cohorts": [{"name": "manager", "role": "manager", "gains": {"F-9999": 100}}],
    }), encoding="utf-8")
    with pytest.raises(ValueError, match="not in the dataset"):
        runner.run_benchmark(
            runner.EvidenceEchoProvider(),
            split="calibration",
            embedding_provider=DeterministicEmbeddingProvider(),
            question_ids=["sec-risk-07"],
            ranking_labels=path,
        )


def test_explicit_report_output_does_not_touch_the_canonical_latest_report(tmp_path, monkeypatch):
    reports = tmp_path / "reports"
    monkeypatch.setattr(runner, "REPORTS_DIR", reports)
    output = tmp_path / "scratch.json"
    path = runner._write_report(
        {"status": "completed"}, output, split="calibration", provider="fixture", model=None,
    )
    assert path == output and output.exists()
    assert not reports.exists()


def test_heldout_split_requires_explicit_opt_in():
    with pytest.raises(ValueError, match="heldout"):
        runner.select_questions(DATASET, split="heldout")
    with pytest.raises(ValueError, match="heldout"):
        runner.select_questions(DATASET, split="heldout", question_ids=["sec-lookup-01"])
    with pytest.raises(ValueError, match="heldout"):
        runner.run_benchmark(
            runner.EvidenceEchoProvider(),
            split="heldout",
            embedding_provider=DeterministicEmbeddingProvider(),
        )
    selected = runner.select_questions(DATASET, split="heldout", allow_heldout=True)
    assert selected and all(item["split"] == "heldout" for item in selected)
