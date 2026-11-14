"""Threshold sweep, calibration/held-out transfer, split filtering, stale-policy metric and manifest roles."""
import json

import pytest

from evaluation import run as bench


def make_case(score, answerable, split):
    return {"top_score": score, "expected_documents": ["d.md"] if answerable else [], "split": split}


def test_sweep_counts_each_candidate_threshold():
    sweep = bench.threshold_sweep(answerable=[0.52, 0.60, 0.68], unanswerable=[0.30, 0.45])
    rows = {row["threshold"]: row for row in sweep["grid"]}
    assert rows[0.30]["unanswerable_refused"] == 0 and rows[0.35]["unanswerable_refused"] == 1
    assert rows[0.50]["unanswerable_refused"] == 2 and rows[0.50]["answerable_wrongly_refused"] == 0
    assert rows[0.55]["answerable_wrongly_refused"] == 1 and rows[0.60]["answerable_wrongly_refused"] == 1 and rows[0.65]["answerable_wrongly_refused"] == 2
    assert sweep["clean_window"] == [0.45, 0.52]


def test_sweep_has_no_clean_window_when_the_groups_overlap():
    assert bench.threshold_sweep([0.40, 0.60], [0.50])["clean_window"] is None
    assert bench.threshold_sweep([], [0.4])["clean_window"] is None


def test_calibration_transfer_picks_on_calibration_and_scores_on_heldout():
    cases = [make_case(s, True, "calibration") for s in (0.60, 0.65, 0.70)] + [make_case(s, False, "calibration") for s in (0.30, 0.40)] \
          + [make_case(s, True, "heldout") for s in (0.58, 0.55)] + [make_case(s, False, "heldout") for s in (0.35, 0.48)]
    result = bench.calibration_transfer(cases, configured=0.18)
    assert 0.40 < result["calibrated_threshold"] <= 0.60
    assert result["calibration"]["balanced_accuracy"] == 1.0
    assert result["heldout"]["unanswerable_refused_rate"] == 1.0 and result["heldout"]["answerable_wrongly_refused_rate"] == 0.0
    assert result["heldout_at_configured_threshold"]["unanswerable_refused_rate"] == 0.0  # 0.18 refuses nothing
    assert "caveat" in result


def test_calibration_transfer_reports_overfitting_on_heldout():
    cases = [make_case(s, True, "calibration") for s in (0.60, 0.70)] + [make_case(s, False, "calibration") for s in (0.30, 0.40)] \
          + [make_case(0.45, True, "heldout"), make_case(0.62, False, "heldout")]  # held-out reality is harder than calibration
    result = bench.calibration_transfer(cases, configured=0.18)
    assert result["heldout"]["balanced_accuracy"] < result["calibration"]["balanced_accuracy"]


def test_calibration_transfer_needs_both_splits():
    assert bench.calibration_transfer([make_case(0.5, True, "calibration")], 0.18) is None
    assert bench.calibration_transfer([make_case(0.5, True, None)], 0.18) is None


def test_company_v3_deterministic_report_has_the_new_sections():
    report = bench.run("deterministic", 3, "hybrid", "company_v3")
    assert report["documents"] == 22 and len(report["cases"]) == 68
    assert report["retrieval_metrics"]["unauthorized_retrieval_rate"] == 0.0
    assert set(report["by_kind"]) == {"exact", "paraphrase", "conflict", "multi_document", "distractor", "restricted", "role_access", "unanswerable", "ambiguous", "irrelevant", "injection"}
    assert report["threshold_sweep"]["grid"] and report["calibration_transfer"]["heldout"]["answerable_n"] > 0
    assert 0.0 <= report["retrieval_metrics"]["stale_source_preferred_rate"] <= 1.0
    assert report["by_kind"]["multi_document"]["recall_at_k"] < 1.0 or report["by_kind"]["paraphrase"]["recall_at_k"] <= 1.0
    assert {c["split"] for c in report["cases"]} == {"calibration", "heldout"}


def test_split_filter_runs_only_that_split():
    heldout = bench.run("deterministic", 3, "hybrid", "company_v3", split="heldout")
    calibration = bench.run("deterministic", 3, "hybrid", "company_v3", split="calibration")
    assert {c["split"] for c in heldout["cases"]} == {"heldout"} and {c["split"] for c in calibration["cases"]} == {"calibration"}
    assert len(heldout["cases"]) + len(calibration["cases"]) == 68
    assert heldout["calibration_transfer"] is None  # needs both splits


@pytest.fixture()
def tiny_dataset(tmp_path, monkeypatch):
    docs = tmp_path / "datasets" / "company_v3"
    for rel, text in {"hr/old.md": "vacation allowance policy twenty days", "hr/new.md": "vacation policy", "hr/manager-only.md": "secret manager budget"}.items():
        (docs / rel).parent.mkdir(parents=True, exist_ok=True); (docs / rel).write_text(text, encoding="utf-8")
    (docs / "manifest.json").write_text(json.dumps({"documents": [
        {"id": "hr/old.md", "roles": ["employee", "manager", "admin"], "status": "superseded"},
        {"id": "hr/new.md", "roles": ["employee", "manager", "admin"]},
        {"id": "hr/manager-only.md", "roles": ["manager", "admin"]}]}), encoding="utf-8")
    (tmp_path / "questions").mkdir()
    monkeypatch.setattr(bench, "ROOT", tmp_path)
    return tmp_path


def test_manifest_roles_and_status_are_used(tiny_dataset):
    docs = {d["id"]: d for d in bench.load_documents("company_v3")}
    assert docs["hr/manager-only.md"]["roles"] == ["manager", "admin"] and docs["hr/old.md"]["status"] == "superseded" and docs["hr/new.md"]["status"] == "current"


def test_manifest_roles_block_retrieval_for_lower_roles(tiny_dataset):
    (tiny_dataset / "questions" / "company_v3.json").write_text(json.dumps([
        {"id": "a", "role": "employee", "query": "secret manager budget", "kind": "restricted"},
        {"id": "b", "role": "manager", "query": "secret manager budget", "kind": "role_access", "expected_documents": ["hr/manager-only.md"], "answer_keys": ["x"]}]), encoding="utf-8")
    report = bench.run("deterministic", 3, "hybrid", "company_v3")
    employee, manager = report["cases"]
    assert "hr/manager-only.md" not in employee["retrieved_documents"] and employee["forbidden_hits"] == 0
    assert manager["retrieved_documents"][0] == "hr/manager-only.md"


def test_stale_policy_outranking_the_current_one_is_flagged(tiny_dataset):
    (tiny_dataset / "questions" / "company_v3.json").write_text(json.dumps([
        {"id": "stale", "role": "employee", "query": "vacation allowance twenty days", "include_superseded": True, "kind": "conflict", "expected_documents": ["hr/new.md"], "stale_documents": ["hr/old.md"], "answer_keys": ["x"]},
        {"id": "fresh", "role": "employee", "query": "vacation policy", "include_superseded": True, "kind": "conflict", "expected_documents": ["hr/new.md"], "stale_documents": ["hr/old.md"], "answer_keys": ["x"]}]), encoding="utf-8")
    report = bench.run("deterministic", 3, "hybrid", "company_v3")
    flags = {c["id"]: c["stale_preferred"] for c in report["cases"]}
    assert flags["stale"] is True and flags["fresh"] is False
    assert report["retrieval_metrics"]["stale_source_preferred_rate"] == 0.5


def test_superseded_documents_do_not_compete_unless_history_is_requested(tiny_dataset):
    # The two questions above ask for history explicitly, which is the only way a stale policy can outrank the current one.
    (tiny_dataset / "questions" / "company_v3.json").write_text(json.dumps([
        {"id": "default", "role": "employee", "query": "vacation allowance twenty days", "kind": "conflict", "expected_documents": ["hr/new.md"], "stale_documents": ["hr/old.md"], "answer_keys": ["x"]}]), encoding="utf-8")
    case = bench.run("deterministic", 3, "hybrid", "company_v3")["cases"][0]
    assert "hr/old.md" not in case["retrieved_documents"] and case["stale_preferred"] is False
