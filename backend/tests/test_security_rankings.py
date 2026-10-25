"""SA2-9: analyst ranking labels and queue-order evaluation (evaluation/security_rankings.py)."""
from __future__ import annotations

import json
import math

import pytest

from evaluation import security_rankings as r


def _document(**overrides):
    document = {
        "schema_version": 1,
        "dataset": "security_v1",
        "labeller": "Analyst A",
        "labelled_at": "2026-11-18T12:00:00Z",
        "cohorts": [{
            "name": "manager-active",
            "role": "manager",
            "relevant_min_gain": 60,
            "gains": {"F-1008": 100, "F-1016": 90, "F-1001": 70, "F-1002": 50},
        }],
    }
    document.update(overrides)
    return document


def _labels(**overrides):
    return r.parse_ranking_labels(_document(**overrides))


def test_valid_labels_keep_provenance_and_normalize_finding_ids():
    document = _document(notes="Pilot session")
    document["cohorts"][0]["gains"] = {"f-1008": 100, "F-1016": 90}
    labels = r.parse_ranking_labels(document)
    assert labels.dataset == "security_v1"
    assert labels.labeller == "Analyst A"
    assert labels.labelled_at == "2026-11-18T12:00:00Z"
    assert labels.notes == "Pilot session"
    assert labels.cohorts[0].role == "manager"
    assert labels.cohorts[0].relevant_min_gain == 60.0
    assert labels.cohorts[0].gains == {"F-1008": 100.0, "F-1016": 90.0}


def test_load_reads_utf8_bom_and_rejects_missing_or_malformed_files(tmp_path):
    path = tmp_path / "labels.json"
    path.write_text("\ufeff" + json.dumps(_document()), encoding="utf-8")
    assert r.load_ranking_labels(path).labeller == "Analyst A"

    with pytest.raises(r.RankingLabelError, match="cannot read"):
        r.load_ranking_labels(tmp_path / "absent.json")

    broken = tmp_path / "broken.json"
    broken.write_text("{not json", encoding="utf-8")
    with pytest.raises(r.RankingLabelError, match="not valid JSON"):
        r.load_ranking_labels(broken)


@pytest.mark.parametrize("field,value", [
    ("schema_version", 2),
    ("schema_version", True),
    ("dataset", "company_v7"),
    ("labeller", ""),
    ("labeller", None),
    ("labelled_at", "not-a-date"),
])
def test_document_fields_are_versioned_and_required(field, value):
    with pytest.raises(r.RankingLabelError):
        r.parse_ranking_labels(_document(**{field: value}))


def test_cohorts_must_be_unique_and_use_a_known_role():
    duplicate = _document()
    duplicate["cohorts"].append(dict(duplicate["cohorts"][0], name="MANAGER-ACTIVE"))
    with pytest.raises(r.RankingLabelError, match="repeated"):
        r.parse_ranking_labels(duplicate)

    with pytest.raises(r.RankingLabelError, match="role"):
        r.parse_ranking_labels(_document(cohorts=[{
            "name": "everyone", "role": "everyone", "gains": {"F-1008": 100},
        }]))


@pytest.mark.parametrize("gains", [
    {},
    {"F-1008": -1},
    {"F-1008": True},
    {"F-1008": float("nan")},
    {"F-1008": float("inf")},
    {"F-1008": 0},
    {"f-1008": 100, "F-1008": 50},
])
def test_gains_must_be_distinct_finite_non_negative_numbers_with_a_positive_value(gains):
    with pytest.raises(r.RankingLabelError):
        r.parse_ranking_labels(_document(cohorts=[{
            "name": "manager", "role": "manager", "gains": gains,
        }]))


def test_relevant_threshold_must_be_reachable():
    with pytest.raises(r.RankingLabelError, match="relevant_min_gain"):
        r.parse_ranking_labels(_document(cohorts=[{
            "name": "manager",
            "role": "manager",
            "relevant_min_gain": 200,
            "gains": {"F-1008": 100},
        }]))


def test_labels_may_only_name_findings_in_the_dataset():
    with pytest.raises(r.RankingLabelError, match="not in the dataset"):
        r.parse_ranking_labels(
            _document(),
            known_finding_ids={"F-1008", "F-1016", "F-1001"},
        )


def test_a_perfect_queue_scores_one_and_a_reversed_queue_scores_less():
    labels = _labels()
    perfect = r.evaluate_rankings(
        labels,
        {"manager": ["F-1008", "F-1016", "F-1001", "F-1002"]},
        queue_totals={"manager": 4},
    )
    assert perfect["status"] == "evaluated"
    assert perfect["precision_at_5"] == 0.6  # four returned items / k=5, all relevant
    assert perfect["ndcg_at_10"] == 1.0
    assert perfect["cohorts"][0]["unmatched_label_ids"] == []

    reversed_ranking = r.evaluate_rankings(
        labels,
        {"manager": ["F-1002", "F-1001", "F-1016", "F-1008"]},
        queue_totals={"manager": 4},
    )
    assert reversed_ranking["precision_at_5"] == 0.6
    assert 0.0 < reversed_ranking["ndcg_at_10"] < 1.0


def test_precision_uses_the_cohort_relevant_cutoff_not_every_labelled_item():
    labels = r.parse_ranking_labels(_document(cohorts=[{
        "name": "manager",
        "role": "manager",
        "relevant_min_gain": 60,
        "gains": {"F-1008": 100, "F-1002": 50},
    }]))
    result = r.evaluate_rankings(
        labels,
        {"manager": ["F-1002", "F-1008"]},
        queue_totals={"manager": 2},
    )
    assert result["precision_at_5"] == 0.2
    assert 0.0 < result["ndcg_at_10"] < 1.0


def test_cohorts_are_averaged_and_unmatched_labels_are_reported():
    document = _document()
    document["cohorts"].append({
        "name": "employee-active",
        "role": "employee",
        "relevant_min_gain": 1,
        "gains": {"F-9000": 100},
    })
    labels = r.parse_ranking_labels(document)
    result = r.evaluate_rankings(
        labels,
        {
            "manager": ["F-1008", "F-1016", "F-1001", "F-1002"],
            "employee": ["F-1002", "F-1001"],
        },
        queue_totals={"manager": 4, "employee": 2},
    )
    assert result["cohorts_evaluated"] == 2
    assert result["precision_at_5"] == 0.3
    assert result["ndcg_at_10"] == 0.5
    employee = result["cohorts"][1]
    assert employee["unmatched_label_ids"] == ["F-9000"]
    assert employee["precision_at_5"] == 0.0
    assert employee["ndcg_at_10"] == 0.0


def test_a_truncated_queue_does_not_call_labels_outside_the_page_unknown():
    labels = r.parse_ranking_labels(_document(cohorts=[{
        "name": "manager", "role": "manager", "gains": {"F-1008": 100, "F-9999": 90},
    }]))
    result = r.evaluate_rankings(
        labels,
        {"manager": ["F-1008"]},
        queue_totals={"manager": 500},
    )
    cohort = result["cohorts"][0]
    assert cohort["queue_truncated"] is True
    assert cohort["unmatched_label_ids"] is None
    assert cohort["queue_total_visible"] == 500
    assert 0.0 < cohort["ndcg_at_10"] < 1.0


def test_missing_role_queue_is_an_error_and_absent_labels_are_not_zero():
    labels = _labels()
    with pytest.raises(ValueError, match="no queue supplied"):
        r.evaluate_rankings(labels, {})
    absent = r.not_evaluated()
    assert absent["status"] == "not_evaluated"
    assert absent["precision_at_5"] is None
    assert absent["ndcg_at_10"] is None
    assert absent["reason"] == r.NO_LABELS_REASON


def test_ndcg_matches_the_shared_metric_and_stays_bounded():
    gains = {f"F-{index}": float(value) for index, value in enumerate([100, 80, 60, 40, 20, 1])}
    labels = r.parse_ranking_labels(_document(cohorts=[{
        "name": "manager", "role": "manager", "relevant_min_gain": 1, "gains": gains,
    }]))
    queue = ["F-5", "F-3", "F-4", "F-0", "F-2", "F-1"]
    result = r.evaluate_rankings(labels, {"manager": queue})
    expected = r.ndcg_at_k(queue, gains, r.NDCG_K)
    assert result["ndcg_at_10"] == pytest.approx(round(expected, 4))
    assert 0.0 <= result["ndcg_at_10"] <= 1.0
    assert not math.isnan(result["ndcg_at_10"])
