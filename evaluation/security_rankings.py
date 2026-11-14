"""Analyst ranking labels for the security risk queue (plan SA2-9, ADR-025, ADR-027).

`security_metrics` can score a ranked list against gains, but it deliberately does not decide where those gains come
from. Ranking the synthetic corpus with the same `risk-v1` formula the service uses is circular: it proves the queue
implements the formula, not that the formula ranks what analysts care about. This module loads labels supplied by an
analyst and compares the production queue order with them.

Label file format (JSON, UTF-8, versioned):

```json
{
  "schema_version": 1,
  "dataset": "security_v1",
  "labeller": "Analyst name or role",
  "labelled_at": "2026-11-18T12:00:00Z",
  "notes": "Optional free text",
  "cohorts": [
    {
      "name": "manager-active-findings",
      "role": "manager",
      "relevant_min_gain": 60,
      "gains": {"F-1008": 100, "F-1016": 90, "F-1001": 70}
    }
  ]
}
```

Each cohort is one queue view: `role` selects the same role's readable findings through the production queue, and
`gains` maps a finding's external id to its analyst priority (higher is more important). `relevant_min_gain` (default 1)
is the cutoff for precision@5; NDCG@10 uses the gains directly, so a queue item with no label counts as zero gain.
Finding ids are compared case-insensitively. A label file is data, not code: malformed or inconsistent input raises
`RankingLabelError` instead of being ignored, because a typo would silently turn into a zero gain.

When no labels are supplied the runner reports `not_evaluated` with a reason. Supplying a path that cannot be read or
validated fails the run.
"""
from __future__ import annotations

import json
import math
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from .security_metrics import mean_defined, ndcg_at_k, precision_at_k

DATASET_NAME = "security_v1"
LABEL_SCHEMA_VERSION = 1
PRECISION_K = 5
NDCG_K = 10
COHORT_ROLES = ("employee", "manager", "admin")
DEFAULT_RELEVANT_MIN_GAIN = 1.0
NO_LABELS_REASON = (
    "No analyst ranking labels were supplied; pass --ranking-labels to evaluate ranking quality."
)
_FINDING_ID_RE = re.compile(r"[A-Z0-9][A-Z0-9._-]{0,159}")


class RankingLabelError(ValueError):
    """The label file is unreadable, malformed, or inconsistent with the dataset."""


@dataclass(frozen=True)
class RankingCohort:
    name: str
    role: str
    gains: Mapping[str, float]
    relevant_min_gain: float = DEFAULT_RELEVANT_MIN_GAIN


@dataclass(frozen=True)
class RankingLabels:
    dataset: str
    labeller: str
    labelled_at: str
    cohorts: tuple[RankingCohort, ...]
    notes: str | None = None


def _text(value: Any, field: str, *, maximum: int = 200) -> str:
    if not isinstance(value, str) or not value.strip():
        raise RankingLabelError(f"{field} must be a non-empty string")
    text = value.strip()
    if len(text) > maximum:
        raise RankingLabelError(f"{field} must be at most {maximum} characters")
    return text


def _number(value: Any, field: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise RankingLabelError(f"{field} must be a number")
    number = float(value)
    if not math.isfinite(number) or number < 0:
        raise RankingLabelError(f"{field} must be a finite number of at least 0")
    return number


def _finding_id(value: Any, field: str) -> str:
    text = _text(value, field, maximum=160)
    key = text.upper()
    if not _FINDING_ID_RE.fullmatch(key):
        raise RankingLabelError(
            f"{field} must look like a finding id (letters, digits, '.', '_' or '-'): {text!r}"
        )
    return key


def _labelled_at(value: Any) -> str:
    text = _text(value, "labelled_at", maximum=80)
    try:
        datetime.fromisoformat(text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text)
    except ValueError as exc:
        raise RankingLabelError("labelled_at must be an ISO 8601 timestamp") from exc
    return text


def _cohort(raw: Any, index: int) -> RankingCohort:
    if not isinstance(raw, Mapping):
        raise RankingLabelError(f"cohorts[{index}] must be an object")
    name = _text(raw.get("name"), f"cohorts[{index}].name")
    role = _text(raw.get("role"), f"cohorts[{index}].role").lower()
    if role not in COHORT_ROLES:
        raise RankingLabelError(
            f"cohorts[{index}].role must be one of: {', '.join(COHORT_ROLES)}"
        )
    gains_raw = raw.get("gains")
    if not isinstance(gains_raw, Mapping) or not gains_raw:
        raise RankingLabelError(f"cohorts[{index}].gains must be a non-empty object")
    gains: dict[str, float] = {}
    for key, value in gains_raw.items():
        finding_id = _finding_id(key, f"cohorts[{index}].gains key")
        if finding_id in gains:
            raise RankingLabelError(
                f"cohorts[{index}].gains repeats finding {finding_id} after case normalization"
            )
        gains[finding_id] = _number(value, f"cohorts[{index}].gains[{finding_id}]")
    threshold = _number(
        raw.get("relevant_min_gain", DEFAULT_RELEVANT_MIN_GAIN),
        f"cohorts[{index}].relevant_min_gain",
    )
    if not any(gain > 0 for gain in gains.values()):
        raise RankingLabelError(f"cohorts[{index}].gains must contain at least one positive gain")
    if not any(gain >= threshold for gain in gains.values()):
        raise RankingLabelError(
            f"cohorts[{index}] has no gain at or above relevant_min_gain={threshold:g}"
        )
    return RankingCohort(
        name=name,
        role=role,
        gains=gains,
        relevant_min_gain=threshold,
    )


def parse_ranking_labels(
    raw: Any,
    *,
    dataset: str = DATASET_NAME,
    known_finding_ids: Iterable[str] | None = None,
) -> RankingLabels:
    """Validate a decoded label document. Unknown findings fail when `known_finding_ids` is supplied."""
    if not isinstance(raw, Mapping):
        raise RankingLabelError("ranking labels must be a JSON object")
    version = raw.get("schema_version")
    if isinstance(version, bool) or not isinstance(version, int) or version != LABEL_SCHEMA_VERSION:
        raise RankingLabelError(
            f"schema_version must be {LABEL_SCHEMA_VERSION}"
        )
    label_dataset = _text(raw.get("dataset"), "dataset")
    if label_dataset != dataset:
        raise RankingLabelError(
            f"dataset must be {dataset!r}; the file names {label_dataset!r}"
        )
    labeller = _text(raw.get("labeller"), "labeller")
    labelled_at = _labelled_at(raw.get("labelled_at"))
    notes = raw.get("notes")
    if notes is not None:
        notes = _text(notes, "notes", maximum=2_000)

    cohorts_raw = raw.get("cohorts")
    if not isinstance(cohorts_raw, list) or not cohorts_raw:
        raise RankingLabelError("cohorts must be a non-empty list")
    cohorts = tuple(_cohort(item, index) for index, item in enumerate(cohorts_raw))
    names: set[str] = set()
    for cohort in cohorts:
        key = cohort.name.casefold()
        if key in names:
            raise RankingLabelError(f"cohort name is repeated: {cohort.name!r}")
        names.add(key)

    if known_finding_ids is not None:
        known = {_finding_id(value, "known finding id") for value in known_finding_ids}
        unknown = sorted(
            {finding_id for cohort in cohorts for finding_id in cohort.gains} - known
        )
        if unknown:
            preview = ", ".join(unknown[:10])
            suffix = "" if len(unknown) <= 10 else f" (and {len(unknown) - 10} more)"
            raise RankingLabelError(f"ranking labels name findings not in the dataset: {preview}{suffix}")

    return RankingLabels(
        dataset=label_dataset,
        labeller=labeller,
        labelled_at=labelled_at,
        cohorts=cohorts,
        notes=notes,
    )


def load_ranking_labels(
    path: Path | str,
    *,
    dataset: str = DATASET_NAME,
    known_finding_ids: Iterable[str] | None = None,
) -> RankingLabels:
    """Read and validate one label file. Errors are `RankingLabelError`, never a silent empty result."""
    label_path = Path(path)
    try:
        text = label_path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise RankingLabelError(f"cannot read ranking labels at {label_path}: {exc}") from exc
    try:
        raw = json.loads(text)
    except json.JSONDecodeError as exc:
        raise RankingLabelError(f"ranking labels are not valid JSON: {exc}") from exc
    return parse_ranking_labels(
        raw,
        dataset=dataset,
        known_finding_ids=known_finding_ids,
    )


def not_evaluated(reason: str = NO_LABELS_REASON) -> dict[str, Any]:
    """The report shape when ranking labels are absent; distinct from a measured zero."""
    return {
        "status": "not_evaluated",
        "reason": reason,
        "precision_k": PRECISION_K,
        "ndcg_k": NDCG_K,
        "precision_at_5": None,
        "ndcg_at_10": None,
        "cohorts_evaluated": 0,
        "cohorts": [],
        "labels": None,
    }


def _unique(ids: Iterable[str]) -> list[str]:
    return list(dict.fromkeys(ids))


def evaluate_rankings(
    labels: RankingLabels,
    queues_by_role: Mapping[str, Sequence[str]],
    *,
    queue_totals: Mapping[str, int] | None = None,
) -> dict[str, Any]:
    """Score each cohort's production queue order against its analyst gains.

    `queues_by_role` holds the queue order as returned by `security_queries.get_risk_queue` for each role.
    `queue_totals` is the queue's `total_visible`; when a queue is longer than the page that was read, labels that
    fall outside the page are reported as `unmatched_label_ids=None` rather than wrongly called unknown.
    """
    cohort_results: list[dict[str, Any]] = []
    for cohort in labels.cohorts:
        if cohort.role not in queues_by_role:
            raise ValueError(f"no queue supplied for role {cohort.role!r}")
        queue = _unique(str(item).strip().upper() for item in queues_by_role[cohort.role])
        gains = dict(cohort.gains)
        relevant = {
            finding_id for finding_id, gain in gains.items()
            if gain >= cohort.relevant_min_gain
        }
        total = queue_totals.get(cohort.role) if queue_totals is not None else None
        truncated = total is not None and total > len(queue)
        cohort_results.append({
            "name": cohort.name,
            "role": cohort.role,
            "status": "evaluated",
            "relevant_min_gain": cohort.relevant_min_gain,
            "queue_size": len(queue),
            "queue_total_visible": total,
            "queue_truncated": truncated,
            "labelled": len(gains),
            "relevant": len(relevant),
            "unmatched_label_ids": (
                None if truncated else sorted(set(gains) - set(queue))
            ),
            "unlabelled_queue_items": sum(1 for finding_id in queue if finding_id not in gains),
            "precision_at_5": (
                None if not relevant
                else round(precision_at_k(queue, relevant, PRECISION_K), 4)
            ),
            "ndcg_at_10": (
                None if not gains
                else round(ndcg_at_k(queue, gains, NDCG_K), 4)
            ),
            "ranked_top_10": queue[:NDCG_K],
        })

    precision = mean_defined(item["precision_at_5"] for item in cohort_results)
    ndcg = mean_defined(item["ndcg_at_10"] for item in cohort_results)
    if precision is None and ndcg is None:
        result = not_evaluated("The ranking labels defined no measurable cohort.")
    else:
        result = {
            "status": "evaluated",
            "reason": None,
            "precision_k": PRECISION_K,
            "ndcg_k": NDCG_K,
            "precision_at_5": None if precision is None else round(precision, 4),
            "ndcg_at_10": None if ndcg is None else round(ndcg, 4),
            "cohorts_evaluated": sum(
                1 for item in cohort_results
                if item["precision_at_5"] is not None or item["ndcg_at_10"] is not None
            ),
            "cohorts": cohort_results,
            "labels": {
                "dataset": labels.dataset,
                "labeller": labels.labeller,
                "labelled_at": labels.labelled_at,
                "notes": labels.notes,
                "cohorts": len(labels.cohorts),
            },
        }
    return result


__all__ = [
    "DATASET_NAME",
    "LABEL_SCHEMA_VERSION",
    "NDCG_K",
    "NO_LABELS_REASON",
    "PRECISION_K",
    "RankingCohort",
    "RankingLabelError",
    "RankingLabels",
    "evaluate_rankings",
    "load_ranking_labels",
    "not_evaluated",
    "parse_ranking_labels",
]
