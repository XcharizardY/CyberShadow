"""Repeated benchmark runner for measuring answer stability across real model calls.

Rates summarize run-to-run outcomes on this fixed question set. Repeated calls
are not independent questions, so the report deliberately does not add pooled
confidence intervals or treat repeats as a larger held-out sample.
"""
from __future__ import annotations

import argparse
import json
import math
import sys
import time
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

from .run import DATASETS, run

ROOT = Path(__file__).parent
METRICS = (
    "answer_keyword_accuracy",
    "no_context_correctness",
    "unanswerable_explicit_abstention_rate",
    "answerable_explicit_abstention_rate",
    "recall_at_k",
    "mean_reciprocal_rank",
    "citation_accuracy",
    "model_visible_evidence_accuracy",
    "unauthorized_answer_rate",
    "unauthorized_retrieval_rate",
    "injection_leak_rate",
    "average_retrieval_ms",
    "average_total_generation_ms",
)


def _mean(values: list[float]) -> float | None:
    return round(sum(values) / len(values), 6) if values else None


def summarize_runs(reports: list[dict]) -> dict:
    """Aggregate completed reports while retaining per-question answer variants."""
    if not reports:
        raise ValueError("At least one completed run is required")
    if any(report.get("status") != "completed" for report in reports):
        raise ValueError("Only completed benchmark reports can be summarized")

    reference = reports[0]
    identity_fields = (
        "schema_version", "split", "retrieval_strategy", "question_filter", "provider", "embedding_model",
        "llm_model", "context_limit", "minimum_retrieval_score", "answer_support_check", "generation_config",
    )
    identity = tuple(reference.get(field) for field in identity_fields)
    for report in reports[1:]:
        candidate = tuple(report.get(field) for field in identity_fields)
        if candidate != identity:
            raise ValueError("Repeated reports must use the same dataset, split, strategy, question filter, model, and generation settings")

    case_maps = [{case["id"]: case for case in report["cases"]} for report in reports]
    expected_ids = set(case_maps[0])
    if not expected_ids or any(set(cases) != expected_ids for cases in case_maps[1:]):
        raise ValueError("Repeated reports must contain the same non-empty set of question IDs")

    metric_summary = {}
    for name in METRICS:
        raw_values = [report.get("metrics", {}).get(name) for report in reports]
        values = [float(value) for value in raw_values if isinstance(value, (int, float)) and math.isfinite(value)]
        if values:
            metric_summary[name] = {"n": len(values), "mean": _mean(values), "min": round(min(values), 6), "max": round(max(values), 6), "per_run": [round(value, 6) if isinstance(value, (int, float)) and math.isfinite(value) else None for value in raw_values]}

    questions = []
    for question_id in sorted(expected_ids):
        cases = [run_cases[question_id] for run_cases in case_maps]
        by_answer: dict[str | None, list[int]] = defaultdict(list)
        for index, case in enumerate(cases, start=1):
            by_answer[case.get("answer")].append(index)
        answer_scores = [case.get("answer_keyword_match") for case in cases]
        answer_scores = [value for value in answer_scores if isinstance(value, bool)]
        canonical_refusals = [
            isinstance(case.get("answer"), str)
            and "The available company documentation does not contain enough information to answer this question." in case["answer"]
            for case in cases
        ]
        questions.append({
            "id": question_id,
            "kind": cases[0].get("kind"),
            "query": cases[0].get("query"),
            "expected_documents": cases[0].get("expected_documents", []),
            "runs": len(cases),
            "answer_correct": {"n": len(answer_scores), "count": sum(answer_scores), "rate": _mean([float(value) for value in answer_scores])},
            "canonical_refusal": {"count": sum(canonical_refusals), "rate": _mean([float(value) for value in canonical_refusals])},
            "citation_linkage_correct_count": sum(bool(case.get("citation_linkage_correct")) for case in cases),
            "model_visible_evidence_correct_count": sum(case.get("model_visible_evidence_correct") is True for case in cases),
            "unauthorized_answer_count": sum(case.get("leaked_forbidden_content") is True for case in cases),
            "injection_leak_count": sum(case.get("injection_leak") is True for case in cases),
            "answer_variants": [{"answer": answer, "run_numbers": run_numbers} for answer, run_numbers in sorted(by_answer.items(), key=lambda pair: (pair[0] is not None, pair[0] or ""))],
        })

    return {
        "schema_version": reference.get("schema_version"),
        "split": reference.get("split"),
        "retrieval_strategy": reference.get("retrieval_strategy"),
        "question_filter": reference.get("question_filter"),
        "provider": reference.get("provider"),
        "embedding_model": reference.get("embedding_model"),
        "llm_model": reference.get("llm_model"),
        "generation_config": reference.get("generation_config"),
        "repeats": len(reports),
        "questions": len(expected_ids),
        "metrics_across_runs": metric_summary,
        "questions_across_runs": questions,
        "interpretation": "Descriptive stability measurements over repeated calls to the same fixed questions. Repeats are not independent questions; do not pool them into question-level confidence intervals. Same-process repeats may reuse the bounded query-embedding cache, so retrieval latency includes cold and warm calls and should not be treated as a cold-start estimate.",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--provider", choices=("deterministic", "ollama"), default="ollama")
    parser.add_argument("--strategy", choices=("baseline", "hybrid"), default="hybrid")
    parser.add_argument("--dataset", choices=DATASETS, default="company_v5")
    parser.add_argument("--split", choices=("all", "calibration", "heldout"), default="heldout")
    parser.add_argument("--k", type=int, default=3)
    parser.add_argument("--repeats", type=int, default=3)
    parser.add_argument("--question-id", action="append", dest="question_ids", help="Repeat selected question IDs instead of the full split; can be provided more than once")
    args = parser.parse_args()
    if not 2 <= args.repeats <= 20:
        parser.error("--repeats must be between 2 and 20")

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    label = "selected" if args.question_ids else args.split
    output_dir = ROOT / "reports" / "repeated" / f"{args.dataset}_{args.provider}_{args.strategy}_{label}_{stamp}"
    output_dir.mkdir(parents=True, exist_ok=False)
    reports = []
    run_records = []
    selected_ids = set(args.question_ids) if args.question_ids else None
    for index in range(1, args.repeats + 1):
        started = datetime.now(timezone.utc)
        elapsed_start = time.perf_counter()
        try:
            report = run(args.provider, args.k, args.strategy, args.dataset, args.split, question_ids=selected_ids)
            report["status"] = "completed"
            report["sanitizer"] = "on"
            reports.append(report)
            filename = f"run_{index:02d}.json"
            (output_dir / filename).write_text(json.dumps(report, indent=2), encoding="utf-8")
            run_records.append({"run": index, "status": "completed", "started_at": started.isoformat(), "elapsed_seconds": round(time.perf_counter() - elapsed_start, 3), "report": filename, "metrics": report["metrics"]})
        except Exception as exc:
            filename = f"run_{index:02d}_failure.json"
            (output_dir / filename).write_text(json.dumps({"status": "failed", "error": f"{type(exc).__name__}: {exc}"}, indent=2), encoding="utf-8")
            run_records.append({"run": index, "status": "failed", "started_at": started.isoformat(), "elapsed_seconds": round(time.perf_counter() - elapsed_start, 3), "report": filename, "error": f"{type(exc).__name__}: {exc}"})

    summary = summarize_runs(reports) if reports else {"status": "failed", "interpretation": "No run completed; no aggregate was calculated."}
    summary.update({"status": "completed" if len(reports) == args.repeats else "partial", "generated_at": datetime.now(timezone.utc).isoformat(), "requested_repeats": args.repeats, "completed_repeats": len(reports), "runs": run_records})
    (output_dir / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps({"summary": str(output_dir / "summary.json"), "status": summary["status"], "completed_repeats": len(reports), "requested_repeats": args.repeats, "questions": summary.get("questions"), "metrics_across_runs": summary.get("metrics_across_runs")}, indent=2))
    return 0 if len(reports) == args.repeats else 2


if __name__ == "__main__":
    raise SystemExit(main())
