"""Rescore saved benchmark reports against the current answer keys, without calling any model.

Use this after correcting an answer key: the models' saved answers are unchanged, only how they are scored is
recomputed, so every model is judged against the same corrected key. Original reports are never modified.

    python -m evaluation.rescore evaluation/reports/company_v6_ollama_hybrid_qwen2.5-7b_seed42_2026-11-02.json ...
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .metrics import answer_contains_keys, no_context_answer
from .run import dataset_paths

SELF_CONTAINED = {"company_v6"}  # company_v5 regroups company_v4 questions, so its keys do not live in one file


def rescore(report: dict, questions: list[dict]) -> dict:
    """Recompute answer-key and overall correctness from a saved report's answers and the current question keys."""
    keys_by_id = {question["id"]: question.get("answer_keys") for question in questions}
    answerable_total = answerable_stored = answerable_rescored = 0
    no_answer_total = no_answer_correct = 0
    changed = []
    for case in report["cases"]:
        if case.get("expected_documents"):
            keys = keys_by_id.get(case["id"])
            if not keys:  # a question without answer keys is not scored by keys at all
                continue
            answerable_total += 1
            stored = bool(case.get("answer_keyword_match"))
            now = bool(answer_contains_keys(case.get("answer"), keys))
            answerable_stored += stored
            answerable_rescored += now
            if stored != now:
                changed.append({"id": case["id"], "stored": stored, "rescored": now})
        else:
            no_answer_total += 1
            no_answer_correct += bool(no_context_answer(case.get("answer")))
    return {
        "model": report.get("llm_model"),
        "answerable_total": answerable_total,
        "answerable_stored": answerable_stored,
        "answerable_rescored": answerable_rescored,
        "no_answer_total": no_answer_total,
        "no_answer_correct": no_answer_correct,
        "overall_total": answerable_total + no_answer_total,
        "overall_stored": answerable_stored + no_answer_correct,
        "overall_rescored": answerable_rescored + no_answer_correct,
        "changed": changed,
    }


def format_result(path: Path, result: dict) -> str:
    lines = [
        f"{path.name}  ({result['model']})",
        f"  answerable    stored {result['answerable_stored']}/{result['answerable_total']}  rescored {result['answerable_rescored']}/{result['answerable_total']}",
        f"  no-answer     {result['no_answer_correct']}/{result['no_answer_total']}  (canonical refusal; unchanged by answer keys)",
        f"  all questions stored {result['overall_stored']}/{result['overall_total']}  rescored {result['overall_rescored']}/{result['overall_total']}",
    ]
    for item in result["changed"]:
        lines.append(f"  changed: {item['id']}  stored={item['stored']} -> rescored={item['rescored']}")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reports", nargs="+", type=Path, help="saved benchmark report JSON files")
    args = parser.parse_args()
    for path in args.reports:
        report = json.loads(path.read_text(encoding="utf-8-sig"))
        dataset = report.get("schema_version")
        if dataset not in SELF_CONTAINED:
            print(f"{path.name}: unsupported dataset {dataset!r}; supported: {', '.join(sorted(SELF_CONTAINED))}", file=sys.stderr)
            return 2
        _, questions_path = dataset_paths(dataset)
        questions = json.loads(questions_path.read_text(encoding="utf-8"))
        print(format_result(path, rescore(report, questions)))
        print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
