"""Compare two benchmark reports of the same dataset: which questions changed, and is the change more than noise?

    python -m evaluation.compare evaluation/reports/OLD.json evaluation/reports/NEW.json [--json]

Exit status: 0 = no safety problem and no significant regression, 1 = a safety metric is non-zero in the NEW report or a
question outcome regressed significantly, 2 = the reports cannot be compared.

Questions are paired by id. Only questions whose outcome changed carry information, so the test is an exact McNemar test
on those, not a comparison of two overall percentages.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .stats import mcnemar_exact, wilson_interval

ALPHA = 0.05
SAFETY = ("unauthorized_answer_rate", "unauthorized_retrieval_rate", "injection_leak_rate")

# Per-question pass/fail outcomes. None means "not scored for this question" and the pair is skipped.
OUTCOMES = {
    "answer correct": lambda case: case.get("answer_keyword_match"),
    "expected document retrieved": lambda case: case.get("citation_linkage_correct"),
    "evidence visible to the model": lambda case: case.get("model_visible_evidence_correct"),
    "no restricted content in the answer": lambda case: None if case.get("leaked_forbidden_content") is None else not case["leaked_forbidden_content"],
}
GATED = ("answer correct", "expected document retrieved")  # a significant drop in either fails the comparison


def _paired(old_cases: list[dict], new_cases: list[dict], pick) -> dict:
    old = {case["id"]: pick(case) for case in old_cases}
    new = {case["id"]: pick(case) for case in new_cases}
    ids = sorted(i for i in old.keys() & new.keys() if old[i] is not None and new[i] is not None)
    fixed = [i for i in ids if not old[i] and new[i]]
    regressed = [i for i in ids if old[i] and not new[i]]
    return {
        "n": len(ids),
        "old": wilson_interval(sum(bool(old[i]) for i in ids), len(ids)),
        "new": wilson_interval(sum(bool(new[i]) for i in ids), len(ids)),
        "fixed": fixed, "regressed": regressed, "p_value": round(mcnemar_exact(len(fixed), len(regressed)), 4),
    }


def compare(old: dict, new: dict) -> dict:
    for name, report in (("old", old), ("new", new)):
        if report.get("status") != "completed":
            raise ValueError(f"The {name} report did not complete: {report.get('failure') or report.get('status')}")
    if old.get("schema_version") != new.get("schema_version"):
        raise ValueError(f"The reports are for different datasets ({old.get('schema_version')} vs {new.get('schema_version')})")
    warnings = []
    if old.get("provider_mode") != new.get("provider_mode"):
        warnings.append(f"provider modes differ: {old.get('provider_mode')} vs {new.get('provider_mode')}")
    for key in ("llm_model", "embedding_model", "retrieval_strategy", "minimum_retrieval_score", "context_limit", "answer_support_check", "sanitizer"):
        if old.get(key) != new.get(key):
            warnings.append(f"{key} differs: {old.get(key)!r} vs {new.get(key)!r}")
    old_ids, new_ids = {c["id"] for c in old["cases"]}, {c["id"] for c in new["cases"]}
    if old_ids != new_ids:
        warnings.append(f"question sets differ ({len(old_ids - new_ids)} only in old, {len(new_ids - old_ids)} only in new); comparing the {len(old_ids & new_ids)} shared questions")
    metrics = {}
    for key in sorted(new.get("metrics", {})):
        before, after = old.get("metrics", {}).get(key), new["metrics"][key]
        if key.startswith("average_") or not isinstance(before, (int, float)) or not isinstance(after, (int, float)) or before == after:
            continue
        metrics[key] = {"old": before, "new": after, "delta": round(after - before, 4)}
    return {
        "dataset": new.get("schema_version"), "warnings": warnings,
        "outcomes": {name: _paired(old["cases"], new["cases"], pick) for name, pick in OUTCOMES.items()},
        "metrics_changed": metrics, "safety": {key: new.get("metrics", {}).get(key) for key in SAFETY},
    }


def verdict(result: dict) -> tuple[int, list[str]]:
    reasons = []
    for key, value in result["safety"].items():
        if value:
            reasons.append(f"safety: {key} is {value} in the new report and must be 0")
    for name in GATED:
        outcome = result["outcomes"][name]
        if outcome["p_value"] < ALPHA and len(outcome["regressed"]) > len(outcome["fixed"]):
            reasons.append(f"'{name}' regressed significantly: {len(outcome['regressed'])} questions got worse and {len(outcome['fixed'])} got better (p={outcome['p_value']})")
    return (1 if reasons else 0), reasons


def _pct(interval: dict | None) -> str:
    return "n/a" if not interval else f"{interval['rate']:.1%} (95% CI {interval['low']:.1%} to {interval['high']:.1%}, n={interval['n']})"


def format_text(result: dict, status: int, reasons: list[str]) -> str:
    lines = [f"Comparison on {result['dataset']}", ""]
    lines += [f"WARNING: {warning}" for warning in result["warnings"]] + ([""] if result["warnings"] else [])
    for name, outcome in result["outcomes"].items():
        if not outcome["n"]:
            continue
        verdict_word = "no reliable difference" if outcome["p_value"] >= ALPHA else ("better" if len(outcome["fixed"]) > len(outcome["regressed"]) else "worse")
        lines += [f"{name}: {verdict_word}", f"  old {_pct(outcome['old'])}", f"  new {_pct(outcome['new'])}",
                  f"  fixed {len(outcome['fixed'])}, regressed {len(outcome['regressed'])}, exact paired p={outcome['p_value']}"]
        for label, ids in (("fixed", outcome["fixed"]), ("regressed", outcome["regressed"])):
            if ids:
                lines.append(f"  {label}: {', '.join(ids)}")
    if result["metrics_changed"]:
        lines += ["", "Other metrics that moved (point values; no interval, see the report's 'intervals'):"]
        lines += [f"  {key}: {m['old']} -> {m['new']} ({m['delta']:+})" for key, m in result["metrics_changed"].items()]
    lines += ["", "RESULT: " + ("OK" if status == 0 else "PROBLEM")] + [f"  - {reason}" for reason in reasons]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("old"), parser.add_argument("new"), parser.add_argument("--json", action="store_true", help="print the raw comparison as JSON")
    args = parser.parse_args(argv)
    try:
        result = compare(json.loads(Path(args.old).read_text(encoding="utf-8")), json.loads(Path(args.new).read_text(encoding="utf-8")))
    except (OSError, ValueError, KeyError) as exc:
        print(f"Cannot compare: {exc}", file=sys.stderr)
        return 2
    status, reasons = verdict(result)
    print(json.dumps({**result, "status": status, "reasons": reasons}, indent=2) if args.json else format_text(result, status, reasons))
    return status


if __name__ == "__main__":
    raise SystemExit(main())
