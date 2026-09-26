"""Audited security-history purge (SA3-5, plan section 15.4).

Run from `backend/` after the application has created its schema:

    python -m app.purge --dry-run
    python -m app.purge

Answer traces are selected by their per-row `expires_at` (set from `CYBERSHADOW_ANSWER_TRACE_RETENTION_DAYS` when the
answer was recorded), so changing the setting only affects new answers. A trace with feedback still in `new` or
`reviewing` is never removed. Reviewed feedback is removed `--feedback-days` after review. A run that deletes anything
writes one `security_retention_prune` audit row with counts and cutoffs only.
"""
from __future__ import annotations

import argparse
import sys

from .config import get_settings
from .db import SessionLocal
from .services.security_feedback import (
    count_prunable_security_history,
    prune_security_history,
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m app.purge",
        description="Delete expired answer traces and reviewed feedback, with an audit row.",
    )
    parser.add_argument(
        "--feedback-days",
        type=int,
        default=None,
        help="Override CYBERSHADOW_SECURITY_FEEDBACK_RETENTION_DAYS for reviewed feedback (1-3650).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Count the rows a purge would remove without deleting or auditing anything.",
    )
    args = parser.parse_args(argv)

    settings = get_settings()
    feedback_days = (
        args.feedback_days
        if args.feedback_days is not None
        else settings.security_feedback_retention_days
    )
    if not 1 <= feedback_days <= 3650:
        parser.error("--feedback-days must be between 1 and 3650")

    db = SessionLocal()
    try:
        if args.dry_run:
            counts = count_prunable_security_history(db, feedback_days=feedback_days)
            print(
                f"Would prune {counts.answer_traces} expired answer trace(s) and "
                f"{counts.feedback} reviewed feedback row(s)."
            )
            return 0
        result = prune_security_history(db, feedback_days=feedback_days)
        print(
            f"Pruned {result.answer_traces} expired answer trace(s) and "
            f"{result.feedback} reviewed feedback row(s)."
        )
        return 0
    finally:
        db.close()


if __name__ == "__main__":
    sys.exit(main())
