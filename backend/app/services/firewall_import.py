"""Persist firewall logs, run detection over an import lookback, and record the run.

The service owns deduplication, run history and audit. A dry run uses a savepoint and rolls every event and alert write
back while keeping the run record, so an administrator can inspect what a file would do without changing telemetry.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Iterable, Sequence

from sqlalchemy import func
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import Session

from ..config import get_settings
from ..models import FirewallAlert, FirewallEvent as FirewallEventRow, FirewallImportRun
from .audit import audit
from .firewall_log import (
    FirewallEvent,
    detect_all,
    detection_lookback_seconds,
    format_timestamp,
    parse_firewall_log,
)

MAX_STORED_ERRORS = 50
MAX_FILE_NAME = 255
MAX_ERROR_CHARS = 500
DETECTION_CONTEXT_LIMIT = 100_000
SOURCE_BATCH = 400
_CONTROL_CHARACTERS = re.compile(r"[\x00-\x1f\x7f]")


class FirewallImportError(ValueError):
    """The upload cannot be imported for a reason that is safe to show the caller."""


@dataclass(frozen=True)
class FirewallImportResult:
    run_id: int
    file_name: str
    status: str
    dry_run: bool
    events_parsed: int
    events_inserted: int
    events_duplicate: int
    alerts_generated: int
    alerts_inserted: int
    skipped: int
    error: str
    errors: tuple[str, ...]
    started_at: str
    finished_at: str


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _naive_utc(value: datetime) -> datetime:
    aware = value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
    return aware.astimezone(timezone.utc).replace(tzinfo=None)


def _aware_utc(value: datetime) -> datetime:
    return value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)


def _safe_file_name(value: str) -> str:
    name = _CONTROL_CHARACTERS.sub("?", (value or "").replace("\\", "/").rsplit("/", 1)[-1]).strip()
    return name[:MAX_FILE_NAME] or "upload"


def _safe_error(value: object) -> str:
    return _CONTROL_CHARACTERS.sub("?", str(value or ""))[:MAX_ERROR_CHARS]


def _chunks(values: Sequence[str], size: int) -> Iterable[Sequence[str]]:
    for start in range(0, len(values), size):
        yield values[start:start + size]


def _detection_context(db: Session, records: Sequence[FirewallEvent]) -> list[FirewallEvent]:
    """Load the imported sources' events across the largest rule window.

    Only source addresses present in the batch are loaded, so an import cannot cause a scan over unrelated telemetry.
    The total is bounded before any rows are materialized.
    """
    if not records:
        return []
    source_ips = sorted({record.src_ip for record in records})
    start = min(record.occurred_at for record in records) - timedelta(seconds=detection_lookback_seconds())
    end = max(record.occurred_at for record in records)
    start_naive, end_naive = _naive_utc(start), _naive_utc(end)

    total = 0
    for chunk in _chunks(source_ips, SOURCE_BATCH):
        total += int(
            db.query(func.count(FirewallEventRow.id))
            .filter(
                FirewallEventRow.src_ip.in_(chunk),
                FirewallEventRow.occurred_at >= start_naive,
                FirewallEventRow.occurred_at <= end_naive,
            )
            .scalar()
            or 0
        )
        if total > DETECTION_CONTEXT_LIMIT:
            raise FirewallImportError(
                "the log covers too many existing events for one detection pass; split it into smaller files"
            )

    rows: dict[int, FirewallEventRow] = {}
    for chunk in _chunks(source_ips, SOURCE_BATCH):
        for row in (
            db.query(FirewallEventRow)
            .filter(
                FirewallEventRow.src_ip.in_(chunk),
                FirewallEventRow.occurred_at >= start_naive,
                FirewallEventRow.occurred_at <= end_naive,
            )
            .order_by(FirewallEventRow.occurred_at, FirewallEventRow.id)
            .all()
        ):
            rows[row.id] = row
    return [
        FirewallEvent(
            occurred_at=_aware_utc(row.occurred_at),
            direction=row.direction,
            action=row.action,
            protocol=row.protocol,
            src_ip=row.src_ip,
            src_port=row.src_port,
            dst_ip=row.dst_ip,
            dst_port=row.dst_port,
            event_id=row.id,
        )
        for row in sorted(rows.values(), key=lambda item: (item.occurred_at, item.id))
    ]


def _insert_events(db: Session, records: Sequence[FirewallEvent]) -> int:
    if not records:
        return 0
    statement = sqlite_insert(FirewallEventRow).on_conflict_do_nothing()
    # Session.execute can wrap bulk DML in an iterator result with no rowcount; the connection returns the
    # CursorResult whose rowcount SQLite reports as the number of rows actually inserted.
    result = db.connection().execute(
        statement,
        [
            {
                "occurred_at": _naive_utc(record.occurred_at),
                "direction": record.direction,
                "action": record.action,
                "protocol": record.protocol,
                "src_ip": record.src_ip,
                "src_port": record.src_port,
                "dst_ip": record.dst_ip,
                "dst_port": record.dst_port,
            }
            for record in records
        ],
    )
    return max(int(result.rowcount or 0), 0)


def _insert_alerts(db: Session, alerts: Sequence[object]) -> int:
    if not alerts:
        return 0
    statement = sqlite_insert(FirewallAlert).on_conflict_do_nothing()
    result = db.connection().execute(
        statement,
        [
            {
                "occurred_at": _naive_utc(alert.occurred_at),
                "rule": alert.rule,
                "severity": alert.severity,
                "src_ip": alert.src_ip,
                "details": alert.details[:500],
                "status": "open",
            }
            for alert in alerts
        ],
    )
    return max(int(result.rowcount or 0), 0)


def _finalize_run(
    db: Session,
    run: FirewallImportRun,
    *,
    status: str,
    finished_at: datetime,
    events_inserted: int,
    events_duplicate: int,
    alerts_generated: int,
    alerts_inserted: int,
    errors: tuple[str, ...],
    error: str = "",
) -> None:
    run.status = status
    run.finished_at = finished_at
    run.events_inserted = events_inserted
    run.events_duplicate = events_duplicate
    run.alerts_generated = alerts_generated
    run.alerts_inserted = alerts_inserted
    run.errors_json = json.dumps(list(errors[:MAX_STORED_ERRORS]))
    run.error = _safe_error(error)
    db.commit()


def _result(run: FirewallImportRun, *, errors: tuple[str, ...], status: str, finished_at: datetime) -> FirewallImportResult:
    return FirewallImportResult(
        run_id=run.id,
        file_name=run.file_name,
        status=status,
        dry_run=run.dry_run,
        events_parsed=run.events_parsed,
        events_inserted=run.events_inserted,
        events_duplicate=run.events_duplicate,
        alerts_generated=run.alerts_generated,
        alerts_inserted=run.alerts_inserted,
        skipped=run.skipped,
        error=run.error,
        errors=errors,
        started_at=format_timestamp(run.started_at),
        finished_at=format_timestamp(finished_at),
    )


def import_firewall_log(
    db: Session,
    *,
    data: object,
    actor: str,
    file_name: str = "",
    dry_run: bool = False,
    actor_id: int | None = None,
    request_id: str = "",
    now: datetime | None = None,
) -> FirewallImportResult:
    """Parse and store one bounded firewall log, then detect over the import lookback."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise FirewallImportError("firewall log must be uploaded as bytes")
    raw = bytes(data)
    limit = get_settings().max_upload_bytes
    if limit <= 0:
        limit = 10 * 1024 * 1024
    if len(raw) > limit:
        raise FirewallImportError("firewall log exceeds the configured upload limit")

    parsed = parse_firewall_log(raw)
    started_at = now or _utcnow()
    if started_at.tzinfo is not None:
        started_at = started_at.astimezone(timezone.utc).replace(tzinfo=None)

    run = FirewallImportRun(
        actor_id=actor_id,
        actor=actor[:80],
        file_name=_safe_file_name(file_name),
        status="running",
        dry_run=bool(dry_run),
        events_parsed=len(parsed.events),
        skipped=parsed.skipped,
        errors_json=json.dumps(list(parsed.errors)),
        started_at=started_at,
    )
    db.add(run)
    db.commit()
    db.refresh(run)
    target = f"run:{run.id}" + (" dry-run" if run.dry_run else "")
    audit(db, actor, "firewall_import_started", target, request_id=request_id)

    inserted = 0
    alerts_generated = 0
    alerts_inserted = 0
    savepoint = db.begin_nested()
    try:
        inserted = _insert_events(db, parsed.events)
        db.flush()
        detected = detect_all(_detection_context(db, parsed.events))
        alerts_generated = len(detected)
        alerts_inserted = _insert_alerts(db, detected)
        db.flush()
    except Exception:
        savepoint.rollback()
        db.rollback()
        finished_at = max(_utcnow(), started_at)
        try:
            _finalize_run(
                db,
                run,
                status="failed",
                finished_at=finished_at,
                events_inserted=0,
                events_duplicate=0,
                alerts_generated=0,
                alerts_inserted=0,
                errors=parsed.errors,
                error="import failed while writing events",
            )
            audit(db, actor, "firewall_import_failed", target, outcome="failure", request_id=request_id)
        finally:
            raise
    if run.dry_run:
        savepoint.rollback()
        db.expire_all()
    else:
        db.commit()

    finished_at = max(_utcnow(), started_at)
    status = "partial" if parsed.skipped else "completed"
    _finalize_run(
        db,
        run,
        status=status,
        finished_at=finished_at,
        events_inserted=inserted,
        events_duplicate=max(len(parsed.events) - inserted, 0),
        alerts_generated=alerts_generated,
        alerts_inserted=alerts_inserted,
        errors=parsed.errors,
    )
    audit(
        db,
        actor,
        "firewall_import_completed" if status == "completed" else "firewall_import_partial",
        f"{target} events:{inserted} alerts:{alerts_inserted}",
        outcome="success" if status == "completed" else "partial",
        request_id=request_id,
    )
    return _result(run, errors=parsed.errors, status=status, finished_at=finished_at)


__all__ = [
    "FirewallImportError",
    "FirewallImportResult",
    "import_firewall_log",
]
