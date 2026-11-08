"""Read models for the administrator-only firewall workspace.

Every list is bounded and newest-first. Filters are validated enums or a length-limited source substring; the values are
bound parameters, never assembled into SQL. Aggregates describe the whole table, while the dashboard timeline samples a
bounded number of recent events so one request cannot materialize an unbounded history.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import func
from sqlalchemy.orm import Session

from ..models import FirewallAlert, FirewallEvent as FirewallEventRow, FirewallImportRun
from .firewall_log import RULE_LABELS, format_timestamp, parse_timestamp

MAX_PAGE = 200
MAX_OFFSET = 10_000
TIMELINE_EVENTS = 5_000
TIMELINE_BUCKETS = 36
TIMELINE_BUCKET_MINUTES = {1, 5, 15, 30, 60}
DIRECTIONS = frozenset({"INBOUND", "OUTBOUND"})
ACTIONS = frozenset({"ALLOW", "BLOCK"})
PROTOCOLS = frozenset({"TCP", "UDP", "ICMP"})
SEVERITIES = frozenset({"low", "medium", "high"})
ALERT_STATUSES = frozenset({"open", "acknowledged"})
MAX_SOURCE_FILTER = 64


class FirewallQueryError(ValueError):
    """A filter cannot be interpreted; the message is safe to return to the caller."""


def _iso(value: datetime | None) -> str | None:
    return format_timestamp(value) if value is not None else None


def _naive_utc(value: datetime) -> datetime:
    aware = value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
    return aware.astimezone(timezone.utc).replace(tzinfo=None)


def _limit(value: int) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not 1 <= value <= MAX_PAGE:
        raise FirewallQueryError(f"limit must be between 1 and {MAX_PAGE}")
    return value


def _offset(value: int) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= MAX_OFFSET:
        raise FirewallQueryError(f"offset must be between 0 and {MAX_OFFSET}")
    return value


def _enum(value: str | None, allowed: frozenset[str], label: str) -> str | None:
    """Return the canonical member of ``allowed`` matching case-insensitively."""
    if value is None or not str(value).strip():
        return None
    normalized = str(value).strip().upper()
    for candidate in allowed:
        if candidate.upper() == normalized:
            return candidate
    raise FirewallQueryError(f"{label} must be one of: {', '.join(sorted(allowed))}")


def _source(value: str | None) -> str | None:
    if value is None:
        return None
    normalized = str(value).strip()
    if not normalized:
        return None
    if len(normalized) > MAX_SOURCE_FILTER:
        raise FirewallQueryError(f"source filter must be at most {MAX_SOURCE_FILTER} characters")
    return normalized


def _timestamp(value: str | None, label: str) -> datetime | None:
    if value is None or not str(value).strip():
        return None
    try:
        return _naive_utc(parse_timestamp(str(value)))
    except (TypeError, ValueError) as exc:
        raise FirewallQueryError(f"{label} must be an ISO-8601 timestamp") from exc


def _page(rows: list[Any], limit: int, offset: int) -> tuple[list[Any], bool, int | None]:
    has_more = len(rows) > limit
    page = rows[:limit]
    return page, has_more, offset + len(page) if has_more else None


def _event_payload(row: FirewallEventRow) -> dict[str, Any]:
    return {
        "id": row.id,
        "timestamp": _iso(row.occurred_at),
        "direction": row.direction,
        "action": row.action,
        "protocol": row.protocol,
        "src_ip": row.src_ip,
        "src_port": row.src_port,
        "dst_ip": row.dst_ip,
        "dst_port": row.dst_port,
    }


def alert_payload(row: FirewallAlert) -> dict[str, Any]:
    """The public alert shape shared by reads and status transitions."""
    return {
        "id": row.id,
        "timestamp": _iso(row.occurred_at),
        "rule": row.rule,
        "rule_label": RULE_LABELS.get(row.rule, row.rule),
        "severity": row.severity,
        "src_ip": row.src_ip,
        "details": row.details,
        "status": row.status,
        "acknowledged_at": _iso(row.acknowledged_at),
        "acknowledged_by": row.acknowledged_by,
    }


def _run_payload(row: FirewallImportRun) -> dict[str, Any]:
    try:
        errors = json.loads(row.errors_json or "[]")
    except (TypeError, ValueError):
        errors = []
    if not isinstance(errors, list):
        errors = []
    return {
        "run_id": row.id,
        "actor": row.actor,
        "file_name": row.file_name,
        "status": row.status,
        "dry_run": bool(row.dry_run),
        "events_parsed": row.events_parsed,
        "events_inserted": row.events_inserted,
        "events_duplicate": row.events_duplicate,
        "alerts_generated": row.alerts_generated,
        "alerts_inserted": row.alerts_inserted,
        "skipped": row.skipped,
        "error": row.error,
        "errors": [str(message)[:300] for message in errors[:50]],
        "started_at": _iso(row.started_at),
        "finished_at": _iso(row.finished_at),
    }


def list_events(
    db: Session,
    *,
    limit: int = 50,
    offset: int = 0,
    direction: str | None = None,
    action: str | None = None,
    protocol: str | None = None,
    src_ip: str | None = None,
    since: str | None = None,
    until: str | None = None,
) -> dict[str, Any]:
    """Newest-first events with validated filters and offset pagination."""
    limit, offset = _limit(limit), _offset(offset)
    direction = _enum(direction, DIRECTIONS, "direction")
    action = _enum(action, ACTIONS, "action")
    protocol = _enum(protocol, PROTOCOLS, "protocol")
    src_ip = _source(src_ip)
    start, end = _timestamp(since, "since"), _timestamp(until, "until")
    if start is not None and end is not None and start > end:
        raise FirewallQueryError("since must not be after until")

    query = db.query(FirewallEventRow)
    if direction:
        query = query.filter(FirewallEventRow.direction == direction)
    if action:
        query = query.filter(FirewallEventRow.action == action)
    if protocol:
        query = query.filter(FirewallEventRow.protocol == protocol)
    if src_ip:
        query = query.filter(FirewallEventRow.src_ip.contains(src_ip, autoescape=True))
    if start is not None:
        query = query.filter(FirewallEventRow.occurred_at >= start)
    if end is not None:
        query = query.filter(FirewallEventRow.occurred_at <= end)

    total = query.count()
    rows = query.order_by(FirewallEventRow.occurred_at.desc(), FirewallEventRow.id.desc()).offset(offset).limit(limit + 1).all()
    rows, has_more, next_offset = _page(rows, limit, offset)
    return {
        "events": [_event_payload(row) for row in rows],
        "total": total,
        "limit": limit,
        "offset": offset,
        "has_more": has_more,
        "next_offset": next_offset,
    }


def list_alerts(
    db: Session,
    *,
    limit: int = 50,
    offset: int = 0,
    severity: str | None = None,
    rule: str | None = None,
    src_ip: str | None = None,
    status: str | None = None,
) -> dict[str, Any]:
    """Newest-first alerts with severity, rule, source and acknowledgement filters."""
    limit, offset = _limit(limit), _offset(offset)
    severity = _enum(severity, SEVERITIES, "severity")
    rule = _enum(rule, frozenset(RULE_LABELS), "rule")
    src_ip = _source(src_ip)
    status = _enum(status, ALERT_STATUSES, "status")

    query = db.query(FirewallAlert)
    if severity:
        query = query.filter(FirewallAlert.severity == severity)
    if rule:
        query = query.filter(FirewallAlert.rule == rule)
    if src_ip:
        query = query.filter(FirewallAlert.src_ip.contains(src_ip, autoescape=True))
    if status:
        query = query.filter(FirewallAlert.status == status)

    total = query.count()
    rows = query.order_by(FirewallAlert.occurred_at.desc(), FirewallAlert.id.desc()).offset(offset).limit(limit + 1).all()
    rows, has_more, next_offset = _page(rows, limit, offset)
    return {
        "alerts": [alert_payload(row) for row in rows],
        "total": total,
        "limit": limit,
        "offset": offset,
        "has_more": has_more,
        "next_offset": next_offset,
    }


def list_import_runs(db: Session, *, limit: int = 25, offset: int = 0) -> dict[str, Any]:
    """Newest-first import history with bounded rows."""
    limit, offset = _limit(limit), _offset(offset)
    rows = (
        db.query(FirewallImportRun)
        .order_by(FirewallImportRun.started_at.desc(), FirewallImportRun.id.desc())
        .offset(offset)
        .limit(limit + 1)
        .all()
    )
    rows, has_more, next_offset = _page(rows, limit, offset)
    return {
        "runs": [_run_payload(row) for row in rows],
        "limit": limit,
        "offset": offset,
        "has_more": has_more,
        "next_offset": next_offset,
    }


def _timeline(db: Session, bucket_minutes: int) -> list[dict[str, Any]]:
    """Bucket a bounded sample of recent events for the dashboard chart."""
    rows = (
        db.query(FirewallEventRow.occurred_at, FirewallEventRow.action)
        .order_by(FirewallEventRow.occurred_at.desc(), FirewallEventRow.id.desc())
        .limit(TIMELINE_EVENTS)
        .all()
    )
    buckets: dict[datetime, dict[str, int]] = {}
    for occurred_at, action in rows:
        value = occurred_at.replace(second=0, microsecond=0)
        minute = (value.minute // bucket_minutes) * bucket_minutes
        key = value.replace(minute=minute)
        bucket = buckets.setdefault(key, {"total": 0, "blocked": 0, "allowed": 0})
        bucket["total"] += 1
        if action == "BLOCK":
            bucket["blocked"] += 1
        else:
            bucket["allowed"] += 1
    keys = sorted(buckets)[-TIMELINE_BUCKETS:]
    return [
        {
            "bucket": format_timestamp(key.replace(tzinfo=timezone.utc)),
            "total": buckets[key]["total"],
            "blocked": buckets[key]["blocked"],
            "allowed": buckets[key]["allowed"],
        }
        for key in keys
    ]


def firewall_status(db: Session, *, bucket_minutes: int = 5) -> dict[str, Any]:
    """Global counts, rule breakdown, top blocked sources and a bounded timeline."""
    if bucket_minutes not in TIMELINE_BUCKET_MINUTES:
        raise FirewallQueryError(f"bucket_minutes must be one of: {', '.join(str(v) for v in sorted(TIMELINE_BUCKET_MINUTES))}")

    events_total = int(db.query(func.count(FirewallEventRow.id)).scalar() or 0)
    blocked = int(
        db.query(func.count(FirewallEventRow.id)).filter(FirewallEventRow.action == "BLOCK").scalar() or 0
    )
    blocked_sources = int(
        db.query(func.count(func.distinct(FirewallEventRow.src_ip))).filter(FirewallEventRow.action == "BLOCK").scalar() or 0
    )
    alerts_total = int(db.query(func.count(FirewallAlert.id)).scalar() or 0)
    severity_counts = {severity: 0 for severity in ("low", "medium", "high")}
    for severity, count in db.query(FirewallAlert.severity, func.count(FirewallAlert.id)).group_by(FirewallAlert.severity):
        if severity in severity_counts:
            severity_counts[severity] = int(count)
    status_counts = {status: 0 for status in ALERT_STATUSES}
    for status, count in db.query(FirewallAlert.status, func.count(FirewallAlert.id)).group_by(FirewallAlert.status):
        if status in status_counts:
            status_counts[status] = int(count)
    rule_counts = [
        {"rule": rule, "label": RULE_LABELS.get(rule, rule), "count": int(count)}
        for rule, count in (
            db.query(FirewallAlert.rule, func.count(FirewallAlert.id))
            .group_by(FirewallAlert.rule)
            .order_by(func.count(FirewallAlert.id).desc(), FirewallAlert.rule)
            .all()
        )
    ]
    top_sources = [
        {"src_ip": source, "blocked": int(count), "targeted_ports": int(ports)}
        for source, count, ports in (
            db.query(
                FirewallEventRow.src_ip,
                func.count(FirewallEventRow.id),
                func.count(func.distinct(FirewallEventRow.dst_port)),
            )
            .filter(FirewallEventRow.action == "BLOCK")
            .group_by(FirewallEventRow.src_ip)
            .order_by(func.count(FirewallEventRow.id).desc(), FirewallEventRow.src_ip)
            .limit(8)
            .all()
        )
    ]
    latest_event_at = db.query(func.max(FirewallEventRow.occurred_at)).scalar()
    latest_alert_at = db.query(func.max(FirewallAlert.occurred_at)).scalar()
    latest_import_at = db.query(func.max(FirewallImportRun.finished_at)).scalar()
    return {
        "scope": "global",
        "events_total": events_total,
        "events_blocked": blocked,
        "events_allowed": events_total - blocked,
        "blocked_sources": blocked_sources,
        "alerts_total": alerts_total,
        "alerts_high": severity_counts["high"],
        "alerts_open": status_counts["open"],
        "alerts_acknowledged": status_counts["acknowledged"],
        "severity_counts": severity_counts,
        "rule_counts": rule_counts,
        "top_blocked_sources": top_sources,
        "timeline": _timeline(db, bucket_minutes),
        "latest_event_at": _iso(latest_event_at),
        "latest_alert_at": _iso(latest_alert_at),
        "latest_import_at": _iso(latest_import_at),
        "checked_at": format_timestamp(datetime.now(timezone.utc)),
    }


__all__ = [
    "ACTIONS",
    "ALERT_STATUSES",
    "DIRECTIONS",
    "FirewallQueryError",
    "MAX_PAGE",
    "PROTOCOLS",
    "SEVERITIES",
    "alert_payload",
    "firewall_status",
    "list_alerts",
    "list_events",
    "list_import_runs",
]
