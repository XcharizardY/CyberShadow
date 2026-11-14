"""SA2-8: bounded CSV export of the readable risk queue.

Rows come from `security_queries.get_risk_queue_export`, so an export has exactly the same visibility,
filters and `risk-v1` order as the findings queue. The file is capped by `ROW_LIMIT` and the result reports
whether readable rows were left out, so an interface can warn instead of implying a complete export.

Spreadsheet formula injection: a cell that begins with `=`, `+`, `-`, `@`, a tab or a carriage return is
prefixed with an apostrophe before CSV quoting. The CSV module still quotes separators, quotes and line
breaks, but the prefix keeps spreadsheet software from evaluating imported text as a formula.
"""
from __future__ import annotations

import csv
import io
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Iterable

from sqlalchemy.orm import Session

from ..models import User
from . import security_queries

ROW_LIMIT = security_queries.MAX_EXPORT_ROWS

COLUMNS = (
    "finding_id",
    "asset",
    "asset_id",
    "cve_id",
    "title",
    "status",
    "scanner_severity",
    "risk_score",
    "risk_band",
    "top_driver",
    "missing_inputs",
    "cvss_estimated",
    "stale",
    "first_seen",
    "last_seen",
    "resolved_at",
)

# OWASP also names tab and carriage return; Excel can treat them as the start of a formula cell.
_FORMULA_TRIGGERS = ("=", "+", "-", "@", "\t", "\r")


@dataclass(frozen=True)
class RiskQueueExport:
    """One rendered CSV attachment and the counts an interface needs to describe it."""

    body: bytes
    filename: str
    row_count: int
    total_visible: int
    truncated: bool
    row_limit: int


def escape_cell(value: object) -> str:
    """Render one cell as text, neutralising the leading characters spreadsheet software evaluates."""
    text = "" if value is None else str(value)
    return "'" + text if text.startswith(_FORMULA_TRIGGERS) else text


def _boolean(value: object) -> str:
    if value is None:
        return ""
    return "true" if value is True else "false"


def _score(value: object) -> str:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return format(float(value), ".15g")
    return ""


def _missing_inputs(flags: dict[str, Any]) -> str:
    values = flags.get("missing_inputs")
    if not isinstance(values, list):
        return ""
    return "; ".join(str(value) for value in values if isinstance(value, str))


def _rows(findings: Iterable[dict[str, Any]]) -> Iterable[list[str]]:
    for item in findings:
        risk = item.get("risk") or {}
        flags = item.get("risk_flags") or {}
        yield [
            escape_cell(item.get("external_id")),
            escape_cell(item.get("asset_name")),
            escape_cell(item.get("asset_id")),
            escape_cell(item.get("cve_id")),
            escape_cell(item.get("title")),
            escape_cell(item.get("status")),
            escape_cell(item.get("scanner_severity")),
            escape_cell(_score(risk.get("score"))),
            escape_cell(risk.get("band")),
            escape_cell(flags.get("top_driver")),
            escape_cell(_missing_inputs(flags)),
            escape_cell(_boolean(flags.get("cvss_estimated")) if item.get("risk") is not None else ""),
            escape_cell(_boolean(item.get("stale"))),
            escape_cell(item.get("first_seen")),
            escape_cell(item.get("last_seen")),
            escape_cell(item.get("resolved_at")),
        ]


def render_csv(findings: Iterable[dict[str, Any]]) -> bytes:
    """Render the header and rows as UTF-8 CSV with CRLF line endings (RFC 4180)."""
    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer, lineterminator="\r\n")
    writer.writerow(COLUMNS)
    writer.writerows(_rows(findings))
    return buffer.getvalue().encode("utf-8")


def export_risk_queue(
    db: Session,
    user: User,
    *,
    finding_id: str | None = None,
    asset_id: int | None = None,
    asset_identifier: str | None = None,
    cve_id: object | None = None,
    status: str | None = None,
    band: str | None = None,
    now: datetime | None = None,
    days: int | None = None,
) -> RiskQueueExport:
    """Query and render one bounded export; errors are `SecurityQueryError` values safe for the caller."""
    payload = security_queries.get_risk_queue_export(
        db,
        user,
        finding_id=finding_id,
        asset_id=asset_id,
        asset_identifier=asset_identifier,
        cve_id=cve_id,
        status=status,
        band=band,
        limit=ROW_LIMIT,
        now=now,
        days=days,
    )
    findings = payload["findings"]
    stamp = (now or datetime.now(timezone.utc)).strftime("%Y%m%d-%H%M%S")
    return RiskQueueExport(
        body=render_csv(findings),
        filename=f"cybershadow-risk-queue-{stamp}.csv",
        row_count=len(findings),
        total_visible=payload["total_visible"],
        truncated=payload["truncated"],
        row_limit=ROW_LIMIT,
    )


__all__ = [
    "COLUMNS",
    "ROW_LIMIT",
    "RiskQueueExport",
    "escape_cell",
    "export_risk_queue",
    "render_csv",
]
