"""HTTP interface for the administrator-only firewall workspace.

Firewall events are global network telemetry, so every route requires the administrator role. The router only validates
request shapes, maps errors and bounds the upload; persistence, deduplication, detection and audit stay in
`app.services.firewall_import`, while reads stay in `app.services.firewall_queries`.
"""
from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, File, Form, HTTPException, Path, Query, Request, UploadFile
from fastapi.encoders import jsonable_encoder
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from .config import get_settings
from .db import get_db
from .models import User
from .security import require_role
from .services import firewall_alerts as firewall_alert_service, firewall_queries
from .services.firewall_alerts import FirewallAlertError, FirewallAlertNotFound
from .services.firewall_import import FirewallImportError, import_firewall_log
from .services.firewall_queries import MAX_PAGE, FirewallQueryError

router = APIRouter(prefix="/api/v1/firewall", tags=["firewall"])
DEFAULT_PAGE = 50
MAX_IMPORT_HISTORY = 100
DEFAULT_IMPORT_HISTORY = 25
MAX_TIME_FILTER = 40
MAX_SOURCE_FILTER = 64

PageLimit = Annotated[int, Query(ge=1, le=MAX_PAGE)]
PageOffset = Annotated[int, Query(ge=0, le=10_000)]


class AlertStatusRequest(BaseModel):
    """The target state; the service owns the accepted values and the transition."""

    status: str = Field(min_length=1, max_length=16)


def _query_error(exc: FirewallQueryError) -> HTTPException:
    return HTTPException(422, str(exc))


def _alert_error(exc: FirewallAlertError) -> HTTPException:
    code = 404 if isinstance(exc, FirewallAlertNotFound) else 422
    return HTTPException(code, str(exc))


def _upload_bytes(file: UploadFile) -> bytes:
    """Read one bounded log without trusting the multipart content length."""
    limit = get_settings().max_upload_bytes
    if limit <= 0:
        limit = 10 * 1024 * 1024
    raw = file.file.read(limit + 1)
    if len(raw) > limit:
        raise HTTPException(413, "Firewall log exceeds upload limit")
    return raw


@router.get("/status")
def firewall_status(
    bucket_minutes: Annotated[int, Query(ge=1, le=60)] = 5,
    db: Session = Depends(get_db),
    user: User = Depends(require_role("admin")),
):
    """Global counts, rule breakdown, top blocked sources and a bounded timeline."""
    try:
        return firewall_queries.firewall_status(db, bucket_minutes=bucket_minutes)
    except FirewallQueryError as exc:
        raise _query_error(exc) from exc


@router.get("/events")
def firewall_events(
    direction: Annotated[str | None, Query(max_length=16)] = None,
    action: Annotated[str | None, Query(max_length=16)] = None,
    protocol: Annotated[str | None, Query(max_length=16)] = None,
    src_ip: Annotated[str | None, Query(max_length=MAX_SOURCE_FILTER)] = None,
    since: Annotated[str | None, Query(max_length=MAX_TIME_FILTER)] = None,
    until: Annotated[str | None, Query(max_length=MAX_TIME_FILTER)] = None,
    limit: PageLimit = DEFAULT_PAGE,
    offset: PageOffset = 0,
    db: Session = Depends(get_db),
    user: User = Depends(require_role("admin")),
):
    """Newest-first events with bounded filters."""
    try:
        return firewall_queries.list_events(
            db, limit=limit, offset=offset, direction=direction, action=action, protocol=protocol,
            src_ip=src_ip, since=since, until=until,
        )
    except FirewallQueryError as exc:
        raise _query_error(exc) from exc


@router.get("/alerts")
def firewall_alerts(
    severity: Annotated[str | None, Query(max_length=16)] = None,
    rule: Annotated[str | None, Query(max_length=40)] = None,
    src_ip: Annotated[str | None, Query(max_length=MAX_SOURCE_FILTER)] = None,
    status: Annotated[str | None, Query(max_length=16)] = None,
    limit: PageLimit = DEFAULT_PAGE,
    offset: PageOffset = 0,
    db: Session = Depends(get_db),
    user: User = Depends(require_role("admin")),
):
    """Newest-first detection alerts with severity, rule, source and acknowledgement filters."""
    try:
        return firewall_queries.list_alerts(
            db, limit=limit, offset=offset, severity=severity, rule=rule, src_ip=src_ip, status=status,
        )
    except FirewallQueryError as exc:
        raise _query_error(exc) from exc


@router.post("/alerts/{alert_id}/status")
def firewall_alert_status(
    alert_id: Annotated[int, Path(ge=1)],
    body: AlertStatusRequest,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_role("admin")),
):
    """Acknowledge or reopen one alert; the change and its audit row commit together."""
    try:
        return firewall_alert_service.set_alert_status(
            db,
            alert_id,
            body.status,
            actor=user.username,
            actor_id=user.id,
            request_id=request.state.request_id,
        )
    except FirewallAlertError as exc:
        db.rollback()
        raise _alert_error(exc) from exc


@router.get("/imports")
def firewall_import_history(
    limit: Annotated[int, Query(ge=1, le=MAX_IMPORT_HISTORY)] = DEFAULT_IMPORT_HISTORY,
    offset: PageOffset = 0,
    db: Session = Depends(get_db),
    user: User = Depends(require_role("admin")),
):
    """Newest-first import history with bounded rows."""
    try:
        return firewall_queries.list_import_runs(db, limit=limit, offset=offset)
    except FirewallQueryError as exc:
        raise _query_error(exc) from exc


@router.post("/imports")
def firewall_import(
    request: Request,
    file: UploadFile = File(...),
    dry_run: bool = Form(False),
    db: Session = Depends(get_db),
    user: User = Depends(require_role("admin")),
):
    """Administrator-only bounded log upload; a dry run reports counts and rolls back every event and alert write."""
    raw = _upload_bytes(file)
    try:
        result = import_firewall_log(
            db,
            data=raw,
            actor=user.username,
            actor_id=user.id,
            file_name=file.filename or "",
            dry_run=dry_run,
            request_id=request.state.request_id,
        )
    except FirewallImportError as exc:
        db.rollback()
        raise HTTPException(422, str(exc)) from exc
    return jsonable_encoder(result)


__all__ = ["router"]
