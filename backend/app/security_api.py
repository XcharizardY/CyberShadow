"""HTTP interface for the security assistant (SA1-9, implementation plan section 9).

Only interface work lives here: argument shapes, status-code mapping and audit wiring. Authorization is performed by
`app.services.security_queries` through the bulk readable-asset predicate, and answer composition stays in
`app.services.security_answers`, so the HTTP and MCP paths return the same authorized rows.

Read lists are paged (`limit` default 25, maximum 100) and always report `total_visible` over the readable subset.
A restricted or absent asset/finding produces the same 404 body. Errors never echo source records, secrets, question
text, answer text or restricted asset names; audit targets contain tool names, intents and safe enum reasons only.
"""
from __future__ import annotations

import json
import time
from dataclasses import replace
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, File, Form, HTTPException, Path, Query, Request, Response, UploadFile
from fastapi.encoders import jsonable_encoder
from pydantic import BaseModel, Field, field_validator
from sqlalchemy.orm import Session

from .config import get_settings
from .db import get_db
from .llm import LLMProvider, LLMProviderError, get_llm_provider
from .models import Document, SecurityAdvisory, SecurityVulnerability, User
from .security import current_user, require_role
from .services import security_queries
from .services.ai_keys import provider_for as user_ai_provider
from .services.audit import audit
from .services.authorization import can_read_document
from .services.security_answers import compose_security_answer
from .services.security_documents import (
    SecurityDocumentError,
    link_advisory_document,
    unlink_advisory_document,
)
from .services.security_export import export_risk_queue
from .services.security_feedback import (
    CONFLICT,
    INVALID,
    MAX_COMMENT_CHARS as MAX_FEEDBACK_COMMENT_CHARS,
    MAX_REVIEW_NOTE_CHARS,
    NOT_FOUND,
    UNSET as FEEDBACK_UNSET,
    SecurityFeedbackError,
    feedback_summary,
    list_feedback,
    record_answer_trace,
    review_feedback,
    submit_feedback,
)
from .services.security_import import (
    SecurityImportError,
    get_import_run,
    import_cve_file,
    import_scanner_file,
    list_import_runs,
)
from .services.security_risk import RISK_ALGORITHM, recompute_risk_scores
from .services.security_queries import MAX_PAGE, MAX_SCAN_ID, SecurityQueryError
from .services.security_triage import (
    CONFLICT,
    FORBIDDEN,
    INVALID,
    MAX_COMMENT_CHARS,
    NOT_FOUND,
    UNSET as TRIAGE_UNSET,
    SecurityTriageError,
    triage_finding,
)

router = APIRouter(prefix="/api/v1/security", tags=["security"])

MAX_ASK_LIMIT = 25
DEFAULT_PAGE = 25
MAX_IMPORT_HISTORY = 200
DEFAULT_IMPORT_HISTORY = 50
ASSET_NOT_FOUND = "Asset not found or not readable"
FINDING_NOT_FOUND = "Finding not found or not readable"
ADVISORY_NOT_FOUND = "Advisory not found"
DOCUMENT_NOT_FOUND = "Document not found or not readable"
IMPORT_RUN_NOT_FOUND = "Import run not found"

PageLimit = Annotated[int, Query(ge=1, le=MAX_PAGE)]
PageOffset = Annotated[int, Query(ge=0, le=10_000)]


class AskRequest(BaseModel):
    question: str = Field(min_length=1, max_length=4_000)
    mode: Literal["auto", "lookup", "narrative", "summary"] = "auto"
    limit: int = Field(default=10, ge=1, le=MAX_ASK_LIMIT)
    scan_id: int | None = Field(default=None, ge=1, le=MAX_SCAN_ID)

    @field_validator("question")
    @classmethod
    def nonblank_question(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("question cannot be blank")
        return value


class AdvisoryDocumentLink(BaseModel):
    document_id: int = Field(ge=1)


class TriageRequest(BaseModel):
    """A status change, an assignment and/or a comment; omitted `assigned_to` keeps the current owner.

    An explicit `assigned_to: null` unassigns. `status` and `comment` are validated here only for shape and transport
    size; the triage service owns the transition table, the 2,000-character comment limit and the assignee rule.
    """

    status: str | None = Field(default=None, max_length=40)
    assigned_to: int | None = Field(default=None, ge=1)
    comment: str | None = Field(default=None, max_length=MAX_COMMENT_CHARS * 5)


class FeedbackRequest(BaseModel):
    """A rating/reason/comment for one answer the caller owns; shape only, the service owns the rules.

    The id is intentionally loose here: the service canonicalises it and returns 404 for anything that is not a
    well-formed answer the caller owns, so a malformed id is indistinguishable from an absent one.
    """

    answer_id: str = Field(min_length=1, max_length=64)
    rating: Literal["useful", "not_useful", "incorrect", "unsafe"]
    reason: Literal["wrong_fact", "missing_source", "stale_data", "access_issue", "other"] | None = None
    comment: str | None = Field(default=None, max_length=MAX_FEEDBACK_COMMENT_CHARS * 5)


class FeedbackReviewRequest(BaseModel):
    """An administrator's review transition and optional internal note."""

    status: Literal["reviewing", "resolved", "dismissed"]
    note: str | None = Field(default=None, max_length=MAX_REVIEW_NOTE_CHARS * 5)


def llm_for(db: Session, user: User) -> LLMProvider:
    """The signed-in user's own hosted model when enabled, otherwise the deployment provider."""
    try:
        own = user_ai_provider(db, user, get_settings())
    except ValueError as exc:
        raise LLMProviderError(str(exc)) from exc
    return own if own is not None else get_llm_provider(get_settings())


def _query_error(exc: SecurityQueryError) -> HTTPException:
    return HTTPException(422, str(exc))


def _feedback_error(exc: SecurityFeedbackError) -> HTTPException:
    codes = {NOT_FOUND: 404, CONFLICT: 409, INVALID: 422}
    return HTTPException(codes.get(exc.kind, 422), exc.message)


def _cve_reference(db: Session, value: str) -> str | None:
    """Canonical id for a numeric database id, or the value itself for a CVE-shaped reference."""
    if value.isdigit():
        row = db.get(SecurityVulnerability, int(value))
        return row.canonical_id if row is not None else None
    return value


def _security_upload_bytes(file: UploadFile) -> bytes:
    """Read one bounded import file without trusting the multipart content length."""
    limit = get_settings().max_upload_bytes
    if limit <= 0:
        limit = 10 * 1024 * 1024
    raw = file.file.read(limit + 1)
    if len(raw) > limit:
        raise HTTPException(413, "Security import exceeds upload limit")
    return raw


def _import_mapping(value: str) -> dict[str, str] | None:
    """Parse the optional scanner column mapping supplied as a JSON object."""
    text = (value or "").strip()
    if not text:
        return None
    try:
        parsed = json.loads(text)
    except (TypeError, ValueError) as exc:
        raise HTTPException(422, "mapping_json: must be valid JSON") from exc
    if not isinstance(parsed, dict):
        raise HTTPException(422, "mapping_json: must be a JSON object")
    return parsed


@router.get("/assets")
def list_assets(
    query: Annotated[str | None, Query(max_length=200)] = None,
    kind: str | None = None,
    criticality: str | None = None,
    environment: str | None = None,
    limit: PageLimit = DEFAULT_PAGE,
    offset: PageOffset = 0,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
):
    """Paged readable assets with readable finding counts."""
    try:
        return security_queries.list_assets(
            db, user, query=query, kind=kind, criticality=criticality, environment=environment,
            limit=limit, offset=offset,
        )
    except SecurityQueryError as exc:
        raise _query_error(exc) from exc


@router.get("/assets/{asset_id}")
def get_asset(
    asset_id: Annotated[int, Path(ge=1)],
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
):
    """Asset detail; an unreadable asset is indistinguishable from an absent one."""
    try:
        payload = security_queries.get_asset(db, user, asset_id=asset_id)
    except SecurityQueryError as exc:
        raise _query_error(exc) from exc
    if not payload.get("found"):
        raise HTTPException(404, ASSET_NOT_FOUND)
    return payload


@router.get("/findings")
def list_findings(
    asset_id: Annotated[int | None, Query(ge=1)] = None,
    vulnerability_id: Annotated[str | None, Query(max_length=80)] = None,
    status: str | None = None,
    severity: str | None = None,
    limit: PageLimit = DEFAULT_PAGE,
    offset: PageOffset = 0,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
):
    """Paged readable findings; restricted asset names never enter the payload."""
    cve_id = None
    if vulnerability_id is not None:
        cve_id = _cve_reference(db, vulnerability_id)
        if cve_id is None:
            return {"findings": [], "total_visible": 0, "next_offset": None, "ambiguous": False}
    try:
        return security_queries.list_findings(
            db, user, asset_id=asset_id, cve_id=cve_id, status=status, severity=severity,
            limit=limit, offset=offset,
        )
    except SecurityQueryError as exc:
        raise _query_error(exc) from exc


@router.get("/findings/{reference}")
def get_finding_detail(
    reference: Annotated[str, Path(min_length=1, max_length=160)],
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
):
    """Finding detail with risk factors, remediation metadata and non-comment history."""
    try:
        payload = security_queries.get_finding_detail(db, user, reference)
    except SecurityQueryError as exc:
        raise _query_error(exc) from exc
    if not payload.get("found"):
        raise HTTPException(404, FINDING_NOT_FOUND)
    return payload


@router.get("/risk-queue")
def risk_queue(
    asset_id: Annotated[int | None, Query(ge=1)] = None,
    asset_identifier: Annotated[str | None, Query(max_length=500)] = None,
    cve_id: Annotated[str | None, Query(max_length=80)] = None,
    status: str | None = None,
    band: str | None = None,
    limit: PageLimit = DEFAULT_PAGE,
    offset: PageOffset = 0,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
):
    """Readable findings ordered by `risk-v1` (active statuses by default), with per-row input gaps and band counts.

    Unscored findings sort last and are counted as `unscored`; `band_counts` covers every readable active finding, not
    only the filtered page.
    """
    try:
        return security_queries.get_risk_queue_view(
            db, user, asset_id=asset_id, asset_identifier=asset_identifier, cve_id=cve_id,
            status=status, band=band, limit=limit, offset=offset,
        )
    except SecurityQueryError as exc:
        raise _query_error(exc) from exc


@router.get("/risk-queue/export")
def export_risk_queue_csv(
    request: Request,
    asset_id: Annotated[int | None, Query(ge=1)] = None,
    asset_identifier: Annotated[str | None, Query(max_length=500)] = None,
    cve_id: Annotated[str | None, Query(max_length=80)] = None,
    status: str | None = None,
    band: str | None = None,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
):
    """Download the readable risk queue as an audited CSV attachment, capped at `ROW_LIMIT` rows.

    Filters, visibility and `risk-v1` order match `GET /risk-queue`. The response reports row, total and truncation
    counts in headers; a cell that starts with a spreadsheet formula trigger is prefixed with an apostrophe.
    """
    try:
        result = export_risk_queue(
            db, user, asset_id=asset_id, asset_identifier=asset_identifier, cve_id=cve_id,
            status=status, band=band,
        )
    except SecurityQueryError as exc:
        raise _query_error(exc) from exc
    audit(db, user.username, "security_export", "risk_queue", request_id=request.state.request_id)
    return Response(
        content=result.body,
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="{result.filename}"',
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            "X-Export-Rows": str(result.row_count),
            "X-Export-Total": str(result.total_visible),
            "X-Export-Truncated": "true" if result.truncated else "false",
            "X-Export-Row-Limit": str(result.row_limit),
            "Access-Control-Expose-Headers": (
                "Content-Disposition, X-Export-Rows, X-Export-Total, X-Export-Truncated, X-Export-Row-Limit"
            ),
        },
    )


@router.get("/findings/{reference}/risk")
def get_finding_risk(
    reference: Annotated[str, Path(min_length=1, max_length=160)],
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
):
    """Finding detail with the score explained factor by factor and the structured evidence behind it."""
    try:
        payload = security_queries.get_finding_workup(db, user, reference)
    except SecurityQueryError as exc:
        raise _query_error(exc) from exc
    if not payload.get("found"):
        raise HTTPException(404, FINDING_NOT_FOUND)
    return payload


@router.post("/findings/{finding_id}/triage")
def triage_finding_route(
    finding_id: Annotated[int, Path(ge=1)],
    payload: TriageRequest,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
):
    """Apply one triage change: status, assignee and/or a comment, under the folder-manager rule.

    The response reports the events that were written. History reads never return the comment text; it is encrypted on
    the event row and visible only through the model's property.
    """
    assigned_to = payload.assigned_to if "assigned_to" in payload.model_fields_set else TRIAGE_UNSET
    try:
        result = triage_finding(
            db,
            user,
            finding_id,
            status=payload.status,
            assigned_to=assigned_to,
            comment=payload.comment,
            request_id=request.state.request_id,
        )
    except SecurityTriageError as exc:
        if exc.kind == NOT_FOUND:
            raise HTTPException(404, FINDING_NOT_FOUND) from exc
        if exc.kind == FORBIDDEN:
            raise HTTPException(403, exc.message) from exc
        if exc.kind == CONFLICT:
            raise HTTPException(409, exc.message) from exc
        if exc.kind == INVALID:
            raise HTTPException(422, exc.message) from exc
        raise
    return {
        "finding_id": result.finding_id,
        "status": result.status,
        "assigned_to": result.assigned_to,
        "changed": result.changed,
        "events": list(result.events),
        "reopened": result.reopened,
    }


@router.get("/vulnerabilities")
def list_vulnerabilities(
    query: Annotated[str | None, Query(max_length=200)] = None,
    severity: str | None = None,
    kev: bool | None = None,
    limit: PageLimit = DEFAULT_PAGE,
    offset: PageOffset = 0,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
):
    """Paged public vulnerability metadata; affected assets are not part of this list."""
    try:
        return security_queries.list_vulnerabilities(
            db, user, query=query, severity=severity, kev=kev, limit=limit, offset=offset,
        )
    except SecurityQueryError as exc:
        raise _query_error(exc) from exc


@router.get("/vulnerabilities/{reference}")
def get_vulnerability(
    reference: Annotated[str, Path(min_length=1, max_length=80)],
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
):
    """CVE detail with readable affected counts and public patch/advisory metadata."""
    canonical = _cve_reference(db, reference)
    if canonical is None:
        raise HTTPException(404, "Vulnerability not found")
    try:
        payload = security_queries.lookup_cve(db, user, canonical)
    except SecurityQueryError as exc:
        raise _query_error(exc) from exc
    if not payload.get("found"):
        raise HTTPException(404, "Vulnerability not found")
    return payload


@router.get("/status")
def security_status(
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
):
    """Caller-visible freshness and readable counts."""
    return security_queries.security_status(db, user)


@router.get("/scans")
def list_scans(
    limit: PageLimit = DEFAULT_PAGE,
    offset: PageOffset = 0,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
):
    """Recent finished scans with readable finding and asset counts; admin-only run counters stay out."""
    try:
        return security_queries.list_scans(db, user, limit=limit, offset=offset)
    except SecurityQueryError as exc:
        raise _query_error(exc) from exc


@router.get("/scans/{scan_id}/summary")
def get_scan_summary(
    scan_id: Annotated[int, Path(ge=1, le=MAX_SCAN_ID)],
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
):
    """Readable observations, current risk bands, bounded top findings/assets and next steps for one scan."""
    try:
        payload = security_queries.get_scan_summary(db, user, scan_id)
    except SecurityQueryError as exc:
        raise _query_error(exc) from exc
    if not payload.get("found"):
        raise HTTPException(404, "Scan not found or not readable")
    return payload


@router.get("/admin/status")
def security_admin_status(
    db: Session = Depends(get_db),
    user: User = Depends(require_role("admin")),
):
    """Administrator-only connector health and global counts, without secrets or connector config."""
    try:
        return security_queries.security_admin_status(db, user)
    except PermissionError as exc:
        raise HTTPException(403, str(exc)) from exc


@router.post("/admin/risk/recompute")
def recompute_risk_route(
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_role("admin")),
):
    """Administrator-only full rescore. Imports already refresh the scores they touch; this backfills findings that were
    imported before scoring was wired in and repairs any score an import could not refresh. Unchanged inputs rewrite nothing."""
    summary = recompute_risk_scores(db)
    db.commit()
    audit(
        db, user.username, "security_risk_recompute",
        f"{RISK_ALGORITHM} created={summary.created} updated={summary.updated}", request_id=request.state.request_id,
    )
    return {
        "algorithm": RISK_ALGORITHM,
        "created": summary.created,
        "updated": summary.updated,
        "unchanged": summary.unchanged,
        "skipped": summary.skipped,
        "scored": summary.scored,
    }


@router.post("/imports/scanner")
def import_scanner_route(
    request: Request,
    file: UploadFile = File(...),
    connector_name: str = Form(...),
    complete_snapshot: bool = Form(False),
    dry_run: bool = Form(False),
    mapping_json: str = Form(""),
    db: Session = Depends(get_db),
    user: User = Depends(require_role("admin")),
):
    """Admin-only scanner CSV/JSON upload; a dry run reports counts without keeping domain rows."""
    raw = _security_upload_bytes(file)
    try:
        result = import_scanner_file(
            db,
            connector_name=connector_name,
            data=raw,
            actor=user.username,
            file_name=file.filename or "",
            mapping=_import_mapping(mapping_json),
            complete_snapshot=complete_snapshot,
            dry_run=dry_run,
            actor_id=user.id,
            request_id=request.state.request_id,
        )
    except SecurityImportError as exc:
        db.rollback()
        raise HTTPException(422, str(exc)) from exc
    return jsonable_encoder(result)


@router.post("/imports/cve")
def import_cve_route(
    request: Request,
    file: UploadFile = File(...),
    connector_name: str = Form(...),
    complete_snapshot: bool = Form(False),
    dry_run: bool = Form(False),
    db: Session = Depends(get_db),
    user: User = Depends(require_role("admin")),
):
    """Admin-only CVE/advisory JSON snapshot; dry runs roll back their domain writes."""
    raw = _security_upload_bytes(file)
    try:
        result = import_cve_file(
            db,
            connector_name=connector_name,
            data=raw,
            actor=user.username,
            file_name=file.filename or "",
            complete_snapshot=complete_snapshot,
            dry_run=dry_run,
            actor_id=user.id,
            request_id=request.state.request_id,
        )
    except SecurityImportError as exc:
        db.rollback()
        raise HTTPException(422, str(exc)) from exc
    return jsonable_encoder(result)


@router.get("/imports")
def list_import_runs_route(
    connector_name: Annotated[str | None, Query(max_length=160)] = None,
    limit: Annotated[int, Query(ge=1, le=MAX_IMPORT_HISTORY)] = DEFAULT_IMPORT_HISTORY,
    offset: Annotated[int, Query(ge=0, le=10_000)] = 0,
    db: Session = Depends(get_db),
    user: User = Depends(require_role("admin")),
):
    """Admin-only newest-first import history with bounded rows."""
    try:
        history = list_import_runs(db, connector_name=connector_name, limit=limit, offset=offset)
    except SecurityImportError as exc:
        raise HTTPException(422, str(exc)) from exc
    return {"runs": jsonable_encoder(history.runs), "has_more": history.has_more}


@router.get("/imports/{run_id}")
def get_import_run_route(
    run_id: Annotated[int, Path(ge=1)],
    db: Session = Depends(get_db),
    user: User = Depends(require_role("admin")),
):
    """Admin-only import run detail."""
    run = get_import_run(db, run_id)
    if run is None:
        raise HTTPException(404, IMPORT_RUN_NOT_FOUND)
    return jsonable_encoder(run)


@router.post("/ask")
def security_ask(
    payload: AskRequest,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
):
    """Plan, execute, explain and cite one security question.

    `mode=summary` requires `scan_id` and returns a cited summary of that finished import run. A provider that cannot be
    constructed returns 503; a generation failure still returns 200 with `withheld_reason=model_unavailable` and the
    authorized evidence.
    """
    try:
        provider = llm_for(db, user)
    except LLMProviderError as exc:
        raise HTTPException(503, "The answer model is unavailable") from exc

    tool_events: list[tuple[str, bool]] = []
    started = time.perf_counter()
    try:
        answer = compose_security_answer(
            db,
            user,
            provider,
            payload.question,
            mode=payload.mode,
            limit=payload.limit,
            scan_id=payload.scan_id,
            on_tool=lambda name, ok: tool_events.append((name, ok)),
        )
    except SecurityQueryError as exc:
        raise _query_error(exc) from exc
    except LLMProviderError as exc:
        raise HTTPException(503, "The answer model is unavailable") from exc
    latency_ms = int((time.perf_counter() - started) * 1000)
    trace = record_answer_trace(
        db,
        user,
        answer,
        latency_ms=latency_ms,
        retention_days=get_settings().answer_trace_retention_days,
    )
    answer = replace(answer, answer_id=trace.id)

    request_id = request.state.request_id
    for tool, ok in tool_events:
        audit(db, user.username, "security_tool_call", tool, "success" if ok else "denied", request_id=request_id)
    audit(db, user.username, "security_ask", f"answer {trace.id} {answer.intent}", request_id=request_id)
    if answer.withheld_reason:
        audit(
            db, user.username, "security_answer_withheld", answer.withheld_reason,
            outcome="withheld", request_id=request_id,
        )
    return answer.as_payload()


@router.post("/feedback")
def submit_feedback_route(
    payload: FeedbackRequest,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
):
    """Attach one rating to an answer the caller owns; absent, malformed and foreign ids all return 404."""
    try:
        row = submit_feedback(
            db,
            user,
            answer_id=payload.answer_id,
            rating=payload.rating,
            reason=payload.reason,
            comment=payload.comment,
        )
    except SecurityFeedbackError as exc:
        raise _feedback_error(exc) from exc
    return {
        "id": row.id,
        "answer_id": row.answer_id,
        "rating": row.rating,
        "reason": row.reason,
        "status": row.status,
        "created_at": row.created_at,
    }


@router.get("/feedback/summary")
def feedback_summary_route(
    db: Session = Depends(get_db),
    user: User = Depends(require_role("admin")),
):
    """Admin-only aggregate counts; comments and review notes are never included."""
    return feedback_summary(db)


@router.get("/feedback/review")
def feedback_review_queue_route(
    db: Session = Depends(get_db),
    user: User = Depends(require_role("admin")),
    status: Literal["open", "new", "reviewing", "resolved", "dismissed"] = Query("open"),
    rating: Literal["useful", "not_useful", "incorrect", "unsafe"] | None = Query(None),
    limit: PageLimit = DEFAULT_PAGE,
    offset: PageOffset = 0,
):
    """Admin-only review queue: newest first, with the submitted comment visible to the reviewer."""
    try:
        page = list_feedback(db, status=status, rating=rating, limit=limit, offset=offset)
    except SecurityFeedbackError as exc:
        raise _feedback_error(exc) from exc
    return {
        "feedback": list(page.feedback),
        "total_visible": page.total_visible,
        "limit": page.limit,
        "offset": page.offset,
        "has_more": page.has_more,
        "next_offset": page.next_offset,
    }


@router.post("/feedback/{feedback_id}/review")
def review_feedback_route(
    feedback_id: Annotated[int, Path(ge=1)],
    payload: FeedbackReviewRequest,
    db: Session = Depends(get_db),
    user: User = Depends(require_role("admin")),
):
    """Admin-only transition; reviewed feedback is terminal and its comment can no longer be edited."""
    note = payload.note if "note" in payload.model_fields_set else FEEDBACK_UNSET
    try:
        row = review_feedback(db, user, feedback_id, status=payload.status, note=note)
    except SecurityFeedbackError as exc:
        raise _feedback_error(exc) from exc
    return {
        "id": row.id,
        "status": row.status,
        "reviewed_by": user.username,
        "reviewed_at": row.reviewed_at,
    }


@router.post("/advisories/{advisory_id}/document")
def link_advisory_document_route(
    advisory_id: Annotated[int, Path(ge=1)],
    payload: AdvisoryDocumentLink,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_role("admin")),
):
    """Link an advisory record to a current, advisory-scoped document the caller can read."""
    advisory = db.get(SecurityAdvisory, advisory_id)
    if advisory is None:
        raise HTTPException(404, ADVISORY_NOT_FOUND)
    document = db.get(Document, payload.document_id)
    if document is None or not can_read_document(db, user, document):
        raise HTTPException(404, DOCUMENT_NOT_FOUND)
    try:
        link_advisory_document(db, advisory, document)
    except SecurityDocumentError as exc:
        db.rollback()
        raise HTTPException(exc.status_code, str(exc)) from exc
    audit(
        db, user.username, "security_advisory_document_linked",
        f"advisory {advisory.id} document {document.id}", request_id=request.state.request_id,
    )
    return {"id": advisory.id, "advisory_id": advisory.advisory_id, "document_id": advisory.document_id}


@router.delete("/advisories/{advisory_id}/document")
def unlink_advisory_document_route(
    advisory_id: Annotated[int, Path(ge=1)],
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_role("admin")),
):
    """Remove an advisory's narrative-document link; the document and its revisions are untouched."""
    advisory = db.get(SecurityAdvisory, advisory_id)
    if advisory is None:
        raise HTTPException(404, ADVISORY_NOT_FOUND)
    if advisory.document_id is None:
        raise HTTPException(409, "Advisory has no linked document")
    previous = advisory.document_id
    unlink_advisory_document(db, advisory)
    audit(
        db, user.username, "security_advisory_document_unlinked",
        f"advisory {advisory.id} document {previous}", request_id=request.state.request_id,
    )
    return {"id": advisory.id, "advisory_id": advisory.advisory_id, "document_id": None}


__all__ = ["router"]
