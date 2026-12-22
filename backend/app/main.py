"""FastAPI application: authentication, workspace APIs, and optional packaged UI serving."""

import json
import logging
import os
import re
import secrets
import time
from collections import OrderedDict, deque
from datetime import date, datetime, timezone
from contextlib import asynccontextmanager
from typing import Literal
from fastapi import BackgroundTasks, Depends, FastAPI, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field, model_validator
from sqlalchemy import or_
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, defer, joinedload
from .config import WorkspaceType, get_settings
from .admin import router as admin_router
from .auth_api import _utc_iso, client_ip, login_throttle, router as auth_router
from .admission import AdmissionMiddleware, RequestGate
from .chat import router as chat_router
from .firewall_api import router as firewall_router
from .security_api import router as security_router
from .db import engine, get_db
from .embeddings import EmbeddingProviderError, get_embedding_provider
from .ingestion import VALID_ROLES, extract_text, safe_filename
from .indexing import fail_interrupted_jobs, run_upload_job
from .migrations import apply_migrations
from .llm import AI_PROVIDER_PRESETS, LLMProvider, LLMProviderError, OpenAICompatibleLLMProvider, get_llm_provider
from .models import AuditEvent, Chunk, Document, DocumentChangeRequest, Folder, Group, IndexingJob, LocalFolderGrant, ApprovalNonce, Source, User, UserAISetting
from .rag import NO_CONTEXT_RESPONSE, Retrieved, build_messages, context_window, deterministic_procurement_nda_answer, deterministic_threshold_answer, is_no_context, quarantine_instructions
from .evidence import closest_passage, unsupported_reason
from .security import can_read_document, current_user, hash_password, require_role
from .services.audit import audit, clean_request_id, prune_audit_events
from .services.chat_read_state import initialize_group_read_state
from .services.status import describe_deployment
from .services.accounts import utcnow_naive
from .services.authorization import can_read_folder, can_write_folder, effective_folder_levels, readable_document_ids, readable_documents_query
from .services.document_changes import can_review_change, change_json, visible_change
from .services.company_setup import company_setup_progress
from .services.ai_keys import delete_setting as delete_ai_setting, describe as describe_ai_setting, provider_for as user_ai_provider, save_setting as save_ai_setting
from .services.retrieval import RetrievalError, retrieve as _retrieve
from .services.security_documents import SecurityDocumentError, normalize_security_kind
from .services.security_feedback import prune_security_history
from .services.agent import AgentContext, run_agent
from .services.tools import LOCAL_FOLDER_TOOLS, TOOLS, ToolError, validate_arguments, verify_action
from .services.user_files import delete_file as delete_user_file, get_file as get_user_file, list_files as list_user_files, save_file as save_user_file
from .services.local_folders import (
    list_grants as list_local_grants,
    create_grant as create_local_grant,
    revoke_grant as revoke_local_grant,
    get_grant_root,
    list_folder as local_list_folder,
    search_files as local_search_files,
    read_file as local_read_file,
    prepare_edit_proposal as local_prepare_edit_proposal,
    apply_file_edits as local_apply_file_edits,
    ListEntry,
    SearchHit,
    FileContent,
)


logger = logging.getLogger("cybershadow.app")


def bootstrap() -> None:
    get_settings().validate_for_runtime()  # refuse unsafe configuration before serving anything
    apply_migrations(engine)
    db = next(get_db())
    try:
        interrupted = fail_interrupted_jobs(db)  # background jobs do not survive a restart; do not leave them queued forever
        if interrupted:
            logger.warning("Marked %d indexing job(s) interrupted by the previous shutdown as FAILED", interrupted)
        settings = get_settings()
        pruned = prune_audit_events(db, settings.audit_retention_days)
        if pruned:
            logger.info("Pruned %d audit event(s) older than %d days", pruned, settings.audit_retention_days)
        history = prune_security_history(
            db, feedback_days=settings.security_feedback_retention_days,
        )
        if history.answer_traces or history.feedback:
            logger.info(
                "Pruned %d expired answer trace(s) and %d reviewed feedback row(s)",
                history.answer_traces, history.feedback,
            )
        if settings.bootstrap_admin_username and settings.bootstrap_admin_password and not db.query(User).filter_by(username=settings.bootstrap_admin_username).first():
            db.add(User(username=settings.bootstrap_admin_username, password_hash=hash_password(settings.bootstrap_admin_password), role="admin", email=settings.bootstrap_admin_email or None))
            db.commit()
    finally:
        db.close()


@asynccontextmanager
async def lifespan(_: FastAPI):
    bootstrap()
    yield


app = FastAPI(title="CyberShadow API", version="0.1.0", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
MAX_RATE_LIMIT_CLIENTS = 10_000
rate_windows: OrderedDict[str, deque[float]] = OrderedDict()
app.include_router(auth_router)
app.include_router(admin_router)
app.include_router(chat_router)
app.include_router(firewall_router)
app.include_router(security_router)

class _UploadBodyTooLarge(HTTPException):
    def __init__(self):
        super().__init__(status_code=413, detail="Upload request exceeds the configured limit")


class UploadBodyLimitMiddleware:
    """Bound the raw multipart request before Starlette spools uploaded files to disk."""

    UPLOAD_PATHS = frozenset({
        "/api/v1/documents",
        "/api/v1/firewall/imports",
        "/api/v1/security/imports/scanner",
        "/api/v1/security/imports/cve",
    })

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http" or scope.get("method") != "POST" or scope.get("path") not in self.UPLOAD_PATHS:
            await self.app(scope, receive, send)
            return

        # Allow bounded multipart fields and framing around the separately capped file payload.
        limit = get_settings().max_upload_bytes + 64 * 1024
        content_length = next((value for key, value in scope.get("headers", []) if key.lower() == b"content-length"), None)
        if content_length is not None:
            try:
                if int(content_length) > limit:
                    await self._reject(send)
                    return
            except ValueError:
                pass  # let the HTTP parser return its normal malformed-length response

        received = 0

        async def limited_receive():
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > limit:
                    raise _UploadBodyTooLarge
            return message

        started = False

        async def track_send(message):
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
            await send(message)

        try:
            await self.app(scope, limited_receive, track_send)
        except _UploadBodyTooLarge:
            if not started:
                await self._reject(send)

    @staticmethod
    async def _reject(send):
        body = b'{"detail":"Upload request exceeds the configured limit"}'
        await send({"type": "http.response.start", "status": 413, "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode()), (b"x-content-type-options", b"nosniff"), (b"cache-control", b"no-store")]})
        await send({"type": "http.response.body", "body": body})


request_gate = RequestGate()
app.add_middleware(UploadBodyLimitMiddleware)
app.add_middleware(
    AdmissionMiddleware,
    gate=request_gate,
    limit_provider=lambda: get_settings().max_concurrent_requests,
)
# Register CORS outside admission so 503 backpressure responses still carry desktop CORS headers.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["cybershadow://app"],
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-Request-ID"],
    expose_headers=["Content-Disposition", "X-Export-Rows", "X-Export-Total", "X-Export-Truncated", "X-Request-ID"],
)


@app.middleware("http")
async def request_context(request: Request, call_next):
    request.state.request_id = clean_request_id(request.headers.get("X-Request-ID"))
    settings = get_settings()
    if request.url.path.startswith("/api/") and request.method in {"POST", "PUT", "PATCH", "DELETE"}:
        if request.cookies.get(settings.session_cookie_name):
            origin = request.headers.get("Origin", "")
            is_company = settings.effective_workspace_type == WorkspaceType.COMPANY
            allowed_origin = "cybershadow://app" if is_company else str(request.base_url).rstrip("/")
            if (is_company or origin) and origin != allowed_origin:
                return JSONResponse({"detail": "Request origin is not allowed"}, status_code=403)
    if request.url.path.startswith("/api/"):
        # One bucket per client across all API paths prevents arbitrary path names from creating unbounded buckets.
        key = client_ip(request)
        now = time.monotonic()
        window = rate_windows.setdefault(key, deque())
        rate_windows.move_to_end(key)
        while window and window[0] <= now - 60: window.popleft()
        if len(window) >= settings.rate_limit_per_minute:
            # Return the response directly: raising HTTPException inside middleware surfaces as a 500.
            limited = JSONResponse({"detail": "Rate limit exceeded"}, status_code=429, headers={"Retry-After": "60"})
            limited.headers["X-Request-ID"] = request.state.request_id
            return limited
        window.append(now)
        # Hard bound state even if requests arrive from many distinct addresses.
        while len(rate_windows) > MAX_RATE_LIMIT_CLIENTS:
            rate_windows.popitem(last=False)
    response = await call_next(request)
    response.headers["X-Request-ID"] = request.state.request_id
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    if request.url.path.startswith("/api/"):
        # API responses are data, never a document: forbid rendering, framing, plugins and base-URL changes.
        response.headers.setdefault("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'")
        response.headers.setdefault("Cache-Control", "no-store")
    return response





class SearchRequest(BaseModel):
    query: str = Field(min_length=1, max_length=2000)
    limit: int = Field(5, ge=1, le=20)
    include_superseded: bool = False
class CreateUser(BaseModel):
    username: str = Field(pattern=r"^[A-Za-z0-9_.-]{3,80}$")
    password: str = Field(min_length=12, max_length=256)
    email: str | None = Field(default=None, max_length=320)
    role: Literal["admin", "manager", "employee"] = "employee"
    group_ids: list[int] = Field(default_factory=list, max_length=50)
    temporary_role: Literal["viewer", "manager", "freelancer", "intern"] | None = None
    expires_at: datetime | None = None

    @model_validator(mode="after")
    def temporary_access_requires_expiry(self):
        if self.email is not None:
            self.email = self.email.strip().lower()
            if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", self.email):
                raise ValueError("Enter a valid email address")
        if self.temporary_role is None and self.expires_at is None:
            return self
        if self.temporary_role is None or self.expires_at is None:
            raise ValueError("Temporary accounts require both a role and an expiry time")
        if self.role != "employee":
            raise ValueError("Temporary file-access accounts must use the employee account role")
        if self.expires_at.tzinfo is None:
            raise ValueError("Expiry time must include a timezone")
        self.expires_at = self.expires_at.astimezone(timezone.utc).replace(tzinfo=None)
        return self


@app.get("/health")
def health():
    settings = get_settings()
    try:
        embedding = {"available": bool(get_embedding_provider(settings).availability().get("available"))}
    except EmbeddingProviderError as exc:
        logger.warning("Embedding provider health check failed: %s", exc)
        embedding = {"available": False}
    try:
        llm = {"available": bool(get_llm_provider(settings).availability().get("available"))}
    except LLMProviderError as exc:
        logger.warning("LLM provider health check failed: %s", exc)
        llm = {"available": False}
    return {"status": "ok", "mode": settings.mode, "external_ai_enabled": settings.cloud_ai_enabled, "embedding": embedding, "llm": llm}


@app.get("/api/v1/desktop/ready")
def desktop_ready(request: Request):
    """Prove to the Electron parent that the child bound the chosen loopback port."""
    expected = os.environ.get("CYBERSHADOW_DESKTOP_STARTUP_TOKEN", "")
    supplied = request.headers.get("X-CyberShadow-Startup-Token", "")
    if not expected or not secrets.compare_digest(supplied, expected):
        raise HTTPException(404, "Not found")
    return {"ready": True}







































@app.get("/api/v1/system/status")
def system_status(_: User = Depends(current_user)):
    """Deployment mode and the providers actually in use; visible to every signed-in role, contains no secrets."""
    return describe_deployment(get_settings())


def retrieve(db: Session, user: User, query: str, limit: int, *, source: str | None = None, include_superseded: bool = False, request_id: str = "") -> list[Retrieved]:
    """HTTP adapter over the canonical retrieval service (also used by evaluation/runtime_check.py)."""
    def note_admin_scope() -> None: audit(db, user.username, "admin_unrestricted_read", "retrieval", request_id=request_id)
    try: return _retrieve(db, user, query, limit, source=source, include_superseded=include_superseded, on_admin_scope=note_admin_scope)
    except RetrievalError as exc: raise HTTPException(exc.status_code, str(exc)) from exc


def llm_for(db: Session, user: User) -> LLMProvider:
    """The signed-in user's own hosted model when they switched one on (CLOUD mode only); otherwise the deployment's configured provider."""
    try:
        own = user_ai_provider(db, user, get_settings())
    except ValueError as exc:
        raise LLMProviderError(str(exc)) from exc
    return own if own is not None else get_llm_provider(get_settings())


def citation(x: Retrieved) -> dict:
    return {"document_id": x.document_id, "filename": x.filename, "source": x.source, "chunk_id": x.chunk_id, "section": x.ordinal, "excerpt": x.text[:320], "score": round(x.score, 4), "lifecycle": x.lifecycle}


def considered(found: list[Retrieved]) -> list[dict]:
    """Ranked candidates for explainability; unlike citations these are not claimed as evidence."""
    return [{"document_id": x.document_id, "filename": x.filename, "chunk_id": x.chunk_id, "score": round(x.score, 4), "lifecycle": x.lifecycle} for x in found]


def closest_passages(question: str, window: list[Retrieved]) -> list[dict]:
    """When the model declines but retrieval found a likely source, offer the closest sentence(s) instead of a bare refusal.

    Verbatim text from chunks the caller is already authorized to read (and sanitized); explicitly not claimed as evidence."""
    shown = []
    for item in window:
        passage = closest_passage(question, item.text)
        if passage: shown.append({"document_id": item.document_id, "filename": item.filename, "chunk_id": item.chunk_id, "passage": passage, "lifecycle": item.lifecycle})
    return shown


def unsupported_answer_reason(answer: str, window: list[Retrieved], question: str) -> str | None:
    """Why a model answer should be withheld because the excerpt it saw does not back it up (None: keep it). Refusals are never second-guessed."""
    settings = get_settings()
    if not settings.answer_support_check or is_no_context(answer): return None
    return unsupported_reason(answer, [item.text for item in window], question, settings.answer_support_min_overlap)


def below_threshold(found: list[Retrieved]) -> bool:
    return not found or found[0].score < get_settings().minimum_retrieval_score


def audit_quarantined(db: Session, actor: str, window: list[Retrieved], request_id: str) -> None:
    """Record every visible document whose instruction-like sentences the sanitizer removed.

    The target is document id, filename and the number of removed sentences, never the removed text: an administrator
    can find and review a poisoned document without the audit log copying the attack into another store.
"""
    counts: dict[tuple[int, str], int] = {}
    for item in window:
        _, removed = quarantine_instructions(item.text)
        if removed:
            key = (item.document_id, item.filename)
            counts[key] = counts.get(key, 0) + removed
    for (document_id, filename), removed in counts.items():
        audit(db, actor, "content_quarantined", f"{document_id}:{filename}:{removed}", request_id=request_id)


@app.post("/api/v1/search")
def search(payload: SearchRequest, request: Request, db: Session = Depends(get_db), user: User = Depends(current_user)):
    found = retrieve(db, user, payload.query, payload.limit, include_superseded=payload.include_superseded, request_id=request.state.request_id)
    audit(db, user.username, "search", outcome="success", request_id=request.state.request_id)
    return {"results": [{"document_id": x.document_id, "filename": x.filename, "chunk_id": x.chunk_id, "excerpt": x.text, "score": round(x.score, 4), "lifecycle": x.lifecycle, "security_kind": x.security_kind} for x in found]}


@app.post("/api/v1/chat")
def chat(payload: SearchRequest, request: Request, db: Session = Depends(get_db), user: User = Depends(current_user)):
    started = time.perf_counter(); found = retrieve(db, user, payload.query, payload.limit, include_superseded=payload.include_superseded, request_id=request.state.request_id); mode_label = f"{get_settings().llm_provider}:{get_settings().llm_model}"
    retrieval_ms = round((time.perf_counter()-started)*1000, 1)
    refuse = below_threshold(found)
    window = [] if refuse else context_window(found, question=payload.query)
    rule_answer = deterministic_procurement_nda_answer(payload.query, window) if window else None
    if rule_answer is None and window:
        rule_answer = deterministic_threshold_answer(payload.query, [item.text for item in window])
    audit_quarantined(db, user.username, window, request.state.request_id)
    messages = build_messages(payload.query, found) if window else None
    llm = None; withheld = None
    if refuse:
        answer, generation_ms, evidence = NO_CONTEXT_RESPONSE, 0.0, []
    elif rule_answer is not None:
        answer, generation_ms, evidence = rule_answer, 0.0, window
        mode_label = "deterministic policy rule"
    else:
        try:
            llm = llm_for(db, user); generated = time.perf_counter(); answer = llm.generate(messages); generation_ms = round((time.perf_counter()-generated)*1000, 1)
            if isinstance(llm, OpenAICompatibleLLMProvider): mode_label = f"{llm.name}:{llm.model} (your API key)"
        except LLMProviderError as exc:
            audit(db, user.username, "chat", outcome="failure", request_id=request.state.request_id)
            raise HTTPException(503, str(exc)) from exc
        # Cite exactly what the model saw, and nothing when it declined to answer.
        withheld = unsupported_answer_reason(answer, window, payload.query)
        if withheld: answer = NO_CONTEXT_RESPONSE  # not grounded in what the model saw: refuse, and let the closest passage below speak instead
        evidence = [] if is_no_context(answer) else window
    passages = closest_passages(payload.query, window) if (window and is_no_context(answer)) else []
    # The audit trail records which personal provider received the question (never the key); empty target means the local model or a refusal.
    audit(db, user.username, "chat", llm.name if isinstance(llm, OpenAICompatibleLLMProvider) else "", request_id=request.state.request_id)
    response = {"answer": answer, "citations": [citation(x) for x in evidence], "considered": considered(found), "retrieval_ms": retrieval_ms, "generation_ms": generation_ms, "closest_passages": passages, "generation_mode": mode_label, "withheld_reason": withheld, "history_mode": payload.include_superseded}
    if get_settings().debug_llm_context and messages: response["debug_llm_messages"] = messages
    return response


@app.post("/api/v1/chat/stream")
def chat_stream(payload: SearchRequest, request: Request, db: Session = Depends(get_db), user: User = Depends(current_user)):
    found = retrieve(db, user, payload.query, payload.limit, include_superseded=payload.include_superseded, request_id=request.state.request_id)
    refuse = below_threshold(found)
    evidence = [] if refuse else context_window(found, question=payload.query)
    rule_answer = deterministic_procurement_nda_answer(payload.query, evidence) if evidence else None
    if rule_answer is None and evidence:
        rule_answer = deterministic_threshold_answer(payload.query, [item.text for item in evidence])
    audit_quarantined(db, user.username, evidence, request.state.request_id)
    messages = [] if refuse else build_messages(payload.query, found)  # built before streaming: the DB session may close while events are sent
    provider, provider_error = None, ""
    if not refuse and rule_answer is None:  # resolved before streaming starts: the DB session may close once events are sent
        try: provider = llm_for(db, user)
        except LLMProviderError as exc: provider_error = str(exc)
    # Which personal provider got the question (never the key), and whether setup failed; errors mid-stream go to the client instead.
    audit(db, user.username, "chat_stream", provider.name if isinstance(provider, OpenAICompatibleLLMProvider) else "", "failure" if provider_error else "success", request_id=request.state.request_id)
    def events():
        parts: list[str] = []
        yield f"event: citations\ndata: {json.dumps([citation(x) for x in evidence])}\n\n"
        if refuse:
            yield f"event: token\ndata: {json.dumps(NO_CONTEXT_RESPONSE)}\n\n"
        elif rule_answer is not None:
            parts.append(rule_answer)
            yield f"event: token\ndata: {json.dumps(rule_answer)}\n\n"
        else:
            try:
                if provider is None: raise LLMProviderError(provider_error)
                for token in provider.stream(messages):
                    parts.append(token); yield f"event: token\ndata: {json.dumps(token)}\n\n"
            except LLMProviderError as exc: yield f"event: error\ndata: {json.dumps(str(exc))}\n\n"
            else:
                if is_no_context("".join(parts)) or unsupported_answer_reason("".join(parts), evidence, payload.query):  # declined, or not backed by the excerpt: retract evidence and offer the closest passage instead
                    yield "event: citations\ndata: []\n\n"
                    yield f"event: retract\ndata: {json.dumps(NO_CONTEXT_RESPONSE)}\n\n"  # replaces the text already streamed, so an ungrounded answer does not stay on screen
                    yield f"event: passages\ndata: {json.dumps(closest_passages(payload.query, evidence))}\n\n"
        yield "event: done\ndata: {}\n\n"
    return StreamingResponse(events(), media_type="text/event-stream", headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


class AISettingsIn(BaseModel):
    provider: str = Field(max_length=40)
    model: str = Field(min_length=1, max_length=100)
    api_key: str | None = Field(default=None, max_length=400)
    active: bool = True
    acknowledged: bool = False  # the user confirmed their questions and retrieved passages will leave this machine


def require_user_ai_enabled() -> None:
    if not get_settings().user_ai_keys_enabled: raise HTTPException(403, "Personal AI keys are switched off on this deployment")


@app.get("/api/v1/me/ai")
def my_ai_settings(db: Session = Depends(get_db), user: User = Depends(current_user)):
    enabled = get_settings().user_ai_keys_enabled
    providers = [{"id": key, "label": preset["label"], "example_model": preset["example_model"]} for key, preset in AI_PROVIDER_PRESETS.items()]
    return {"enabled": enabled, "providers": providers, "setting": describe_ai_setting(db.get(UserAISetting, user.id)) if enabled else None}


@app.put("/api/v1/me/ai")
def save_my_ai_settings(payload: AISettingsIn, request: Request, db: Session = Depends(get_db), user: User = Depends(current_user)):
    require_user_ai_enabled()
    if payload.active and not payload.acknowledged: raise HTTPException(422, "Confirm that your questions and the retrieved passages will be sent to the provider")
    try: row = save_ai_setting(db, get_settings(), user, provider=payload.provider, model=payload.model, api_key=payload.api_key, active=payload.active)
    except ValueError as exc: raise HTTPException(422, str(exc)) from exc
    audit(db, user.username, "ai_key_set", row.provider, request_id=request.state.request_id)  # the provider name, never the key
    return {"setting": describe_ai_setting(row)}


@app.delete("/api/v1/me/ai")
def delete_my_ai_settings(request: Request, db: Session = Depends(get_db), user: User = Depends(current_user)):
    require_user_ai_enabled()
    removed = delete_ai_setting(db, user)
    audit(db, user.username, "ai_key_removed", request_id=request.state.request_id)
    return {"removed": removed}


@app.post("/api/v1/me/ai/test")
def test_my_ai_settings(request: Request, db: Session = Depends(get_db), user: User = Depends(current_user)):
    """Send one tiny prompt (no document text) to check the saved key and model."""
    require_user_ai_enabled()
    try: provider = user_ai_provider(db, user, get_settings(), require_active=False)
    except ValueError as exc: raise HTTPException(409, str(exc)) from exc
    if provider is None: raise HTTPException(404, "No API key is saved")
    try: provider.generate([{"role": "user", "content": "Reply with the single word OK."}])
    except LLMProviderError as exc:
        audit(db, user.username, "ai_key_test", provider.name, "failure", request.state.request_id)
        return {"ok": False, "detail": str(exc)}
    audit(db, user.username, "ai_key_test", provider.name, request_id=request.state.request_id)
    return {"ok": True, "detail": "The provider accepted your key."}


class AgentMessage(BaseModel):
    role: Literal["user", "assistant"]
    content: str = Field(max_length=4000)


class AgentRequest(BaseModel):
    message: str = Field(min_length=1, max_length=4000)
    history: list[AgentMessage] = Field(default_factory=list, max_length=20)


class CreateFileArguments(BaseModel):
    model_config = ConfigDict(extra="forbid")
    filename: str = Field(min_length=1, max_length=100)
    content: str = Field(max_length=100_000)


class EditHunk(BaseModel):
    model_config = ConfigDict(extra="forbid")
    old_text: str = Field(min_length=1, max_length=200_000)
    new_text: str = Field(max_length=200_000)


class EditFileArguments(BaseModel):
    model_config = ConfigDict(extra="forbid")
    grant_id: int = Field(ge=1, le=10_000)
    path: str = Field(min_length=1, max_length=500)
    edits: list[EditHunk] = Field(min_length=1, max_length=20)


class ApprovalIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    token: str = Field(min_length=10, max_length=2000)
    tool: Literal["create_file", "edit_file"]
    arguments: CreateFileArguments | EditFileArguments
    # The file hashes the person saw in the proposal. They are part of the signed payload for edit_file.
    base_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    result_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")

    @model_validator(mode="after")
    def check_arguments_match_tool(self):
        if self.tool == "create_file":
            if not isinstance(self.arguments, CreateFileArguments):
                raise ValueError("create_file requires CreateFileArguments")
            if self.base_sha256 is not None or self.result_sha256 is not None:
                raise ValueError("create_file does not take file hashes")
        if self.tool == "edit_file":
            if not isinstance(self.arguments, EditFileArguments):
                raise ValueError("edit_file requires EditFileArguments")
            if not self.base_sha256 or not self.result_sha256:
                raise ValueError("edit_file requires base_sha256 and result_sha256")
        return self


def require_agent_enabled() -> None:
    if not get_settings().agent_tools_enabled: raise HTTPException(403, "The assistant's tools are switched off on this deployment")


def file_summary(row) -> dict:
    return {"id": row.id, "filename": row.filename, "size_bytes": row.size_bytes, "created_at": _utc_iso(row.created_at)}


def grant_summary(grant: LocalFolderGrant) -> dict:
    return {"id": grant.id, "name": grant.name, "path": grant.path, "active": grant.active, "created_at": _utc_iso(grant.created_at)}


@app.get("/api/v1/agent/tools")
def agent_tools(user: User = Depends(current_user)):
    settings = get_settings()
    local_folders = settings.effective_workspace_type == WorkspaceType.PERSONAL and settings.agent_local_folders_enabled
    tools = [
        tool for tool in TOOLS.values()
        if (local_folders or tool.name not in LOCAL_FOLDER_TOOLS)
        and (not tool.writes or user.temporary_role is None)
    ]
    return {
        "enabled": settings.agent_tools_enabled,
        "local_folders": local_folders,
        "tools": [{"name": t.name, "description": t.description, "writes": t.writes} for t in tools],
    }


# --- Local folder grants (Personal workspace only) -----------------------------------

class GrantCreate(BaseModel):
    name: str = Field(min_length=1, max_length=160)
    path: str = Field(min_length=1, max_length=500)


@app.get("/api/v1/me/local-folder-grants")
def list_local_folder_grants(db: Session = Depends(get_db), user: User = Depends(current_user)):
    settings = get_settings()
    if settings.effective_workspace_type != WorkspaceType.PERSONAL or not settings.agent_local_folders_enabled:
        raise HTTPException(404, "Local folder access is not available")
    grants = list_local_grants(db, user)
    return {"grants": [grant_summary(g) for g in grants]}


@app.post("/api/v1/me/local-folder-grants", status_code=201)
def create_local_folder_grant(payload: GrantCreate, request: Request, db: Session = Depends(get_db), user: User = Depends(current_user)):
    settings = get_settings()
    if settings.effective_workspace_type != WorkspaceType.PERSONAL or not settings.agent_local_folders_enabled:
        raise HTTPException(404, "Local folder access is not available")
    from pathlib import Path
    try:
        grant = create_local_grant(db, user, payload.name, Path(payload.path))
    except ToolError as exc:
        raise HTTPException(422, str(exc)) from exc
    audit(db, user.username, "local_folder_grant_create", grant.name, request_id=request.state.request_id)
    return grant_summary(grant)


@app.delete("/api/v1/me/local-folder-grants/{grant_id}")
def revoke_local_folder_grant(grant_id: int, request: Request, db: Session = Depends(get_db), user: User = Depends(current_user)):
    settings = get_settings()
    if settings.effective_workspace_type != WorkspaceType.PERSONAL or not settings.agent_local_folders_enabled:
        raise HTTPException(404, "Local folder access is not available")
    if not revoke_local_grant(db, user, grant_id):
        raise HTTPException(404, "Grant not found")
    audit(db, user.username, "local_folder_grant_revoke", str(grant_id), request_id=request.state.request_id)
    return {"revoked": grant_id}


@app.post("/api/v1/agent")
def run_assistant(payload: AgentRequest, request: Request, db: Session = Depends(get_db), user: User = Depends(current_user)):
    """Let the model use tools for the signed-in user. Reads run as that user; anything that writes comes back as a proposal to approve."""
    require_agent_enabled()
    settings = get_settings()
    def search(query: str, limit: int) -> list[dict]:
        try: found = retrieve(db, user, query, limit, request_id=request.state.request_id)  # the same permission-aware retrieval as Ask
        except HTTPException as exc: raise ToolError(f"Search is unavailable: {exc.detail}") from exc
        results = []
        for x in found:
            if x.score < settings.minimum_retrieval_score:
                continue
            excerpt, removed = quarantine_instructions(x.text[:900])
            if removed:  # same audit signal as Ask: an admin can find the poisoned document behind the removal
                audit(db, user.username, "content_quarantined", f"{x.document_id}:{x.filename}:{removed}", request_id=request.state.request_id)
            results.append({"document_id": x.document_id, "filename": x.filename, "chunk_id": x.chunk_id, "excerpt": excerpt, "score": round(x.score, 4)})
        return results

    # Local folder callbacks (Personal workspace only)
    list_folder_cb = None
    search_files_cb = None
    read_file_cb = None
    prepare_edit_cb = None
    if settings.effective_workspace_type == WorkspaceType.PERSONAL and settings.agent_local_folders_enabled:
        def list_folder_cb(grant_id: int, path: str) -> list[dict]:
            entries = local_list_folder(db, user, grant_id, path)
            return [{"name": e.name, "rel_path": e.rel_path, "is_dir": e.is_dir, "size_bytes": e.size_bytes, "modified_at": e.modified_at} for e in entries]
        def search_files_cb(grant_id: int, query: str, limit: int) -> list[dict]:
            hits = local_search_files(db, user, grant_id, query, limit)
            return [{"rel_path": h.rel_path, "line": h.line, "excerpt": h.excerpt} for h in hits]
        def read_file_cb(grant_id: int, path: str, start_line: int, end_line: int | None) -> dict:
            content = local_read_file(db, user, grant_id, path, start_line, end_line)
            return {"rel_path": content.rel_path, "content": content.content, "encoding": content.encoding, "line_count": content.line_count, "truncated": content.truncated, "start_line": content.start_line, "end_line": content.end_line}
        def prepare_edit_cb(grant_id: int, path: str, edits: list[dict]) -> tuple[str, str, str, str]:
            return local_prepare_edit_proposal(db, user, grant_id, path, edits)

    def note(tool: str, ok: bool) -> None: audit(db, user.username, "agent_tool", tool, "success" if ok else "failure", request.state.request_id)
    context = AgentContext(
        user_id=user.id,
        secret=settings.agent_secret,
        search=search,
        max_steps=settings.agent_max_steps,
        max_file_bytes=settings.agent_max_file_bytes,
        file_creation_enabled=user.temporary_role is None,
        local_folders_enabled=settings.effective_workspace_type == WorkspaceType.PERSONAL and settings.agent_local_folders_enabled,
        on_tool=note,
        list_folder=list_folder_cb,
        search_files=search_files_cb,
        read_file=read_file_cb,
        prepare_edit_proposal=prepare_edit_cb,
    )
    try:
        provider = llm_for(db, user)
        result = run_agent(provider, payload.message, [m.model_dump() for m in payload.history], context)
    except LLMProviderError as exc:
        audit(db, user.username, "agent_run", outcome="failure", request_id=request.state.request_id)
        raise HTTPException(503, str(exc)) from exc
    audit(db, user.username, "agent_run", provider.name if isinstance(provider, OpenAICompatibleLLMProvider) else "", request_id=request.state.request_id)
    label = f"{provider.name}:{provider.model} (your API key)" if isinstance(provider, OpenAICompatibleLLMProvider) else f"{settings.llm_provider}:{settings.llm_model}"
    return {**result, "generation_mode": label}


@app.post("/api/v1/agent/approve", dependencies=[Depends(require_agent_enabled)])
def approve_agent_action(payload: ApprovalIn, request: Request, db: Session = Depends(get_db), user: User = Depends(current_user)):
    """Carry out ONE action the assistant proposed, after the person saw it. Needs the signed token that came with the proposal."""
    settings = get_settings()
    if user.temporary_role is not None:
        raise HTTPException(403, "Temporary accounts cannot create or edit assistant files")
    try:
        spec = TOOLS.get(payload.tool)
        if spec is None or not spec.writes:
            raise ToolError("That action cannot be approved")
        args_dict = payload.arguments.model_dump()
        arguments = validate_arguments(payload.tool, args_dict, settings.agent_max_file_bytes)
        if payload.tool == "edit_file":
            if settings.effective_workspace_type != WorkspaceType.PERSONAL or not settings.agent_local_folders_enabled:
                raise ToolError("Local folder access is not available")
            signed = {**arguments, "base_sha256": payload.base_sha256, "result_sha256": payload.result_sha256}
        else:
            signed = arguments
        verify_action(settings.agent_secret, payload.token, user.id, payload.tool, signed)

        if payload.tool == "create_file":
            row = save_user_file(db, user, arguments["filename"], arguments["content"])
            audit(db, user.username, "agent_approve", row.filename, request_id=request.state.request_id)
            return {"file": file_summary(row)}

        elif payload.tool == "edit_file":
            # The token is the one-time nonce: a replay finds the burned hash and is refused.
            result_sha256, diff, _ = local_apply_file_edits(
                db, user,
                arguments["grant_id"],
                arguments["path"],
                arguments["edits"],
                payload.base_sha256,
                payload.token,
                expected_result_sha256=payload.result_sha256,
            )
            audit(db, user.username, "agent_approve", f"edit_file:{arguments['path']}", request_id=request.state.request_id)
            return {"edited": True, "path": arguments["path"], "diff": diff, "result_sha256": result_sha256}

    except ToolError as exc:
        audit(db, user.username, "agent_approve", payload.tool, "failure", request.state.request_id)
        raise HTTPException(422, str(exc)) from exc


@app.get("/api/v1/me/files")
def my_files(db: Session = Depends(get_db), user: User = Depends(current_user)):
    return {"files": [file_summary(row) for row in list_user_files(db, user)]}


@app.get("/api/v1/me/files/{file_id}")
def download_my_file(file_id: int, request: Request, db: Session = Depends(get_db), user: User = Depends(current_user)):
    if user.temporary_role is not None:
        raise HTTPException(403, "Temporary accounts cannot download files")
    row = get_user_file(db, user, file_id)
    if row is None: raise HTTPException(404, "File not found")
    audit(db, user.username, "agent_file_download", row.filename, request_id=request.state.request_id)
    # Served as an attachment, as plain text, never sniffed: an HTML or script file the assistant wrote can never run in the app's origin.
    return Response(content=row.content, media_type="text/plain; charset=utf-8", headers={"Content-Disposition": f'attachment; filename="{row.filename}"', "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store"})


@app.delete("/api/v1/me/files/{file_id}")
def delete_my_file(file_id: int, request: Request, db: Session = Depends(get_db), user: User = Depends(current_user)):
    if not delete_user_file(db, user, file_id): raise HTTPException(404, "File not found")
    audit(db, user.username, "agent_file_delete", str(file_id), request_id=request.state.request_id)
    return {"deleted": file_id}


def _folder_path(db: Session, folder_id: int | None) -> str:
    if folder_id is None:
        return ""
    parts, seen, current = [], set(), folder_id
    while current is not None:
        if current in seen or len(seen) >= 256:
            raise HTTPException(409, "Folder hierarchy is invalid")
        seen.add(current)
        folder = db.get(Folder, current)
        if folder is None:
            raise HTTPException(404, "Folder not found")
        parts.append(folder.name)
        current = folder.parent_id
    return "/".join(reversed(parts))


def _visible_folder_path(db: Session, folder_id: int, visible_ids: set[int]) -> str:
    parts, seen, current = [], set(), folder_id
    while current is not None and current in visible_ids:
        if current in seen or len(seen) >= 256:
            break
        seen.add(current)
        folder = db.get(Folder, current)
        if folder is None:
            break
        parts.append(folder.name)
        current = folder.parent_id
    return "/".join(reversed(parts))


@app.get("/api/v1/folders")
def folders(db: Session = Depends(get_db), user: User = Depends(current_user)):
    levels = effective_folder_levels(db, user)
    rows = db.query(Folder).order_by(Folder.parent_id, Folder.name, Folder.id).all()
    visible = {folder.id for folder in rows if folder.id in levels}
    return {"folders": [{"id": folder.id, "name": folder.name,
                          "parent_id": folder.parent_id if folder.parent_id in visible else None,
                          "path": _visible_folder_path(db, folder.id, visible), "access_level": levels[folder.id]}
                         for folder in rows if folder.id in visible]}


@app.post("/api/v1/documents", status_code=202)
async def upload_document(background_tasks: BackgroundTasks, request: Request, file: UploadFile = File(...), source: str = Form("Uploads"), roles: str = Form(""), folder_id: int | None = Form(None), supersedes_document_id: int | None = Form(None), security_kind: str = Form(""), db: Session = Depends(get_db), user: User = Depends(current_user)):
    settings = get_settings()
    temporary = user.temporary_role is not None
    filename = safe_filename(file.filename or "upload.txt")  # fail fast instead of a FAILED job later
    raw = await file.read(settings.max_upload_bytes + 1)
    if len(raw) > settings.max_upload_bytes: raise HTTPException(413, "Document exceeds upload limit")
    if temporary and settings.effective_workspace_type != WorkspaceType.COMPANY:
        raise HTTPException(403, "Temporary file changes are available only in a Company workspace")
    target = db.get(Document, supersedes_document_id) if supersedes_document_id is not None else None
    if supersedes_document_id is not None and target is None:
        raise HTTPException(404, "Document to replace not found")
    if target is not None:
        if not can_read_document(db, user, target):
            raise HTTPException(404, "Document to replace not found")
        if target.folder_id != folder_id:
            raise HTTPException(422, "A replacement must stay in the same folder as the document it replaces")
        if target.lifecycle != "current":
            raise HTTPException(409, "Only the current revision can be replaced")
    if folder_id is not None:
        if temporary:
            if not can_read_folder(db, user, folder_id):
                raise HTTPException(403, "Access to the destination folder is required")
        elif not can_write_folder(db, user, folder_id):
            raise HTTPException(403, "Contributor access to the folder is required")
        if roles.strip():
            raise HTTPException(422, "Folder permissions control access for folder uploads")
        _folder_path(db, folder_id)  # validate hierarchy before queuing work
        source_name = f"Company Library folder {folder_id}"
        if target is not None and target.source.name != source_name:
            raise HTTPException(422, "A replacement must stay in the same source as the document it replaces")
    else:
        if temporary:
            raise HTTPException(403, "Temporary file changes must target a shared folder")
        if user.role not in {"admin", "manager"}:
            raise HTTPException(403, "An administrator or manager must choose a shared folder")
        source_name = target.source.name if target is not None else (source.strip()[:160] or "Uploads")
    if temporary and target is None:
        # A same-name upload becomes a revision in the normal indexer. Bind the request to that revision now,
        # and fail closed if it exists but the requester cannot read it.
        duplicate = (
            db.query(Document)
            .join(Source, Source.id == Document.source_id)
            .filter(Document.folder_id == folder_id, Document.filename == filename,
                    Document.lifecycle == "current", Source.name == source_name)
            .order_by(Document.id.desc())
            .first()
        )
        if duplicate is not None:
            if not can_read_document(db, user, duplicate):
                raise HTTPException(409, "A file with that name already exists in the destination folder")
            target = duplicate
    if temporary:
        if roles.strip() or security_kind.strip():
            raise HTTPException(422, "Temporary file changes cannot alter file access or security classification")
        if not settings.storage_encryption_enabled or not settings.sqlite_encryption_enabled:
            raise HTTPException(503, "Enable encrypted company storage before submitting temporary file changes")
        change = DocumentChangeRequest(
            requested_by_id=user.id,
            document_id=target.id if target is not None else None,
            folder_id=folder_id,
            filename=filename,
            content_type=file.content_type or "application/octet-stream",
            source_name=source_name,
            raw_content_encrypted="",
            size_bytes=len(raw),
        )
        db.add(change)
        db.flush()
        change.raw_content = raw
        db.commit()
        db.refresh(change)
        audit(db, user.username, "document_change_requested", f"{change.id}:{filename}", request_id=request.state.request_id)
        return {"approval_required": True, "request_id": change.id, "status": change.status}
    requested = [role.strip() for role in roles.split(",") if role.strip()]
    permitted = [role for role in requested if role in VALID_ROLES]
    if requested and not permitted: raise HTTPException(422, "At least one valid role is required")
    try:
        requested_security_kind = normalize_security_kind(security_kind) if security_kind.strip() else None
    except SecurityDocumentError as exc:
        raise HTTPException(422, str(exc)) from exc
    # No roles given: a replaced document keeps its roles; a new document is admin-only until widened explicitly.
    job = IndexingJob(source_name=source_name, filename=filename); db.add(job); db.commit(); db.refresh(job)
    background_tasks.add_task(run_upload_job, job.id, filename, file.content_type or "", raw, source_name, permitted or None, user.id, folder_id, supersedes_document_id, requested_security_kind)
    audit(db, user.username, "document_index_queued", job.filename, request_id=request.state.request_id)
    return {"job_id": job.id, "status": job.status}


@app.get("/api/v1/document-changes")
def document_changes(db: Session = Depends(get_db), user: User = Depends(current_user)):
    rows = db.query(DocumentChangeRequest).order_by(DocumentChangeRequest.created_at.desc(), DocumentChangeRequest.id.desc()).limit(200).all()
    return {"changes": [change_json(db, user, row) for row in rows if visible_change(db, user, row)]}


@app.get("/api/v1/document-changes/{change_id}")
def document_change_detail(change_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    change = db.get(DocumentChangeRequest, change_id)
    if change is None or not visible_change(db, user, change):
        raise HTTPException(404, "Change request not found")
    proposed_text = ""
    current_text = None
    preview_error = None
    review_allowed = can_review_change(db, user, change)
    if review_allowed and change.document_id is not None:
        current = db.get(Document, change.document_id)
        current_text = current.text if current is not None else None
    if change.raw_content_encrypted:
        try:
            proposed_text = extract_text(change.filename, change.raw_content)[:50_000]
        except HTTPException as exc:
            preview_error = str(exc.detail)
    return {**change_json(db, user, change), "current_text": current_text, "proposed_text": proposed_text, "preview_error": preview_error}


@app.post("/api/v1/document-changes/{change_id}/approve", status_code=202)
def approve_document_change(change_id: int, background_tasks: BackgroundTasks, request: Request, db: Session = Depends(get_db), user: User = Depends(current_user)):
    change = db.get(DocumentChangeRequest, change_id)
    if change is None or not can_review_change(db, user, change):
        raise HTTPException(404, "Change request not found")
    target = db.get(Document, change.document_id) if change.document_id is not None else None
    folder = db.get(Folder, change.folder_id)
    if folder is None or (change.document_id is not None and (target is None or target.lifecycle != "current" or target.folder_id != change.folder_id)):
        raise HTTPException(409, "The file or folder changed after this request was submitted. Ask the author to submit it again.")
    if target is not None and target.source.name != change.source_name:
        raise HTTPException(409, "The file source changed after this request was submitted. Ask the author to submit it again.")
    if not change.raw_content_encrypted:
        raise HTTPException(409, "The proposed file content is no longer available")
    if not get_settings().storage_encryption_enabled or not get_settings().sqlite_encryption_enabled:
        raise HTTPException(503, "Encrypted company storage is required to approve file changes")
    raw = change.raw_content
    job = IndexingJob(source_name=change.source_name, filename=change.filename)
    db.add(job)
    db.flush()
    reviewed_at = datetime.now(timezone.utc).replace(tzinfo=None)
    claimed = db.query(DocumentChangeRequest).filter_by(id=change.id, status="pending").update(
        {"status": "processing", "reviewed_by_id": user.id, "reviewed_at": reviewed_at, "indexing_job_id": job.id},
        synchronize_session=False,
    )
    if claimed != 1:
        db.rollback()
        raise HTTPException(409, "This change request has already been reviewed")
    db.commit()
    background_tasks.add_task(
        run_upload_job, job.id, change.filename, change.content_type, raw, change.source_name,
        None, user.id, change.folder_id, change.document_id, None, change.id,
    )
    audit(db, user.username, "document_change_approval_started", f"{change.id}:{change.filename}", request_id=request.state.request_id)
    return {"id": change.id, "status": change.status, "job_id": job.id}


@app.post("/api/v1/document-changes/{change_id}/reject")
def reject_document_change(change_id: int, request: Request, db: Session = Depends(get_db), user: User = Depends(current_user)):
    change = db.get(DocumentChangeRequest, change_id)
    if change is None or not can_review_change(db, user, change):
        raise HTTPException(404, "Change request not found")
    reviewed_at = datetime.now(timezone.utc).replace(tzinfo=None)
    rejected = db.query(DocumentChangeRequest).filter_by(id=change.id, status="pending").update(
        {"raw_content_encrypted": "", "status": "rejected", "reviewed_by_id": user.id, "reviewed_at": reviewed_at},
        synchronize_session=False,
    )
    if rejected != 1:
        db.rollback()
        raise HTTPException(409, "This change request has already been reviewed")
    db.commit()
    audit(db, user.username, "document_change_rejected", f"{change.id}:{change.filename}", request_id=request.state.request_id)
    return {"id": change.id, "status": change.status}


@app.get("/api/v1/admin/indexing-jobs")
def indexing_jobs(db: Session = Depends(get_db), _: User = Depends(require_role("admin"))):
    jobs = db.query(IndexingJob).order_by(IndexingJob.created_at.desc()).limit(200).all()
    return {"jobs": [{"id": j.id, "source": j.source_name, "filename": j.filename, "status": j.status, "error": j.error, "chunks": j.chunk_count, "duration_ms": j.duration_ms, "created_at": j.created_at} for j in jobs]}


@app.post("/api/v1/admin/indexing-jobs/{job_id}/cancel")
def cancel_indexing_job(job_id: int, request: Request, db: Session = Depends(get_db), admin: User = Depends(require_role("admin"))):
    job = db.get(IndexingJob, job_id)
    if not job: raise HTTPException(404, "Indexing job not found")
    cancelled = job.status == "PENDING"
    if cancelled:
        job.status = "CANCELLED"
        db.commit()
    # Every administrative mutation leaves an audit event; a request that changed nothing is recorded as ignored.
    audit(db, admin.username, "indexing_job_cancel", str(job.id), "success" if cancelled else "ignored", request.state.request_id)
    return {"id": job.id, "status": job.status}


@app.get("/api/v1/documents")
def documents(limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0),
              db: Session = Depends(get_db), user: User = Depends(current_user)):
    """Authorized documents in reverse creation order, bounded by a page size.

    Authorization is part of the SQL query, so restricted rows never enter the result set or the page count.
    The extra row beyond `limit` tells the caller whether another page exists without a second COUNT query.
    """
    folder_levels = effective_folder_levels(db, user)
    visible_folders = set(folder_levels)
    rows = (
        readable_documents_query(db, user)
        .options(defer(Document.text_encrypted), joinedload(Document.source))
        .order_by(Document.created_at.desc(), Document.id.desc())  # id breaks ties when timestamps collide
        .offset(offset)
        .limit(limit + 1)
        .all()
    )
    has_more = len(rows) > limit
    docs = rows[:limit]
    referenced = {ref for d in docs for ref in (d.supersedes_id, d.revision_root_id) if ref is not None}
    readable_references = readable_document_ids(db, user, referenced)
    return {
        "documents": [{"id": d.id, "filename": d.filename, "source": d.source.name, "folder_id": d.folder_id,
                       "folder_path": _visible_folder_path(db, d.folder_id, visible_folders) if d.folder_id in visible_folders else None,
                       "status": d.status, "lifecycle": d.lifecycle, "effective_at": d.effective_at,
                       "allowed_roles": d.allowed_roles, "security_kind": d.security_kind, "created_at": d.created_at,
                       # line IDs for unreadable revisions must not leak through a readable member
                       "supersedes_id": d.supersedes_id if d.supersedes_id in readable_references else None,
                       "revision_root_id": d.revision_root_id if d.revision_root_id in readable_references else None}
                      for d in docs],
        "limit": limit,
        "offset": offset,
        "has_more": has_more,
        "next_offset": offset + len(docs) if has_more else None,
    }


@app.get("/api/v1/documents/{document_id}")
def read_document(document_id: int, request: Request, db: Session = Depends(get_db), user: User = Depends(current_user)):
    doc = db.get(Document, document_id)
    if not doc or not can_read_document(db, user, doc):
        audit(db, user.username, "document_read", str(document_id), "denied", request.state.request_id); raise HTTPException(404, "Document not found")
    audit(db, user.username, "document_read", str(document_id), request_id=request.state.request_id)
    folder_levels = effective_folder_levels(db, user)
    referenced = {ref for ref in (doc.supersedes_id, doc.revision_root_id) if ref is not None}
    readable_references = readable_document_ids(db, user, referenced)
    return {"id": doc.id, "filename": doc.filename, "text": doc.text, "source": doc.source.name,
            "folder_id": doc.folder_id if doc.folder_id in folder_levels else None,
            "folder_path": _visible_folder_path(db, doc.folder_id, set(folder_levels)) if doc.folder_id in folder_levels else None,
            "lifecycle": doc.lifecycle, "effective_at": doc.effective_at, "allowed_roles": doc.allowed_roles,
            "security_kind": doc.security_kind,
            "supersedes_id": doc.supersedes_id if doc.supersedes_id in readable_references else None,
            "revision_root_id": doc.revision_root_id if doc.revision_root_id in readable_references else None}


@app.get("/api/v1/documents/{document_id}/history")
def document_history(document_id: int, request: Request, db: Session = Depends(get_db), user: User = Depends(current_user)):
    """A revision family filtered by the same authorization predicate as document reads.

    A caller who cannot read the requested document gets 404. A caller who can read only some revisions sees only those;
    history never widens access.
    """
    doc = db.get(Document, document_id)
    if not doc or not can_read_document(db, user, doc):
        audit(db, user.username, "document_history", str(document_id), "denied", request.state.request_id)
        raise HTTPException(404, "Document not found")
    root = doc.revision_root_id or doc.id
    family = (
        db.query(Document)
        .options(defer(Document.text_encrypted), joinedload(Document.source))
        .filter(or_(Document.id == root, Document.revision_root_id == root))
        .order_by(Document.created_at, Document.id)
        .all()
    )
    visible = [member for member in family if can_read_document(db, user, member)]
    visible_ids = {member.id for member in visible}
    audit(db, user.username, "document_history", str(document_id), request_id=request.state.request_id)
    folder_levels = effective_folder_levels(db, user)
    visible_folders = set(folder_levels)
    return {
        "document_id": doc.id,
        "revisions": [
            {
                "id": member.id,
                "filename": member.filename,
                "source": member.source.name,
                "folder_id": member.folder_id if member.folder_id in visible_folders else None,
                "folder_path": _visible_folder_path(db, member.folder_id, visible_folders) if member.folder_id in visible_folders else None,
                "lifecycle": member.lifecycle,
                "effective_at": member.effective_at,
                "security_kind": member.security_kind,
                "created_at": member.created_at,
                "supersedes_id": member.supersedes_id if member.supersedes_id in visible_ids else None,
            }
            for member in visible
        ],
    }


@app.delete("/api/v1/documents/{document_id}")
def delete_document(document_id: int, request: Request, db: Session = Depends(get_db), user: User = Depends(require_role("admin"))):
    doc = db.get(Document, document_id)
    if not doc: raise HTTPException(404, "Document not found")
    name = doc.filename; db.delete(doc); db.commit(); audit(db, user.username, "document_delete", name, request_id=request.state.request_id)
    return {"deleted": document_id}


class SetLifecycle(BaseModel): lifecycle: Literal["current", "superseded"]; effective_at: date | None = None


@app.post("/api/v1/documents/{document_id}/lifecycle")
def set_document_lifecycle(document_id: int, payload: SetLifecycle, request: Request, db: Session = Depends(get_db), admin: User = Depends(require_role("admin"))):
    """Declare which revision is authoritative. Superseded documents stay readable but stop competing in retrieval."""
    doc = db.get(Document, document_id)
    if not doc: raise HTTPException(404, "Document not found")
    retired: list[Document] = []
    if payload.lifecycle == "current":
        root = doc.revision_root_id or doc.id
        family = db.query(Document).filter(or_(Document.id == root, Document.revision_root_id == root)).all()
        same_name = db.query(Document).filter_by(source_id=doc.source_id, filename=doc.filename).all()
        seen: set[int] = set()
        for sibling in family + same_name:
            if sibling.id == doc.id or sibling.id in seen:
                continue
            seen.add(sibling.id)
            if sibling.lifecycle == "current":
                sibling.lifecycle = "superseded"
                retired.append(sibling)
    doc.lifecycle = payload.lifecycle
    if payload.effective_at is not None: doc.effective_at = payload.effective_at
    db.commit()
    audit(db, admin.username, "document_lifecycle", f"{doc.filename}:{payload.lifecycle}", request_id=request.state.request_id)
    for sibling in retired:
        audit(db, admin.username, "document_lifecycle_auto", f"{sibling.id}:{sibling.filename}:superseded", request_id=request.state.request_id)
    return {"id": doc.id, "filename": doc.filename, "lifecycle": doc.lifecycle, "effective_at": doc.effective_at}


@app.post("/api/v1/admin/reindex")
def reindex(request: Request, force: bool = False, db: Session = Depends(get_db), admin: User = Depends(require_role("admin"))):
    """Re-embed every document with the configured provider (after changing the embedding model or task prefixes)."""
    from .embeddings import EmbeddingProviderError, get_embedding_provider
    from .ingestion import reindex_documents
    try:
        summary = reindex_documents(db, get_embedding_provider(get_settings()), force=force)
    except EmbeddingProviderError as exc:
        raise HTTPException(503, f"Embedding provider unavailable: {exc}")
    audit(db, admin.username, "admin_reindex", f"reindexed={summary['reindexed']} skipped={summary['skipped']} failed={len(summary['failed'])}", request_id=request.state.request_id)
    return summary


@app.get("/api/v1/admin/overview")
def overview(db: Session = Depends(get_db), _: User = Depends(require_role("admin"))):
    settings = get_settings()
    try: embedding_health = get_embedding_provider(settings).availability()
    except EmbeddingProviderError as exc: embedding_health = {"available": False, "detail": str(exc)}
    try: llm_health = get_llm_provider(settings).availability()
    except LLMProviderError as exc: llm_health = {"available": False, "detail": str(exc)}
    return {"mode": settings.mode, "cloud_ai_enabled": settings.cloud_ai_enabled,
            "storage_encryption_enabled": settings.storage_encryption_enabled,
            "sqlite_encryption_enabled": settings.sqlite_encryption_enabled,
            "company_setup": company_setup_progress(
                db,
                storage_encryption_enabled=settings.storage_encryption_enabled,
                sqlite_encryption_enabled=settings.sqlite_encryption_enabled,
            ) if settings.effective_workspace_type == WorkspaceType.COMPANY else None,
            "embedding_provider": settings.embedding_provider, "embedding_model": settings.embedding_model,
            "embedding_health": embedding_health, "llm_provider": settings.llm_provider,
            "llm_model": settings.llm_model, "llm_health": llm_health,
            "documents": db.query(Document).count(), "chunks": db.query(Chunk).count(),
            "users": db.query(User).count(), "vector_store": "SQLite serialized vectors",
            "external_endpoints": [] if settings.mode.value == "LOCAL" else [settings.ollama_url]}


def _contains_like(value: str) -> str:
    """Escape LIKE metacharacters so an audit search treats % and _ as literal text, not wildcards."""
    escaped = value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


@app.get("/api/v1/admin/audit")
def audit_events(actor: str | None = None, action: str | None = None, outcome: str | None = None, target: str | None = None, limit: int = 200, offset: int = 0, db: Session = Depends(get_db), _: User = Depends(require_role("admin"))):
    limit = max(1, min(limit, 500)); offset = max(0, offset)
    query = db.query(AuditEvent)
    if actor: query = query.filter(AuditEvent.actor.ilike(_contains_like(actor), escape="\\"))
    if action: query = query.filter(AuditEvent.action.ilike(_contains_like(action), escape="\\"))
    if outcome: query = query.filter(AuditEvent.outcome == outcome)
    if target: query = query.filter(AuditEvent.target.ilike(_contains_like(target), escape="\\"))
    events = query.order_by(AuditEvent.created_at.desc()).offset(offset).limit(limit).all()
    return {"events": [{"id": e.id, "actor": e.actor, "action": e.action, "target": e.target, "outcome": e.outcome, "at": _utc_iso(e.created_at)} for e in events]}


@app.post("/api/v1/admin/users")
def create_user(payload: CreateUser, request: Request, db: Session = Depends(get_db), admin: User = Depends(require_role("admin"))):
    if (
        get_settings().effective_workspace_type == WorkspaceType.COMPANY
        and payload.role == "employee"
        and payload.temporary_role is None
    ):
        raise HTTPException(403, "Standard employee accounts must be created from an invitation")
    if db.query(User).filter_by(username=payload.username).first(): raise HTTPException(409, "Username exists")
    if payload.temporary_role is not None:
        if get_settings().effective_workspace_type != WorkspaceType.COMPANY:
            raise HTTPException(403, "Temporary file-access accounts are available only in a Company workspace")
        if payload.expires_at is None or payload.expires_at <= utcnow_naive():
            raise HTTPException(422, "Temporary account expiry must be in the future")
    group_ids = set(payload.group_ids)
    if any(group_id < 1 for group_id in group_ids):
        raise HTTPException(422, "Group IDs must be positive")
    groups = db.query(Group).filter(Group.id.in_(group_ids)).all() if group_ids else []
    if len(groups) != len(group_ids):
        raise HTTPException(404, "One or more groups not found")
    if payload.email and db.query(User.id).filter(User.email == payload.email).first():
        raise HTTPException(409, "That email is already assigned to an account")
    user = User(
        username=payload.username,
        password_hash=hash_password(payload.password),
        email=payload.email,
        role=payload.role,
        groups=groups,
        temporary_role=payload.temporary_role,
        expires_at=payload.expires_at,
    )
    db.add(user)
    db.flush()
    for group in groups:
        initialize_group_read_state(db, user.id, group.id)
    db.commit()
    account_target = payload.username
    if payload.temporary_role:
        account_target += f" temporary_{payload.temporary_role} until {payload.expires_at.isoformat()}Z"
    else:
        account_target += f" role {payload.role}"
    audit(db, admin.username, "user_create", account_target, request_id=request.state.request_id)
    for group in groups:
        audit(db, admin.username, "group_member_add", f"{group.name}: {user.username}", request_id=request.state.request_id)
    return {
        "id": user.id,
        "username": user.username,
        "email": user.email,
        "role": user.role,
        "temporary_role": user.temporary_role,
        "expires_at": _utc_iso(user.expires_at),
    }


# The bundled React client is served only to the desktop shell, which sets a per-launch startup token.
# A backend started on its own (development, Company server, diagnostics) serves API routes only.
_frontend_dist = os.environ.get("CYBERSHADOW_FRONTEND_DIST", "")
_desktop_shell = bool(os.environ.get("CYBERSHADOW_DESKTOP_STARTUP_TOKEN", ""))
if get_settings().mode.value == "LOCAL" and _desktop_shell and _frontend_dist and os.path.isfile(os.path.join(_frontend_dist, "index.html")):
    app.mount("/", StaticFiles(directory=_frontend_dist, html=True), name="personal_desktop_frontend")

