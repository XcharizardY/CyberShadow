"""Validate uploaded file names and extract bounded, searchable document text."""

import csv
import hashlib
import io
import logging
import os
import subprocess
import sys
from pathlib import Path, PurePath
from zipfile import BadZipFile, ZipFile

from fastapi import HTTPException
from docx import Document as DocxDocument
from sqlalchemy import or_

from .config import get_settings
from .embeddings import EmbeddingProvider, embed_documents, identity_of
from .models import Chunk, Document, DocumentACL, Folder, Source, User
from .rag import chunk_text, serialize
from .services.audit import audit
from .services.authorization import can_read_document, can_write_folder
from .services.security_documents import SecurityDocumentError, normalize_security_kind

ALLOWED_EXTENSIONS = {".pdf", ".docx", ".txt", ".md", ".html", ".htm", ".csv"}
VALID_ROLES = {"employee", "manager", "admin"}
DEFAULT_NEW_DOCUMENT_ROLES = ["admin"]  # fail closed: widening access is an explicit act
PDF_WORKER_MODULE = "app.pdf_worker"
# The child only needs enough environment to start Python; in particular it must not inherit JWT, encryption or
# model-provider secrets from the API process.
PDF_WORKER_ENV_ALLOWLIST = ("PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "LANG", "LC_ALL", "LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH", "PYTHONHOME")
BACKEND_ROOT = Path(__file__).resolve().parent.parent
logger = logging.getLogger("cybershadow.ingestion")


def safe_filename(value: str) -> str:
    normalized = value.replace("\\", "/")
    if not normalized or "/" in normalized or normalized in {".", ".."} or ".." in normalized.split("/"):
        raise HTTPException(400, "Unsafe filename")
    name = PurePath(normalized).name
    if PurePath(name).suffix.lower() not in ALLOWED_EXTENSIONS:
        raise HTTPException(415, "Unsupported document type")
    return name


def check_docx_archive(raw: bytes, max_bytes: int, max_entries: int) -> None:
    """Refuse a DOCX whose zip central directory declares more data than we will decompress.

    The declared sizes are what `python-docx` would inflate; checking them before parsing turns a decompression bomb
    into a cheap 413 instead of unbounded memory use.
    """
    try:
        with ZipFile(io.BytesIO(raw)) as archive:
            entries = archive.infolist()
            if len(entries) > max_entries:
                raise HTTPException(413, "Document archive contains too many entries")
            if sum(entry.file_size for entry in entries) > max_bytes:
                raise HTTPException(413, "Document expands beyond the decompression limit")
    except BadZipFile as exc:
        raise HTTPException(422, "Document could not be parsed") from exc


def _bounded_text(text: str, limit: int) -> str:
    if len(text) > limit:
        raise HTTPException(413, "Document text exceeds the extraction limit")
    return text


def _pdf_worker_environment() -> dict[str, str]:
    env = {name: os.environ[name] for name in PDF_WORKER_ENV_ALLOWLIST if name in os.environ}
    # `-m app.pdf_worker` must resolve whether the API was started from the repository root or from /app.
    env["PYTHONPATH"] = str(BACKEND_ROOT)
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def _extract_pdf_isolated(raw: bytes) -> str:
    """Parse a PDF in a bounded child process, never in the API process.

    The child enforces page, text and (on POSIX) address-space limits; the parent adds a wall-clock timeout so a
    crafted file cannot pin a worker. Only fixed messages cross the process boundary, so parser output cannot leak
    document content into the API response or logs.
    """
    settings = get_settings()
    command = [
        sys.executable,
        "-m", PDF_WORKER_MODULE,
        str(settings.max_pdf_pages),
        str(settings.max_extracted_chars),
        str(settings.pdf_parse_memory_mb),
    ]
    try:
        completed = subprocess.run(
            command,
            input=raw,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=settings.pdf_parse_timeout_seconds,
            env=_pdf_worker_environment(),
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        logger.warning("PDF parser subprocess exceeded its %.0f-second timeout", settings.pdf_parse_timeout_seconds)
        raise HTTPException(422, "Document could not be parsed") from exc
    except OSError as exc:
        logger.error("PDF parser subprocess could not start: %s", exc)
        raise HTTPException(500, "PDF parsing is unavailable") from exc
    if completed.returncode == 0:
        text = completed.stdout.decode("utf-8", errors="replace")
        # The child enforces the limit; this is defence in depth against a worker regression.
        if len(text) > settings.max_extracted_chars + settings.max_pdf_pages:
            raise HTTPException(413, "Document text exceeds the extraction limit")
        return text
    if completed.returncode == 2:
        raise HTTPException(413, f"PDF has more than {settings.max_pdf_pages} pages")
    if completed.returncode == 3:
        raise HTTPException(413, "Document text exceeds the extraction limit")
    detail = completed.stderr.decode("utf-8", errors="replace").strip()
    logger.warning("PDF parser subprocess failed (exit %s): %s", completed.returncode, detail[:500])
    raise HTTPException(422, "Document could not be parsed")


def extract_text(filename: str, raw: bytes) -> str:
    ext = PurePath(filename).suffix.lower()
    settings = get_settings()
    try:
        if ext == ".pdf":
            return _extract_pdf_isolated(raw)
        if ext == ".docx":
            check_docx_archive(raw, settings.max_docx_uncompressed_bytes, settings.max_archive_entries)
            return _bounded_text("\n".join(p.text for p in DocxDocument(io.BytesIO(raw)).paragraphs), settings.max_extracted_chars)
        if ext == ".csv":
            rows = [" | ".join(row) for row in csv.reader(io.StringIO(raw.decode("utf-8-sig")))]
            return _bounded_text("\n".join(rows), settings.max_extracted_chars)
        return _bounded_text(raw.decode("utf-8", errors="replace"), settings.max_extracted_chars)
    except HTTPException:
        raise  # this is already a deliberate, specific refusal
    except Exception as exc:
        raise HTTPException(422, "Document could not be parsed") from exc


def _check_write_permission(db, actor: User | None, existing: list[Document], roles: list[str] | None) -> None:
    """A non-admin may only replace documents they can read, and may not change who can read them.

    actor=None is a trusted system call (seeding, benchmarks); HTTP uploads always pass the acting user.
    """
    if actor is None or actor.role == "admin":
        return
    for prior in existing:
        if not can_read_document(db, actor, prior):
            raise HTTPException(403, "A document with this name already exists in this source and you may not replace it")
    if existing and roles is not None:
        current = {role.strip() for role in existing[0].allowed_roles.split(",")}
        if set(roles) != current:
            raise HTTPException(403, "Only administrators can change who may read an existing document")


def _revision_root_id(document: Document) -> int:
    return document.revision_root_id or document.id


def _revision_family(db, document: Document) -> list[Document]:
    """Every member of a revision chain, including the root even when it predates this migration."""
    root = _revision_root_id(document)
    return (
        db.query(Document)
        .filter(or_(Document.id == root, Document.revision_root_id == root))
        .order_by(Document.created_at, Document.id)
        .all()
    )


def _latest(documents: list[Document]) -> Document | None:
    return max(documents, key=lambda document: document.id) if documents else None


def _supersede_current_members(db, documents: list[Document], *, keep_id: int | None = None) -> list[Document]:
    """Mark every current member of the supplied set superseded, except the revision being kept."""
    changed = []
    seen: set[int] = set()
    for document in documents:
        if document.id in seen:
            continue
        seen.add(document.id)
        if document.lifecycle == "current" and document.id != keep_id:
            document.lifecycle = "superseded"
            changed.append(document)
    return changed


def index_upload(
    db,
    filename: str,
    content_type: str,
    raw: bytes,
    source_name: str,
    roles: list[str] | None,
    provider: EmbeddingProvider,
    actor: User | None = None,
    folder_id: int | None = None,
    supersedes_id: int | None = None,
    security_kind: str | None = None,
) -> tuple[Document, bool]:
    """Index one document. Returns (document, newly_indexed).

    roles=None inherits the replaced revision's roles, or admin-only for a brand-new document.
    security_kind=None inherits the replaced revision's scope, or leaves a brand-new document general.
    Everything that can fail (parsing, embedding) happens before the database is modified, and the
    swap of old revision for new is a single transaction, so a failure never leaves partial state.
    A replacement links to the prior revision and keeps it as superseded instead of deleting it.
    """
    try:
        requested_security_kind = normalize_security_kind(security_kind) if security_kind is not None else None
    except SecurityDocumentError as exc:
        raise HTTPException(422, str(exc)) from exc
    filename = safe_filename(filename)
    text = extract_text(filename, raw).strip()
    if not text:
        raise HTTPException(422, "No extractable text in document")
    digest = hashlib.sha256(raw).hexdigest()
    target = db.get(Document, supersedes_id) if supersedes_id is not None else None
    if supersedes_id is not None and target is None:
        raise HTTPException(404, "Document to replace not found")
    if target is not None:
        target_source = db.get(Source, target.source_id)
        if target_source is None or target_source.name != source_name:
            raise HTTPException(422, "A replacement must stay in the same source as the document it replaces")
        if target.folder_id != folder_id:
            raise HTTPException(422, "A replacement must stay in the same folder as the document it replaces")
        if target.lifecycle != "current":
            raise HTTPException(409, "Only the current revision can be replaced")
    if folder_id is not None:
        if not get_settings().storage_encryption_enabled or not get_settings().sqlite_encryption_enabled:
            raise HTTPException(503, "The company library requires content and whole-database encryption to be enabled")
        if db.get(Folder, folder_id) is None:
            raise HTTPException(404, "Folder not found")
        if actor is not None and not can_write_folder(db, actor, folder_id):
            raise HTTPException(403, "Contributor access to the folder is required")
    source = db.query(Source).filter_by(name=source_name).one_or_none()
    priors = db.query(Document).filter_by(source_id=source.id, filename=filename).all() if source else []
    if target is not None and target not in priors and priors:
        raise HTTPException(409, "A document with this filename already exists in this source; omit supersedes_document_id to revise it")
    current_priors = [prior for prior in priors if prior.lifecycle == "current"]
    base = target or _latest(current_priors) or _latest(priors)
    if requested_security_kind is not None and base is not None and base.security_kind and requested_security_kind != base.security_kind:
        raise HTTPException(422, "A replacement must keep the security kind of the document it replaces")
    family = _revision_family(db, base) if base else []
    family_current = [member for member in family if member.lifecycle == "current"]
    # Check only the revisions that will be retired (plus the selected target); old history may be
    # unreadable without that blocking a legitimate replacement of the current document.
    check: list[Document] = []
    for document in ([base] if base else []) + family_current + current_priors:
        if document is not None and all(document.id != seen.id for seen in check):
            check.append(document)
    _check_write_permission(db, actor, check, roles)
    requested = ",".join(sorted(set(roles))) if roles is not None else None
    existing = next((prior for prior in priors if prior.content_hash == digest), None)
    if existing:
        changed = False
        restored = False
        previous_kind = existing.security_kind
        retired: list[Document] = []
        if existing.lifecycle == "superseded":
            if actor is not None and actor.role != "admin":
                raise HTTPException(409, "Only an administrator can restore a superseded revision")
            # A restore makes this revision authoritative and retires every current sibling.
            retired = _supersede_current_members(
                db, family + priors + _revision_family(db, existing), keep_id=existing.id
            )
            existing.lifecycle = "current"
            changed = restored = True
        if folder_id is not None and existing.folder_id != folder_id:
            if actor is not None and existing.folder_id is not None and not can_write_folder(db, actor, existing.folder_id):
                raise HTTPException(403, "Contributor access to the current folder is required to move this document")
            existing.folder_id = folder_id
            changed = True
        if requested is not None and requested != existing.allowed_roles:
            existing.allowed_roles = requested  # identical bytes, changed permissions: apply them
            changed = True
        if requested_security_kind is not None and requested_security_kind != previous_kind:
            existing.security_kind = requested_security_kind  # identical bytes, corrected classification: apply it
            changed = True
        if changed:
            db.commit()
            if actor is not None:
                for sibling in retired:
                    audit(db, actor.username, "document_lifecycle_auto", f"{sibling.id}:{sibling.filename}:superseded")
                if restored:
                    audit(db, actor.username, "document_restore", str(existing.id))
                if requested_security_kind is not None and requested_security_kind != previous_kind:
                    audit(db, actor.username, "document_security_kind", f"{existing.id}:{existing.security_kind}")
        return existing, False
    sections = chunk_text(text)
    vectors = embed_documents(provider, sections)
    if len(vectors) != len(sections) or len({len(vector) for vector in vectors}) != 1:
        raise HTTPException(502, "Embedding provider returned inconsistent vector dimensions")
    # A replacement inherits from the current revision it replaces; a same-name upload picks the latest current prior.
    inherit = base
    final_roles = requested if requested is not None else (inherit.allowed_roles if inherit else ",".join(DEFAULT_NEW_DOCUMENT_ROLES))
    final_folder_id = folder_id if folder_id is not None else (inherit.folder_id if inherit else None)
    final_security_kind = (
        requested_security_kind if requested_security_kind is not None
        else ((inherit.security_kind if inherit else "") or "")
    )
    if final_folder_id is not None and folder_id is None and actor is not None and not can_write_folder(db, actor, final_folder_id):
        raise HTTPException(403, "Contributor access to the current folder is required to replace this document")
    inherited_acls = [(acl.user_id, acl.group_id, acl.effect) for acl in (inherit.acls if inherit else [])]
    retired: list[Document] = []
    try:
        if not source:
            source = Source(name=source_name)
            db.add(source); db.flush()
        retired = _supersede_current_members(db, family + priors)
        db.flush()
        document = Document(
            source_id=source.id,
            folder_id=final_folder_id,
            filename=filename,
            content_type=content_type or "application/octet-stream",
            content_hash=digest,
            text_encrypted="",
            allowed_roles=final_roles,
            supersedes_id=base.id if base else None,
            revision_root_id=_revision_root_id(base) if base else None,
            security_kind=final_security_kind,
        )
        db.add(document); db.flush()
        # Row-bound ciphertext needs the assigned id; the empty placeholder above is never committed.
        document.text = text
        for user_id, group_id, effect in inherited_acls:  # replacing content must not silently drop deny rules
            db.add(DocumentACL(document_id=document.id, user_id=user_id, group_id=group_id, effect=effect))
        for ordinal, (section, vector) in enumerate(zip(sections, vectors)):
            db.add(Chunk(document_id=document.id, ordinal=ordinal, text=section, embedding=serialize(vector), embedding_model=identity_of(provider)))
        db.commit()
    except Exception:
        db.rollback()
        raise
    db.refresh(document)
    if actor is not None:
        for sibling in retired:
            audit(db, actor.username, "document_lifecycle_auto", f"{sibling.id}:{sibling.filename}:superseded")
        if base is not None:
            audit(db, actor.username, "document_replace", f"{base.id}->{document.id}")
        if requested_security_kind is not None:
            audit(db, actor.username, "document_security_kind", f"{document.id}:{final_security_kind}")
    return document, True


def reindex_documents(db, provider: EmbeddingProvider, *, force: bool = False) -> dict:
    """Re-embed every document's stored text with `provider`, replacing only that document's chunks.

    Needed after changing the embedding model or task prefixes: vectors from different identities are not comparable, and
    retrieval refuses to mix them. Each document is its own transaction and its replacement vectors are computed before
    anything is deleted, so a failure leaves that document's old index (and every other document) untouched. IDs, access
    rules, deny rules and lifecycle are never modified. Documents whose chunks already match the provider are skipped
    unless `force`. While a run is in progress, retrieval returns the usual 409 for any not-yet-converted document.
    """
    target = identity_of(provider)
    summary: dict = {"embedding_identity": target, "documents": 0, "reindexed": 0, "skipped": 0, "failed": []}
    for document in db.query(Document).order_by(Document.id).all():
        name = document.filename
        summary["documents"] += 1
        if not force and document.chunks and all(chunk.embedding_model == target for chunk in document.chunks):
            summary["skipped"] += 1
            continue
        try:
            sections = chunk_text(document.text)
            vectors = embed_documents(provider, sections)
            if len(vectors) != len(sections) or len({len(vector) for vector in vectors}) != 1:
                raise ValueError("Embedding provider returned inconsistent vector dimensions")
            document.chunks.clear()
            db.flush()
            for ordinal, (section, vector) in enumerate(zip(sections, vectors)):
                document.chunks.append(Chunk(document_id=document.id, ordinal=ordinal, text=section, embedding=serialize(vector), embedding_model=target))
            db.commit()
            summary["reindexed"] += 1
        except Exception as exc:
            db.rollback()
            summary["failed"].append({"filename": name, "error": str(exc)[:200]})
    return summary
