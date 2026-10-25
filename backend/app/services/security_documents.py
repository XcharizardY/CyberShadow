"""Security narrative document scope (SA1-5, implementation plan sections 7 and 13).

Advisories, playbooks and runbooks are ordinary documents: they use the same upload, chunking, encryption,
revision and ACL path as every other document. This module owns only the classification that marks a
document as security narrative evidence and the link from an advisory record to the document carrying its
text. Authorization is never decided here; retrieval still computes the caller's readable document set
first and classification never widens access.

An empty kind means "general document" and is excluded from security-only retrieval. The upload path and
the service both validate kinds, so a typo cannot silently create a document that security retrieval will
never see.
"""
from __future__ import annotations

from collections.abc import Iterable

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import Document, SecurityAdvisory

SECURITY_DOCUMENT_KINDS = ("advisory", "playbook", "runbook")
_SECURITY_DOCUMENT_KIND_SET = frozenset(SECURITY_DOCUMENT_KINDS)


class SecurityDocumentError(ValueError):
    """An unknown kind or an incompatible document link; interfaces map this to a 422 response."""

    def __init__(self, message: str, *, status_code: int = 422) -> None:
        super().__init__(message)
        self.status_code = status_code


def normalize_security_kind(value: str | None) -> str:
    """Canonical scope value, or '' for a general document. Unknown values fail closed."""
    kind = (value or "").strip().lower()
    if not kind:
        return ""
    if kind not in _SECURITY_DOCUMENT_KIND_SET:
        raise SecurityDocumentError(
            "security_kind must be one of: " + ", ".join(SECURITY_DOCUMENT_KINDS)
        )
    return kind


def normalize_security_kinds(values: Iterable[str] | None) -> tuple[str, ...] | None:
    """Canonical kind filter for retrieval. None means "no kind filter"; an empty/invalid list is an error."""
    if values is None:
        return None
    if isinstance(values, str):
        values = (values,)
    kinds = tuple(dict.fromkeys(normalize_security_kind(value) for value in values))
    if not kinds or any(not kind for kind in kinds):
        raise SecurityDocumentError(
            "security_kinds must contain at least one of: " + ", ".join(SECURITY_DOCUMENT_KINDS)
        )
    return kinds


def link_advisory_document(db: Session, advisory: SecurityAdvisory, document: Document) -> SecurityAdvisory:
    """Point an advisory record at the classified document that carries its narrative text.

    The caller authorizes the document and owns the transaction; this helper enforces the data invariants:
    the document is advisory-scoped, current, and not already linked to a different advisory record.
    """
    if normalize_security_kind(document.security_kind) != "advisory":
        raise SecurityDocumentError("Only a document scoped as 'advisory' can be linked to an advisory record")
    if document.lifecycle != "current":
        raise SecurityDocumentError("Only the current revision of a document can be linked to an advisory record")
    other = db.scalar(
        select(SecurityAdvisory.id)
        .where(SecurityAdvisory.document_id == document.id, SecurityAdvisory.id != advisory.id)
        .limit(1)
    )
    if other is not None:
        raise SecurityDocumentError("This document is already linked to another advisory record", status_code=409)
    advisory.document_id = document.id
    db.flush()
    return advisory


def unlink_advisory_document(db: Session, advisory: SecurityAdvisory) -> None:
    """Remove the narrative link without touching the document or its revision history."""
    advisory.document_id = None
    db.flush()
