"""Approval workflow for temporary-account changes to shared files."""
from sqlalchemy.orm import Session

from ..models import Document, DocumentChangeRequest, User
from .accounts import utc_iso
from .authorization import can_read_document, can_read_folder


def can_review_change(db: Session, user: User, change: DocumentChangeRequest) -> bool:
    """A permanent account may review only while it can read the target file or destination folder."""
    if user.temporary_role is not None or user.id == change.requested_by_id or change.status != "pending":
        return False
    if change.document_id is not None:
        target = db.get(Document, change.document_id)
        return target is not None and can_read_document(db, user, target)
    return can_read_folder(db, user, change.folder_id)


def visible_change(db: Session, user: User, change: DocumentChangeRequest) -> bool:
    return change.requested_by_id == user.id or can_review_change(db, user, change)


def change_json(db: Session, user: User, change: DocumentChangeRequest) -> dict:
    requester = db.get(User, change.requested_by_id)
    return {
        "id": change.id,
        "filename": change.filename,
        "document_id": change.document_id,
        "folder_id": change.folder_id,
        "status": change.status,
        "requested_by": requester.username if requester else "Removed account",
        "created_at": utc_iso(change.created_at),
        "reviewed_at": utc_iso(change.reviewed_at),
        "can_review": can_review_change(db, user, change),
    }
