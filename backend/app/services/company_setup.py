"""Read-only Company setup progress derived from the workspace's current access state."""

from sqlalchemy.orm import Session, selectinload

from ..models import Document, Folder, User, UserGroup
from .accounts import active_user_predicate
from .authorization import effective_folder_levels, readable_documents_query


def company_setup_progress(db: Session, *, storage_encryption_enabled: bool, sqlite_encryption_enabled: bool) -> dict[str, bool]:
    """Return minimal setup flags without exposing account, folder, or document details."""
    employees = (
        db.query(User)
        .join(UserGroup, UserGroup.user_id == User.id)
        .filter(User.role == "employee", active_user_predicate())
        .options(selectinload(User.groups))
        .distinct()
        .all()
    )
    shared_folder = False
    readable_file = False
    if employees and db.query(Folder.id).first():
        for employee in employees:
            folder_levels = effective_folder_levels(db, employee)
            if folder_levels:
                shared_folder = True
                readable_file = readable_documents_query(db, employee).filter(
                    Document.status == "indexed",
                    Document.lifecycle == "current",
                    Document.folder_id.in_(folder_levels.keys()),
                ).first() is not None
                if readable_file:
                    break

    return {
        "secure_storage": storage_encryption_enabled and sqlite_encryption_enabled,
        "employee_in_group": bool(employees),
        "shared_folder": shared_folder,
        "readable_file": readable_file,
    }
