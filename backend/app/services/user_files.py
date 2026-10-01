"""Files the assistant created for a user after they approved them. Text lives in the database, never on disk.

Every query is scoped to the owner, so one user can never list, read or delete another user's files.
"""
from __future__ import annotations

import threading

from sqlalchemy.orm import Session

from ..models import User, UserFile
from .tools import ToolError

MAX_FILES_PER_USER = 200
_file_write_lock = threading.RLock()


def save_file(db: Session, user: User, filename: str, content: str) -> UserFile:
    """Create a file. A name that already exists is refused rather than overwritten, which also makes a replayed approval harmless."""
    # This app uses process-local workers; serialize the check-and-insert sequence so parallel approvals cannot
    # create duplicate names or exceed the per-user cap within one process.
    with _file_write_lock:
        if db.query(UserFile).filter_by(user_id=user.id, filename=filename).first():
            raise ToolError(f"You already have a file called {filename}. Ask for a different name.")
        if db.query(UserFile).filter_by(user_id=user.id).count() >= MAX_FILES_PER_USER:
            raise ToolError(f"You have reached the limit of {MAX_FILES_PER_USER} files. Delete some first.")
        row = UserFile(user_id=user.id, filename=filename, content_encrypted="", size_bytes=len(content.encode("utf-8")))
        db.add(row)
        db.flush()
        # Row-bound ciphertext needs the assigned id; the empty placeholder above is never committed.
        row.content = content
        db.commit()
        db.refresh(row)
        return row


def list_files(db: Session, user: User) -> list[UserFile]:
    return db.query(UserFile).filter_by(user_id=user.id).order_by(UserFile.created_at.desc(), UserFile.id.desc()).all()


def get_file(db: Session, user: User, file_id: int) -> UserFile | None:
    return db.query(UserFile).filter_by(id=file_id, user_id=user.id).first()


def delete_file(db: Session, user: User, file_id: int) -> bool:
    row = get_file(db, user, file_id)
    if row is None:
        return False
    db.delete(row)
    db.commit()
    return True


def describe(row: UserFile) -> dict:
    return {"id": row.id, "filename": row.filename, "size_bytes": row.size_bytes, "created_at": row.created_at.isoformat() if row.created_at else None}
