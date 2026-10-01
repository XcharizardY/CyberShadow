"""Canonical document authorization: the single place that decides who may read what.

Rules (unchanged from the original predicate, now shared by HTTP, chat, search and MCP):
  1. Administrators may read everything (callers audit this bypass).
  2. Any matching DENY rule for the user or one of their groups wins.
  3. Otherwise any matching ALLOW rule grants access.
  4. Otherwise the document's role list decides.
"""
from collections.abc import Iterable

from sqlalchemy import and_, exists, func, literal, or_, select
from sqlalchemy.orm import Session

from ..models import Document, DocumentACL, Folder, FolderACL, User

_ACCESS_LEVEL = {"viewer": 1, "contributor": 2, "manager": 3}
_TEMPORARY_ROLE_LEVEL = {"viewer": "viewer", "intern": "viewer", "freelancer": "contributor", "manager": "manager"}


def role_allows(role: str, allowed_roles: str) -> bool:
    return role == "admin" or role in {r.strip() for r in allowed_roles.split(",")}


def _decide(user: User, allowed_roles: str, effects: set[str]) -> bool:
    if "deny" in effects:
        return False
    if "allow" in effects:
        return True
    return role_allows(user.role, allowed_roles)


def _principal_filter(user: User):
    clauses = [DocumentACL.user_id == user.id]
    group_ids = [group.id for group in user.groups]
    if group_ids:
        clauses.append(DocumentACL.group_id.in_(group_ids))
    return or_(*clauses)


def _folder_principal_filter(user: User):
    clauses = [FolderACL.user_id == user.id]
    group_ids = [group.id for group in user.groups]
    if group_ids:
        clauses.append(FolderACL.group_id.in_(group_ids))
    return or_(*clauses)


def _effective_folder_access(db: Session, user: User) -> dict[int, tuple[str | None, bool]]:
    """Resolve inherited folder access once: (highest allow level, denied anywhere in ancestry)."""
    folders = dict(db.query(Folder.id, Folder.parent_id).all())
    if not folders:
        return {}
    direct: dict[int, list[tuple[str, str]]] = {}
    for folder_id, level, effect in db.query(FolderACL.folder_id, FolderACL.access_level, FolderACL.effect).filter(_folder_principal_filter(user)):
        direct.setdefault(folder_id, []).append((level, effect))

    resolved: dict[int, tuple[str | None, bool]] = {}
    for folder_id in folders:
        levels: list[str] = []
        denied = False
        current: int | None = folder_id
        visited: set[int] = set()
        while current is not None:
            if current in visited or len(visited) >= 256:
                denied = True  # malformed/cyclic hierarchy fails closed
                break
            visited.add(current)
            for level, effect in direct.get(current, ()):
                if effect == "deny":
                    denied = True
                elif effect == "allow" and level in _ACCESS_LEVEL:
                    levels.append(level)
            current = folders.get(current)
        temporary_level = _TEMPORARY_ROLE_LEVEL.get(user.temporary_role or "")
        best = max(levels, key=_ACCESS_LEVEL.__getitem__) if levels and not denied else None
        # A temporary workspace tier only CAPS what folder ACLs grant (ADR-030). It never grants access by itself:
        # without an explicit allow rule the folder stays invisible, exactly as for any other account (deny by default).
        if best and temporary_level in _ACCESS_LEVEL:
            if _ACCESS_LEVEL[best] > _ACCESS_LEVEL[temporary_level]:
                best = temporary_level
        resolved[folder_id] = (best, denied)
    return resolved


def effective_folder_levels(db: Session, user: User) -> dict[int, str]:
    """Highest inherited permission for every readable folder."""
    if user.role == "admin":
        return {folder_id: "manager" for folder_id, _ in db.query(Folder.id, Folder.parent_id).all()}
    return {folder_id: level for folder_id, (level, denied) in _effective_folder_access(db, user).items() if level and not denied}


def effective_folder_level(db: Session, user: User, folder_id: int) -> str | None:
    """Highest inherited permission for a folder, or None when it is inaccessible."""
    return effective_folder_levels(db, user).get(folder_id)


def can_read_folder(db: Session, user: User, folder_id: int) -> bool:
    return effective_folder_level(db, user, folder_id) is not None


def can_write_folder(db: Session, user: User, folder_id: int) -> bool:
    return _ACCESS_LEVEL.get(effective_folder_level(db, user, folder_id) or "", 0) >= _ACCESS_LEVEL["contributor"]


def can_manage_folder(db: Session, user: User, folder_id: int) -> bool:
    return _ACCESS_LEVEL.get(effective_folder_level(db, user, folder_id) or "", 0) >= _ACCESS_LEVEL["manager"]


def can_read_document(db: Session, user: User, document: Document) -> bool:
    """Single-document check."""
    if user.role == "admin":
        return True
    effects = {effect for (effect,) in db.query(DocumentACL.effect).filter(DocumentACL.document_id == document.id, _principal_filter(user))}
    if document.folder_id is not None:
        folder_level, folder_denied = _effective_folder_access(db, user).get(document.folder_id, (None, False))
        if folder_denied or "deny" in effects:
            return False
        # A direct document allow is an explicit item-level share. Folder-managed documents never fall back
        # to broad legacy role defaults; otherwise new employees could inherit access to the whole library.
        return "allow" in effects or folder_level is not None
    return _decide(user, document.allowed_roles, effects)


def _document_effect_exists(user: User, effect: str):
    """Correlated EXISTS: one SQL predicate instead of an ACL query per document."""
    return exists(
        select(DocumentACL.id).where(
            DocumentACL.document_id == Document.id,
            DocumentACL.effect == effect,
            _principal_filter(user),
        )
    )


def _roles_include(user: User):
    """SQL equivalent of role_allows: comma-delimited membership after stripping spaces."""
    normalized = func.replace(Document.allowed_roles, " ", "")
    return func.instr(literal(",") + normalized + literal(","), f",{user.role},") > 0


def readable_document_predicate(db: Session, user: User):
    """SQL form of can_read_document, or None for an administrator (who may read everything).

    Folder inheritance is still resolved once in Python because it walks the hierarchy; the result is then
    applied as a folder-id set. Direct document ACLs stay correlated EXISTS subqueries, so listing and retrieving
    never materialize every document row just to decide what the caller may read.
    """
    if user.role == "admin":
        return None
    denied = _document_effect_exists(user, "deny")
    allowed = _document_effect_exists(user, "allow")
    folder_access = _effective_folder_access(db, user)
    readable_folders = [
        folder_id for folder_id, (level, denied_in_ancestry) in folder_access.items()
        if level and not denied_in_ancestry
    ]
    denied_folders = [folder_id for folder_id, (_, denied_in_ancestry) in folder_access.items() if denied_in_ancestry]
    folder_documents = and_(
        Document.folder_id.isnot(None),
        ~denied,
        or_(allowed, Document.folder_id.in_(readable_folders)),
    )
    if denied_folders:
        # A deny anywhere in the folder ancestry beats even a direct document allow (can_read_document rule).
        folder_documents = and_(folder_documents, Document.folder_id.notin_(denied_folders))
    unfiled_documents = and_(
        Document.folder_id.is_(None),
        ~denied,
        or_(allowed, _roles_include(user)),
    )
    return or_(folder_documents, unfiled_documents)


def readable_documents_query(db: Session, user: User):
    """Documents this user may read, filtered by the same rules as can_read_document."""
    query = db.query(Document)
    predicate = readable_document_predicate(db, user)
    return query if predicate is None else query.filter(predicate)


def readable_document_ids(db: Session, user: User, candidates: Iterable[int] | None = None) -> set[int]:
    """Bulk check pushed into SQL; must agree with can_read_document.

    Folder inheritance still costs two bounded metadata queries (folders and folder ACLs); candidates bounds the
    document query when only a few ids matter (for example, revision links on a page).
    """
    query = readable_documents_query(db, user).with_entities(Document.id)
    if candidates is not None:
        candidate_ids = set(candidates)
        if not candidate_ids:
            return set()
        query = query.filter(Document.id.in_(candidate_ids))
    return {doc_id for (doc_id,) in query.all()}
