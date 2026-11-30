"""Encrypted group chat tied to the app's existing company groups and document ACLs."""
from datetime import datetime, timezone
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import and_, case, func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .config import get_settings
from .db import get_db
from .models import ChatMessage, DirectChat, DirectChatMessage, DirectChatReadState, Document, Group, GroupChat, GroupChatReadState, User, UserGroup
from .security import current_user
from .services.audit import audit
from .services.accounts import active_user_predicate, is_user_active
from .services.authorization import can_read_document, readable_document_ids

router = APIRouter(prefix="/api/v1/chats", tags=["chat"])


class MessageCreate(BaseModel):
    body: str = Field(default="", max_length=4000)
    document_id: int | None = None

    @field_validator("body")
    @classmethod
    def normalize_body(cls, value: str) -> str:
        return value.strip()


class MessageUpdate(BaseModel):
    body: str = Field(max_length=4000)

    @field_validator("body")
    @classmethod
    def normalize_body(cls, value: str) -> str:
        return value.strip()


class DirectChatCreate(BaseModel):
    user_id: int = Field(ge=1)


class ReadThrough(BaseModel):
    through_message_id: int = Field(ge=1)


def _require_encryption() -> None:
    settings = get_settings()
    if not settings.storage_encryption_enabled or not settings.sqlite_encryption_enabled:
        raise HTTPException(503, "Enable content and database encryption before using company chat")


def _member_chat(db: Session, chat_id: int, user: User) -> tuple[GroupChat, Group]:
    row = (
        db.query(GroupChat, Group)
        .join(Group, Group.id == GroupChat.group_id)
        .join(UserGroup, UserGroup.group_id == Group.id)
        .filter(GroupChat.id == chat_id, UserGroup.user_id == user.id)
        .one_or_none()
    )
    if row is None:
        raise HTTPException(404, "Chat not found")
    return row


def _message_json(message, visible_documents: dict[int, Document], user: User | None = None) -> dict:
    document = visible_documents.get(message.document_id) if message.document_id is not None else None
    created_at = message.created_at
    if created_at.tzinfo is None:
        created_at = created_at.replace(tzinfo=timezone.utc)
    return {
        "id": message.id,
        "sender": message.sender_username,
        "body": message.body,
        "sent_at": created_at.isoformat(),
        "document": {"id": document.id, "filename": document.filename} if document else None,
        "edited_at": _utc_iso(message.edited_at),
        "deleted": message.deleted_at is not None,
        "is_own": user is not None and message.sender_id == user.id,
    }


def _utc_iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    return (value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value).isoformat()


def _visible_documents(db: Session, user: User, messages) -> dict[int, Document]:
    document_ids = {message.document_id for message in messages if message.document_id is not None}
    visible_ids = readable_document_ids(db, user) & document_ids
    return {
        document.id: document
        for document in db.query(Document).filter(Document.id.in_(visible_ids)).all()
    } if visible_ids else {}


def _shared_contacts(db: Session, user: User) -> list[User]:
    shared_group_ids = select(UserGroup.group_id).where(UserGroup.user_id == user.id)
    return (
        db.query(User)
        .join(UserGroup, UserGroup.user_id == User.id)
        .filter(UserGroup.group_id.in_(shared_group_ids), User.id != user.id, active_user_predicate())
        .distinct()
        .order_by(User.username, User.id)
        .all()
    )


def _still_share_group(db: Session, first_user_id: int, second_user_id: int) -> bool:
    first_groups = select(UserGroup.group_id).where(UserGroup.user_id == first_user_id)
    return db.query(UserGroup.group_id).filter(
        UserGroup.user_id == second_user_id,
        UserGroup.group_id.in_(first_groups),
    ).first() is not None


def _member_direct_chat(db: Session, chat_id: int, user: User) -> DirectChat:
    chat = (
        db.query(DirectChat)
        .filter(
            DirectChat.id == chat_id,
            or_(DirectChat.low_user_id == user.id, DirectChat.high_user_id == user.id),
        )
        .one_or_none()
    )
    if chat is None:
        raise HTTPException(404, "Chat not found")
    other_id = chat.high_user_id if chat.low_user_id == user.id else chat.low_user_id
    other = db.get(User, other_id)
    if not is_user_active(other) or not _still_share_group(db, user.id, other.id):
        raise HTTPException(404, "Chat not found")
    return chat


def _list_history(db: Session, model, chat_id: int, user: User, before: int | None, limit: int):
    query = db.query(model).filter(model.chat_id == chat_id)
    if before is not None:
        query = query.filter(model.id < before)
    page = query.order_by(model.id.desc()).limit(limit + 1).all()
    has_more = len(page) > limit
    messages = page[:limit]
    messages.reverse()
    documents = _visible_documents(db, user, messages)
    return {"messages": [_message_json(message, documents, user) for message in messages], "has_more": has_more}


def _change_message(db: Session, model, chat_id: int, message_id: int, user: User, body: str | None,
                    request_id: str, direct: bool = False):
    message = db.query(model).filter_by(id=message_id, chat_id=chat_id, sender_id=user.id, deleted_at=None).one_or_none()
    if message is None:
        raise HTTPException(404, "Message not found")
    if body is not None and not body and message.document_id is None:
        raise HTTPException(422, "A message must contain text or an attachment")

    # Use the existing row-bound encryption property, then compare the old ciphertext in
    # the UPDATE predicate so concurrent edit/delete requests cannot revive stale content.
    old_ciphertext = message.body_encrypted
    encrypted = model(id=message.id, chat_id=chat_id, sender_id=user.id,
                      sender_username=message.sender_username, body_encrypted="")
    encrypted.body = body if body is not None else ""
    values = {model.body_encrypted: encrypted.body_encrypted}
    if body is None:
        values.update({model.document_id: None, model.deleted_at: datetime.now(timezone.utc).replace(tzinfo=None)})
        action = "delete"
    else:
        values[model.edited_at] = datetime.now(timezone.utc).replace(tzinfo=None)
        action = "edit"
    changed = db.query(model).filter(
        model.id == message_id,
        model.chat_id == chat_id,
        model.sender_id == user.id,
        model.deleted_at.is_(None),
        model.body_encrypted == old_ciphertext,
    ).update(values, synchronize_session=False)
    if changed != 1:
        db.rollback()
        raise HTTPException(404, "Message not found")
    prefix = "direct_chat_message" if direct else "chat_message"
    audit(db, user.username, f"{prefix}_{action}", f"chat {chat_id} message {message_id}", request_id=request_id)
    db.commit()
    updated = db.query(model).filter_by(id=message_id, chat_id=chat_id).one()
    db.refresh(updated)
    documents = _visible_documents(db, user, [updated]) if updated.deleted_at is None else {}
    return _message_json(updated, documents, user)


def _unread_counts(db: Session, message_model, state_model, chat_ids: list[int], user: User) -> dict[int, int]:
    if not chat_ids:
        return {}
    rows = db.query(message_model.chat_id, func.count(message_model.id)).outerjoin(
        state_model, and_(state_model.chat_id == message_model.chat_id, state_model.user_id == user.id)
    ).filter(
        message_model.chat_id.in_(chat_ids),
        message_model.id > func.coalesce(state_model.last_read_message_id, 0),
        or_(message_model.sender_id.is_(None), message_model.sender_id != user.id),
    ).group_by(message_model.chat_id).all()
    return {chat_id: count for chat_id, count in rows}


def _notification_metadata(db: Session, message_model, state_model, chat_ids: list[int], user: User):
    """Return cursor and newest unread sender metadata without message content."""
    if not chat_ids:
        return {}, {}
    last_rows = db.query(message_model.chat_id, func.max(message_model.id)).filter(
        message_model.chat_id.in_(chat_ids)
    ).group_by(message_model.chat_id).all()
    latest_ids = {chat_id: message_id for chat_id, message_id in last_rows}
    latest_unread_id = db.query(message_model.chat_id.label("chat_id"), func.max(message_model.id).label("message_id")).outerjoin(
        state_model, and_(state_model.chat_id == message_model.chat_id, state_model.user_id == user.id)
    ).filter(
        message_model.chat_id.in_(chat_ids),
        message_model.id > func.coalesce(state_model.last_read_message_id, 0),
        or_(message_model.sender_id.is_(None), message_model.sender_id != user.id),
        message_model.deleted_at.is_(None),
    ).group_by(message_model.chat_id).subquery()
    latest_unread = db.query(message_model).join(
        latest_unread_id, and_(latest_unread_id.c.chat_id == message_model.chat_id,
                               latest_unread_id.c.message_id == message_model.id)
    ).all()
    by_chat = {}
    for message in latest_unread:
        by_chat.setdefault(message.chat_id, (message.id, message.sender_username))
    return latest_ids, by_chat


def _mark_read(db: Session, message_model, state_model, chat_id: int, user: User, through_id: int) -> dict:
    message = db.query(message_model.id).filter(
        message_model.id == through_id, message_model.chat_id == chat_id
    ).first()
    if message is None:
        raise HTTPException(404, "Message not found")
    cursor = state_model.last_read_message_id
    updated = db.query(state_model).filter_by(user_id=user.id, chat_id=chat_id).update(
        {cursor: case((cursor < through_id, through_id), else_=cursor)}, synchronize_session=False
    )
    if not updated:
        db.add(state_model(user_id=user.id, chat_id=chat_id, last_read_message_id=through_id))
        try:
            db.commit()
        except IntegrityError:  # Another device inserted the initial cursor concurrently; advance it atomically.
            db.rollback()
            db.query(state_model).filter_by(user_id=user.id, chat_id=chat_id).update(
                {cursor: case((cursor < through_id, through_id), else_=cursor)}, synchronize_session=False
            )
            db.commit()
        state = db.get(state_model, (user.id, chat_id))
    else:
        db.commit()
        state = db.get(state_model, (user.id, chat_id))
    return {"last_read_message_id": state.last_read_message_id}


@router.get("")
def list_chats(db: Session = Depends(get_db), user: User = Depends(current_user)):
    _require_encryption()
    rows = (
        db.query(GroupChat, Group)
        .join(Group, Group.id == GroupChat.group_id)
        .join(UserGroup, UserGroup.group_id == Group.id)
        .filter(UserGroup.user_id == user.id)
        .order_by(Group.name, Group.id)
        .all()
    )
    group_counts = _unread_counts(db, ChatMessage, GroupChatReadState, [chat.id for chat, _ in rows], user)
    group_last, group_latest_unread = _notification_metadata(db, ChatMessage, GroupChatReadState, [chat.id for chat, _ in rows], user)
    rooms = [{"id": chat.id, "kind": "group", "name": group.name,
              "unread_count": group_counts.get(chat.id, 0),
              "last_message_id": group_last.get(chat.id, 0),
              "latest_unread_message_id": group_latest_unread.get(chat.id, (None, None))[0],
              "latest_unread_sender": group_latest_unread.get(chat.id, (None, None))[1]} for chat, group in rows]
    direct_rooms = []
    for chat in db.query(DirectChat).filter(or_(DirectChat.low_user_id == user.id, DirectChat.high_user_id == user.id)).all():
        other_id = chat.high_user_id if chat.low_user_id == user.id else chat.low_user_id
        other = db.get(User, other_id)
        if is_user_active(other) and _still_share_group(db, user.id, other.id):
            direct_rooms.append((chat, other))
    direct_counts = _unread_counts(db, DirectChatMessage, DirectChatReadState, [chat.id for chat, _ in direct_rooms], user)
    direct_last, direct_latest_unread = _notification_metadata(db, DirectChatMessage, DirectChatReadState, [chat.id for chat, _ in direct_rooms], user)
    rooms.extend({"id": chat.id, "kind": "direct", "name": other.username,
                  "unread_count": direct_counts.get(chat.id, 0),
                  "last_message_id": direct_last.get(chat.id, 0),
                  "latest_unread_message_id": direct_latest_unread.get(chat.id, (None, None))[0],
                  "latest_unread_sender": direct_latest_unread.get(chat.id, (None, None))[1]} for chat, other in direct_rooms)
    rooms.sort(key=lambda room: (room["name"].casefold(), room["kind"], room["id"]))
    return {"chats": rooms}


@router.get("/unread")
def unread_total(db: Session = Depends(get_db), user: User = Depends(current_user)):
    _require_encryption()
    rooms = list_chats(db, user)
    return {"unread_count": sum(room["unread_count"] for room in rooms["chats"]), "chats": rooms["chats"]}


@router.post("/{chat_id}/read")
def mark_group_read(chat_id: int, payload: ReadThrough, db: Session = Depends(get_db), user: User = Depends(current_user)):
    _require_encryption()
    _member_chat(db, chat_id, user)
    return _mark_read(db, ChatMessage, GroupChatReadState, chat_id, user, payload.through_message_id)


@router.post("/direct/{chat_id}/read")
def mark_direct_read(chat_id: int, payload: ReadThrough, db: Session = Depends(get_db), user: User = Depends(current_user)):
    _require_encryption()
    _member_direct_chat(db, chat_id, user)
    return _mark_read(db, DirectChatMessage, DirectChatReadState, chat_id, user, payload.through_message_id)


@router.get("/people")
def list_chat_people(db: Session = Depends(get_db), user: User = Depends(current_user)):
    _require_encryption()
    return {"people": [{"id": person.id, "username": person.username} for person in _shared_contacts(db, user)]}


@router.post("/direct")
def create_direct_chat(
    payload: DirectChatCreate,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
):
    _require_encryption()
    if payload.user_id == user.id:
        raise HTTPException(422, "You cannot start a direct chat with yourself")
    recipient = next((person for person in _shared_contacts(db, user) if person.id == payload.user_id), None)
    if recipient is None:
        raise HTTPException(404, "Coworker not found")

    low_id, high_id = sorted((user.id, recipient.id))
    chat = db.query(DirectChat).filter_by(low_user_id=low_id, high_user_id=high_id).one_or_none()
    if chat is None:
        chat = DirectChat(low_user_id=low_id, high_user_id=high_id)
        db.add(chat)
        try:
            db.flush()
            audit(db, user.username, "direct_chat_create", f"users {low_id},{high_id}", request_id=request.state.request_id)
            db.commit()
            db.refresh(chat)
        except IntegrityError:  # simultaneous starts converge on the one unique pair row
            db.rollback()
            chat = db.query(DirectChat).filter_by(low_user_id=low_id, high_user_id=high_id).one_or_none()
            if chat is None:
                raise
    return {"id": chat.id, "kind": "direct", "name": recipient.username, "unread_count": 0}


@router.get("/{chat_id}/messages")
def list_messages(
    chat_id: int,
    before: Annotated[int | None, Query(ge=1)] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 100,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
):
    _require_encryption()
    _member_chat(db, chat_id, user)
    return _list_history(db, ChatMessage, chat_id, user, before, limit)


@router.post("/{chat_id}/messages", status_code=201)
def send_message(
    chat_id: int,
    payload: MessageCreate,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
):
    _require_encryption()
    chat, group = _member_chat(db, chat_id, user)
    if not payload.body and payload.document_id is None:
        raise HTTPException(422, "Write a message or attach an accessible file")

    if payload.document_id is not None:
        document = db.get(Document, payload.document_id)
        if document is None or not can_read_document(db, user, document):
            raise HTTPException(404, "Document not found")

    message = ChatMessage(
        chat_id=chat.id,
        sender_id=user.id,
        sender_username=user.username,
        body_encrypted="",
        document_id=payload.document_id,
    )
    db.add(message)
    db.flush()
    # Row-bound ciphertext needs the assigned id; the empty placeholder above is never committed.
    message.body = payload.body
    audit(db, user.username, "chat_message_send", f"group {group.id} message {message.id}", request_id=request.state.request_id)
    db.commit()
    db.refresh(message)
    visible_documents = {}
    if message.document_id is not None:
        document = db.get(Document, message.document_id)
        if document and can_read_document(db, user, document):
            visible_documents[document.id] = document
    return _message_json(message, visible_documents, user)


@router.patch("/{chat_id}/messages/{message_id}")
def edit_message(chat_id: int, message_id: int, payload: MessageUpdate, request: Request,
                 db: Session = Depends(get_db), user: User = Depends(current_user)):
    _require_encryption()
    _member_chat(db, chat_id, user)
    return _change_message(db, ChatMessage, chat_id, message_id, user, payload.body, request.state.request_id)


@router.delete("/{chat_id}/messages/{message_id}")
def delete_message(chat_id: int, message_id: int, request: Request,
                   db: Session = Depends(get_db), user: User = Depends(current_user)):
    _require_encryption()
    _member_chat(db, chat_id, user)
    return _change_message(db, ChatMessage, chat_id, message_id, user, None, request.state.request_id)


@router.get("/direct/{chat_id}/messages")
def list_direct_messages(
    chat_id: int,
    before: Annotated[int | None, Query(ge=1)] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 100,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
):
    _require_encryption()
    _member_direct_chat(db, chat_id, user)
    return _list_history(db, DirectChatMessage, chat_id, user, before, limit)


@router.post("/direct/{chat_id}/messages", status_code=201)
def send_direct_message(
    chat_id: int,
    payload: MessageCreate,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
):
    _require_encryption()
    chat = _member_direct_chat(db, chat_id, user)
    if not payload.body and payload.document_id is None:
        raise HTTPException(422, "Write a message or attach an accessible file")
    if payload.document_id is not None:
        document = db.get(Document, payload.document_id)
        if document is None or not can_read_document(db, user, document):
            raise HTTPException(404, "Document not found")

    message = DirectChatMessage(
        chat_id=chat.id,
        sender_id=user.id,
        sender_username=user.username,
        body_encrypted="",
        document_id=payload.document_id,
    )
    db.add(message)
    db.flush()
    # Row-bound ciphertext needs the assigned id; the empty placeholder above is never committed.
    message.body = payload.body
    audit(db, user.username, "direct_chat_message_send", f"chat {chat.id} message {message.id}", request_id=request.state.request_id)
    db.commit()
    db.refresh(message)
    return _message_json(message, _visible_documents(db, user, [message]), user)


@router.patch("/direct/{chat_id}/messages/{message_id}")
def edit_direct_message(chat_id: int, message_id: int, payload: MessageUpdate, request: Request,
                        db: Session = Depends(get_db), user: User = Depends(current_user)):
    _require_encryption()
    _member_direct_chat(db, chat_id, user)
    return _change_message(db, DirectChatMessage, chat_id, message_id, user, payload.body, request.state.request_id, direct=True)


@router.delete("/direct/{chat_id}/messages/{message_id}")
def delete_direct_message(chat_id: int, message_id: int, request: Request,
                          db: Session = Depends(get_db), user: User = Depends(current_user)):
    _require_encryption()
    _member_direct_chat(db, chat_id, user)
    return _change_message(db, DirectChatMessage, chat_id, message_id, user, None, request.state.request_id, direct=True)
