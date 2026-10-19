"""Encrypted group chat tied to the app's existing company groups and document ACLs."""
from datetime import timezone
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .config import get_settings
from .db import get_db
from .models import ChatMessage, DirectChat, DirectChatMessage, Document, Group, GroupChat, User, UserGroup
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


class DirectChatCreate(BaseModel):
    user_id: int = Field(ge=1)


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


def _message_json(message, visible_documents: dict[int, Document]) -> dict:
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
    }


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
    messages = query.order_by(model.id.desc()).limit(limit).all()
    messages.reverse()
    documents = _visible_documents(db, user, messages)
    return {"messages": [_message_json(message, documents) for message in messages]}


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
    rooms = [{"id": chat.id, "kind": "group", "name": group.name} for chat, group in rows]
    for chat in db.query(DirectChat).filter(or_(DirectChat.low_user_id == user.id, DirectChat.high_user_id == user.id)).all():
        other_id = chat.high_user_id if chat.low_user_id == user.id else chat.low_user_id
        other = db.get(User, other_id)
        if is_user_active(other) and _still_share_group(db, user.id, other.id):
            rooms.append({"id": chat.id, "kind": "direct", "name": other.username})
    rooms.sort(key=lambda room: (room["name"].casefold(), room["kind"], room["id"]))
    return {"chats": rooms}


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
    return {"id": chat.id, "kind": "direct", "name": recipient.username}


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
    return _message_json(message, visible_documents)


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
    return _message_json(message, _visible_documents(db, user, [message]))
