"""Initialize unread cursors when a user first gets access to a group room."""

from sqlalchemy import func
from sqlalchemy.orm import Session

from ..models import ChatMessage, GroupChat, GroupChatReadState


def initialize_group_read_state(db: Session, user_id: int, group_id: int) -> None:
    chat = db.query(GroupChat).filter_by(group_id=group_id).one_or_none()
    if chat is None or db.get(GroupChatReadState, (user_id, chat.id)) is not None:
        return
    latest = db.query(func.max(ChatMessage.id)).filter(ChatMessage.chat_id == chat.id).scalar() or 0
    db.add(GroupChatReadState(user_id=user_id, chat_id=chat.id, last_read_message_id=latest))
