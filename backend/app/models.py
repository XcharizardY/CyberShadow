"""SQLAlchemy tables for users, files, conversations, audit history, and security data."""

import base64
import binascii
from datetime import date, datetime
from sqlalchemy import Boolean, Column, Date, DateTime, Float, ForeignKey, Index, Integer, String, Table, Text, UniqueConstraint, func
from sqlalchemy.orm import Mapped, mapped_column, relationship
from .db import Base
from .storage_crypto import decrypt_text, encrypt_text

# Encryption domains bind each ciphertext to its column; the row binding added by each property also binds it to
# one record. Retrieval reads the raw columns and decrypts with the same domain and binding.
DOCUMENT_TEXT_DOMAIN = "documents.text"
CHAT_MESSAGE_BODY_DOMAIN = "chat_messages.body"
DIRECT_CHAT_MESSAGE_BODY_DOMAIN = "direct_chat_messages.body"
CHUNK_TEXT_DOMAIN = "chunks.text"
CHUNK_EMBEDDING_DOMAIN = "chunks.embedding"
USER_FILE_CONTENT_DOMAIN = "user_files.content"
DOCUMENT_CHANGE_CONTENT_DOMAIN = "document_change_requests.content"
LOCAL_FOLDER_GRANT_DOMAIN = "local_folder_grants.path"
LOCAL_FOLDER_APPROVAL_NONCE_DOMAIN = "approval_nonces.nonce"
SECURITY_SOURCE_PAYLOAD_DOMAIN = "security_source_records.raw_payload"
SECURITY_FINDING_DESCRIPTION_DOMAIN = "security_findings.description"
SECURITY_FINDING_EVIDENCE_DOMAIN = "security_findings.evidence"
SECURITY_FINDING_EVENT_COMMENT_DOMAIN = "security_finding_events.comment"
SECURITY_FEEDBACK_COMMENT_DOMAIN = "security_feedback.comment"
SECURITY_FEEDBACK_REVIEW_NOTE_DOMAIN = "security_feedback.review_note"
SECURITY_REMEDIATION_RECOMMENDATION_DOMAIN = "security_remediation_tasks.recommendation"
SECURITY_ANSWER_QUESTION_DOMAIN = "security_answer_traces.question"
SECURITY_ANSWER_TEXT_DOMAIN = "security_answer_traces.answer"


def _binding(value: int | str | None, label: str) -> str:
    if value is None:
        raise RuntimeError(f"{label} must be flushed before encrypted content is written")
    return str(value)


def _chat_row_binding(chat_id: int | None, message_id: int | None, label: str) -> str:
    return f"{_binding(chat_id, label + ' chat')}:{_binding(message_id, label)}"


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(80), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(256))
    email: Mapped[str | None] = mapped_column(String(320), nullable=True, unique=True, index=True)
    role: Mapped[str] = mapped_column(String(20), default="employee")
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    temporary_role: Mapped[str | None] = mapped_column(String(16), nullable=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    session_version: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now())
    groups: Mapped[list["Group"]] = relationship(secondary="user_groups", back_populates="users")


class UserIdentity(Base):
    """An external identity linked only after verified email matches a provisioned account."""
    __tablename__ = "user_identities"
    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    provider: Mapped[str] = mapped_column(String(40))
    subject: Mapped[str] = mapped_column(String(255))
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now())
    __table_args__ = (UniqueConstraint("provider", "subject", name="uq_user_identity_provider_subject"),)


class Group(Base):
    __tablename__ = "groups"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(80), unique=True)
    users: Mapped[list[User]] = relationship(secondary="user_groups", back_populates="groups")


class CompanyInvitation(Base):
    __tablename__ = "company_invitations"
    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(80), index=True)
    token_digest: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    created_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now())
    expires_at: Mapped[datetime] = mapped_column(DateTime, index=True)
    redeemed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    groups: Mapped[list[Group]] = relationship(secondary="company_invitation_groups")


class CompanyInvitationGroup(Base):
    __tablename__ = "company_invitation_groups"
    invitation_id: Mapped[int] = mapped_column(ForeignKey("company_invitations.id", ondelete="CASCADE"), primary_key=True)
    group_id: Mapped[int] = mapped_column(ForeignKey("groups.id", ondelete="CASCADE"), primary_key=True)


class UserGroup(Base):
    __tablename__ = "user_groups"
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    group_id: Mapped[int] = mapped_column(ForeignKey("groups.id", ondelete="CASCADE"), primary_key=True)


class Folder(Base):
    """A company file-library folder. Folder ACLs are inherited by descendants and contained documents."""
    __tablename__ = "folders"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(160))
    parent_id: Mapped[int | None] = mapped_column(ForeignKey("folders.id", ondelete="RESTRICT"), nullable=True, index=True)
    created_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now())
    parent: Mapped["Folder | None"] = relationship(remote_side="Folder.id", back_populates="children")
    children: Mapped[list["Folder"]] = relationship(back_populates="parent")


class Source(Base):
    __tablename__ = "sources"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(160), unique=True)
    kind: Mapped[str] = mapped_column(String(40), default="upload")
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now())


class Document(Base):
    __tablename__ = "documents"
    id: Mapped[int] = mapped_column(primary_key=True)
    source_id: Mapped[int] = mapped_column(ForeignKey("sources.id"))
    folder_id: Mapped[int | None] = mapped_column(ForeignKey("folders.id", ondelete="RESTRICT"), nullable=True, index=True)
    filename: Mapped[str] = mapped_column(String(255))
    content_type: Mapped[str] = mapped_column(String(100))
    content_hash: Mapped[str] = mapped_column(String(64), index=True)
    text_encrypted: Mapped[str] = mapped_column("text", Text)
    status: Mapped[str] = mapped_column(String(30), default="indexed")
    allowed_roles: Mapped[str] = mapped_column(String(200), default="employee,manager,admin")
    # Authority: a superseded document never competes with its replacement in retrieval (see services/retrieval.py).
    lifecycle: Mapped[str] = mapped_column(String(16), default="current", server_default="current")
    effective_at: Mapped[date | None] = mapped_column(Date, nullable=True)
    # Security narrative scope: '' is a general document; advisory/playbook/runbook documents form the
    # security-only retrieval corpus. Classification never changes authorization.
    security_kind: Mapped[str] = mapped_column(String(20), default="", server_default="", index=True)
    # Revision lineage: a replacement points at the document it replaces; the root groups the chain.
    supersedes_id: Mapped[int | None] = mapped_column(
        ForeignKey("documents.id", ondelete="SET NULL"), nullable=True, index=True
    )
    revision_root_id: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now())
    source: Mapped[Source] = relationship()
    folder: Mapped[Folder | None] = relationship()
    chunks: Mapped[list["Chunk"]] = relationship(cascade="all, delete-orphan")
    acls: Mapped[list["DocumentACL"]] = relationship(cascade="all, delete-orphan")
    __table_args__ = (UniqueConstraint("source_id", "filename", "content_hash", name="uq_doc_revision"),)

    @property
    def text(self) -> str:
        return decrypt_text(self.text_encrypted, DOCUMENT_TEXT_DOMAIN, _binding(self.id, "Document"), strict=True) or ""

    @text.setter
    def text(self, value: str) -> None:
        self.text_encrypted = encrypt_text(value, DOCUMENT_TEXT_DOMAIN, _binding(self.id, "Document")) or ""


class GroupChat(Base):
    """A private chat room whose audience always follows an existing company group."""
    __tablename__ = "group_chats"
    id: Mapped[int] = mapped_column(primary_key=True)
    group_id: Mapped[int] = mapped_column(ForeignKey("groups.id", ondelete="CASCADE"), unique=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now())


class ChatMessage(Base):
    """Encrypted group message; optional document links are reauthorized for each reader."""
    __tablename__ = "chat_messages"
    id: Mapped[int] = mapped_column(primary_key=True)
    chat_id: Mapped[int] = mapped_column(ForeignKey("group_chats.id", ondelete="CASCADE"), index=True)
    sender_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    sender_username: Mapped[str] = mapped_column(String(80))
    body_encrypted: Mapped[str] = mapped_column("body", Text)
    document_id: Mapped[int | None] = mapped_column(ForeignKey("documents.id", ondelete="SET NULL"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now())
    edited_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)

    @property
    def body(self) -> str:
        binding = _chat_row_binding(self.chat_id, self.id, "ChatMessage")
        return decrypt_text(self.body_encrypted, CHAT_MESSAGE_BODY_DOMAIN, binding, strict=True) or ""

    @body.setter
    def body(self, value: str) -> None:
        binding = _chat_row_binding(self.chat_id, self.id, "ChatMessage")
        self.body_encrypted = encrypt_text(value, CHAT_MESSAGE_BODY_DOMAIN, binding) or ""


class ChatMessageDocument(Base):
    """Permission-checked Company document links attached to a group chat message."""
    __tablename__ = "chat_message_documents"
    message_id: Mapped[int] = mapped_column(ForeignKey("chat_messages.id", ondelete="CASCADE"), primary_key=True)
    document_id: Mapped[int] = mapped_column(ForeignKey("documents.id", ondelete="CASCADE"), primary_key=True)
    position: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    __table_args__ = (Index("ix_chat_message_documents_message_position", "message_id", "position"),)


class GroupChatReadState(Base):
    __tablename__ = "group_chat_read_states"
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    chat_id: Mapped[int] = mapped_column(ForeignKey("group_chats.id", ondelete="CASCADE"), primary_key=True)
    last_read_message_id: Mapped[int] = mapped_column(Integer, default=0, server_default="0")


class DirectChat(Base):
    """A one-to-one conversation between coworkers who shared a company group when it began."""
    __tablename__ = "direct_chats"
    id: Mapped[int] = mapped_column(primary_key=True)
    low_user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    high_user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now())
    __table_args__ = (UniqueConstraint("low_user_id", "high_user_id", name="uq_direct_chat_pair"),)


class DirectChatMessage(Base):
    """Encrypted one-to-one message with an optional permission-checked document link."""
    __tablename__ = "direct_chat_messages"
    id: Mapped[int] = mapped_column(primary_key=True)
    chat_id: Mapped[int] = mapped_column(ForeignKey("direct_chats.id", ondelete="CASCADE"), index=True)
    sender_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    sender_username: Mapped[str] = mapped_column(String(80))
    body_encrypted: Mapped[str] = mapped_column("body", Text)
    document_id: Mapped[int | None] = mapped_column(ForeignKey("documents.id", ondelete="SET NULL"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now())
    edited_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)

    @property
    def body(self) -> str:
        binding = _chat_row_binding(self.chat_id, self.id, "DirectChatMessage")
        return decrypt_text(self.body_encrypted, DIRECT_CHAT_MESSAGE_BODY_DOMAIN, binding, strict=True) or ""

    @body.setter
    def body(self, value: str) -> None:
        binding = _chat_row_binding(self.chat_id, self.id, "DirectChatMessage")
        self.body_encrypted = encrypt_text(value, DIRECT_CHAT_MESSAGE_BODY_DOMAIN, binding) or ""


class DirectChatMessageDocument(Base):
    """Permission-checked Company document links attached to a direct chat message."""
    __tablename__ = "direct_chat_message_documents"
    message_id: Mapped[int] = mapped_column(ForeignKey("direct_chat_messages.id", ondelete="CASCADE"), primary_key=True)
    document_id: Mapped[int] = mapped_column(ForeignKey("documents.id", ondelete="CASCADE"), primary_key=True)
    position: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    __table_args__ = (Index("ix_direct_chat_message_documents_message_position", "message_id", "position"),)


class DirectChatReadState(Base):
    __tablename__ = "direct_chat_read_states"
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    chat_id: Mapped[int] = mapped_column(ForeignKey("direct_chats.id", ondelete="CASCADE"), primary_key=True)
    last_read_message_id: Mapped[int] = mapped_column(Integer, default=0, server_default="0")


class Chunk(Base):
    __tablename__ = "chunks"
    id: Mapped[int] = mapped_column(primary_key=True)
    document_id: Mapped[int] = mapped_column(ForeignKey("documents.id", ondelete="CASCADE"), index=True)
    ordinal: Mapped[int] = mapped_column(Integer)
    text_encrypted: Mapped[str] = mapped_column("text", Text)
    embedding_encrypted: Mapped[str] = mapped_column("embedding", Text)  # serialized local vector
    # Model that produced the vector; '' means legacy row created before this column existed.
    embedding_model: Mapped[str] = mapped_column(String(120), default="", server_default="")

    def _row_binding(self) -> str:
        return f"{_binding(self.document_id, 'Chunk document')}:{_binding(self.ordinal, 'Chunk ordinal')}"

    @property
    def text(self) -> str:
        return decrypt_text(self.text_encrypted, CHUNK_TEXT_DOMAIN, self._row_binding(), strict=True) or ""

    @text.setter
    def text(self, value: str) -> None:
        self.text_encrypted = encrypt_text(value, CHUNK_TEXT_DOMAIN, self._row_binding()) or ""

    @property
    def embedding(self) -> str:
        return decrypt_text(self.embedding_encrypted, CHUNK_EMBEDDING_DOMAIN, self._row_binding(), strict=True) or ""

    @embedding.setter
    def embedding(self, value: str) -> None:
        self.embedding_encrypted = encrypt_text(value, CHUNK_EMBEDDING_DOMAIN, self._row_binding()) or ""


class DocumentACL(Base):
    __tablename__ = "document_acls"
    id: Mapped[int] = mapped_column(primary_key=True)
    document_id: Mapped[int] = mapped_column(ForeignKey("documents.id", ondelete="CASCADE"), index=True)
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=True)
    group_id: Mapped[int | None] = mapped_column(ForeignKey("groups.id", ondelete="CASCADE"), nullable=True)
    effect: Mapped[str] = mapped_column(String(8), default="allow")


class FolderACL(Base):
    """An allow/deny access level for a user or group on a folder subtree."""
    __tablename__ = "folder_acls"
    id: Mapped[int] = mapped_column(primary_key=True)
    folder_id: Mapped[int] = mapped_column(ForeignKey("folders.id", ondelete="CASCADE"), index=True)
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=True)
    group_id: Mapped[int | None] = mapped_column(ForeignKey("groups.id", ondelete="CASCADE"), nullable=True)
    access_level: Mapped[str] = mapped_column(String(16), default="viewer")
    effect: Mapped[str] = mapped_column(String(8), default="allow")


class AuditEvent(Base):
    __tablename__ = "audit_events"
    id: Mapped[int] = mapped_column(primary_key=True)
    actor: Mapped[str] = mapped_column(String(80), default="system")
    action: Mapped[str] = mapped_column(String(80), index=True)
    target: Mapped[str] = mapped_column(String(255), default="")
    outcome: Mapped[str] = mapped_column(String(20), default="success")
    request_id: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now(), index=True)


class IndexingJob(Base):
    __tablename__ = "indexing_jobs"
    id: Mapped[int] = mapped_column(primary_key=True)
    source_name: Mapped[str] = mapped_column(String(160))
    filename: Mapped[str] = mapped_column(String(255))
    status: Mapped[str] = mapped_column(String(16), default="PENDING", index=True)
    error: Mapped[str] = mapped_column(String(500), default="")
    chunk_count: Mapped[int] = mapped_column(Integer, default=0)
    duration_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now())
    started_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class McpToken(Base):
    """A scoped MCP token (ADR-004), revocable before its expiry by its ID."""
    __tablename__ = "mcp_tokens"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    label: Mapped[str] = mapped_column(String(80), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now())
    expires_at: Mapped[datetime] = mapped_column(DateTime, index=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class RevokedToken(Base):
    """A login token revoked before its expiry (logout, incident response). Keyed by the JWT `jti`."""
    __tablename__ = "revoked_tokens"
    jti: Mapped[str] = mapped_column(String(36), primary_key=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime, index=True)
    revoked_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now())


class UserFile(Base):
    """A file the assistant created for a user after they approved it. Stored as text in the database, never on disk."""
    __tablename__ = "user_files"
    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    filename: Mapped[str] = mapped_column(String(120))
    content_encrypted: Mapped[str] = mapped_column("content", Text)
    size_bytes: Mapped[int] = mapped_column()
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now())

    @property
    def content(self) -> str:
        return decrypt_text(self.content_encrypted, USER_FILE_CONTENT_DOMAIN, _binding(self.id, "UserFile"), strict=True) or ""

    @content.setter
    def content(self, value: str) -> None:
        self.content_encrypted = encrypt_text(value, USER_FILE_CONTENT_DOMAIN, _binding(self.id, "UserFile")) or ""


class DocumentChangeRequest(Base):
    """An encrypted file proposal, visible only to its author and authorized reviewers."""
    __tablename__ = "document_change_requests"
    id: Mapped[int] = mapped_column(primary_key=True)
    requested_by_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    document_id: Mapped[int | None] = mapped_column(ForeignKey("documents.id", ondelete="SET NULL"), nullable=True, index=True)
    folder_id: Mapped[int] = mapped_column(ForeignKey("folders.id", ondelete="RESTRICT"), index=True)
    filename: Mapped[str] = mapped_column(String(255))
    content_type: Mapped[str] = mapped_column(String(100), default="application/octet-stream")
    source_name: Mapped[str] = mapped_column(String(160))
    raw_content_encrypted: Mapped[str] = mapped_column("raw_content", Text)
    size_bytes: Mapped[int] = mapped_column(Integer)
    status: Mapped[str] = mapped_column(String(16), default="pending", index=True)
    reviewed_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    indexing_job_id: Mapped[int | None] = mapped_column(ForeignKey("indexing_jobs.id", ondelete="SET NULL"), nullable=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now(), index=True)

    @property
    def raw_content(self) -> bytes:
        if not self.raw_content_encrypted:
            return b""
        encoded = decrypt_text(
            self.raw_content_encrypted,
            DOCUMENT_CHANGE_CONTENT_DOMAIN,
            _binding(self.id, "DocumentChangeRequest"),
            strict=True,
        ) or ""
        try:
            return base64.b64decode(encoded, validate=True)
        except (ValueError, binascii.Error) as exc:
            raise RuntimeError("Stored file proposal is malformed") from exc

    @raw_content.setter
    def raw_content(self, value: bytes) -> None:
        encoded = base64.b64encode(value).decode("ascii")
        self.raw_content_encrypted = encrypt_text(
            encoded,
            DOCUMENT_CHANGE_CONTENT_DOMAIN,
            _binding(self.id, "DocumentChangeRequest"),
        ) or ""


class UserAISetting(Base):
    """A user's own hosted-model credentials. The key is Fernet-encrypted; key_hint holds only its last four characters for display."""
    __tablename__ = "user_ai_settings"
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    provider: Mapped[str] = mapped_column(String(40))
    model: Mapped[str] = mapped_column(String(100))
    api_key_encrypted: Mapped[str] = mapped_column(Text)
    key_hint: Mapped[str] = mapped_column(String(8), default="")
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now(), onupdate=func.now())


# --- Security assistant domain (ADR-022, implementation plan section 8) ------------------------------------------
# Facts live in structured tables so the model explains them instead of recalling them. Every imported record points
# back to the connector run and source payload that produced it; free text that may contain host details, paths,
# evidence or user commentary uses the same row-bound encryption properties as documents and chat.

class SecurityConnector(Base):
    """A read-only source of security data. `config_json` is non-secret; `secret_ref` names a secret, never holds it."""
    __tablename__ = "security_connectors"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(160), unique=True, index=True)
    kind: Mapped[str] = mapped_column(String(40), default="scanner_csv")
    config_json: Mapped[str] = mapped_column(Text, default="{}")
    secret_ref: Mapped[str] = mapped_column(String(160), default="")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    schedule: Mapped[str | None] = mapped_column(String(80), nullable=True)
    cursor: Mapped[str | None] = mapped_column(String(500), nullable=True)
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_success_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    status: Mapped[str] = mapped_column(String(24), default="idle")
    created_by: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now(), onupdate=func.now())


class SecurityConnectorRun(Base):
    """One import attempt. A scan is a completed run; observations record what that run actually saw."""
    __tablename__ = "security_connector_runs"
    id: Mapped[int] = mapped_column(primary_key=True)
    connector_id: Mapped[int] = mapped_column(
        ForeignKey("security_connectors.id", ondelete="CASCADE"), index=True
    )
    started_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now())
    finished_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    status: Mapped[str] = mapped_column(String(24), default="running")
    complete_snapshot: Mapped[bool] = mapped_column(Boolean, default=False)
    dry_run: Mapped[bool] = mapped_column(Boolean, default=False)
    records_seen: Mapped[int] = mapped_column(Integer, default=0)
    records_created: Mapped[int] = mapped_column(Integer, default=0)
    records_updated: Mapped[int] = mapped_column(Integer, default=0)
    records_skipped: Mapped[int] = mapped_column(Integer, default=0)
    records_failed: Mapped[int] = mapped_column(Integer, default=0)
    error: Mapped[str] = mapped_column(String(500), default="")
    cursor_before: Mapped[str | None] = mapped_column(String(500), nullable=True)
    cursor_after: Mapped[str | None] = mapped_column(String(500), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now())
    __table_args__ = (
        Index("ix_security_connector_runs_connector_started", "connector_id", "started_at"),
    )


class SecuritySourceRecord(Base):
    """Idempotency and provenance for one imported payload; the raw body can be purged without losing the hash."""
    __tablename__ = "security_source_records"
    id: Mapped[int] = mapped_column(primary_key=True)
    connector_id: Mapped[int] = mapped_column(
        ForeignKey("security_connectors.id", ondelete="CASCADE"), index=True
    )
    record_type: Mapped[str] = mapped_column(String(40))
    external_id: Mapped[str | None] = mapped_column(String(160), nullable=True)
    payload_hash: Mapped[str] = mapped_column(String(64), index=True)
    raw_payload_encrypted: Mapped[str | None] = mapped_column("raw_payload", Text, nullable=True)
    fetched_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now())
    imported_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now())
    status: Mapped[str] = mapped_column(String(24), default="imported")
    error: Mapped[str] = mapped_column(String(500), default="")
    __table_args__ = (
        UniqueConstraint("connector_id", "record_type", "payload_hash", name="uq_security_source_record"),
    )

    @property
    def raw_payload(self) -> str | None:
        return decrypt_text(
            self.raw_payload_encrypted, SECURITY_SOURCE_PAYLOAD_DOMAIN,
            _binding(self.id, "SecuritySourceRecord"), strict=True,
        )

    @raw_payload.setter
    def raw_payload(self, value: str | None) -> None:
        self.raw_payload_encrypted = encrypt_text(
            value, SECURITY_SOURCE_PAYLOAD_DOMAIN, _binding(self.id, "SecuritySourceRecord"),
        )


class SecurityAsset(Base):
    """A host, application or other asset. `folder_id` is the authorization boundary; NULL means admin-only."""
    __tablename__ = "security_assets"
    id: Mapped[int] = mapped_column(primary_key=True)
    asset_key: Mapped[str] = mapped_column(String(160), unique=True, index=True)
    name: Mapped[str] = mapped_column(String(255))
    kind: Mapped[str] = mapped_column(String(32), default="unknown", index=True)
    folder_id: Mapped[int | None] = mapped_column(
        ForeignKey("folders.id", ondelete="RESTRICT"), nullable=True, index=True
    )
    owner_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    owner_group_id: Mapped[int | None] = mapped_column(
        ForeignKey("groups.id", ondelete="SET NULL"), nullable=True, index=True
    )
    business_unit: Mapped[str] = mapped_column(String(120), default="")
    criticality: Mapped[str] = mapped_column(String(16), default="unknown", index=True)
    exposure: Mapped[str] = mapped_column(String(16), default="unknown", index=True)
    data_classification: Mapped[str] = mapped_column(String(16), default="unknown")
    environment: Mapped[str] = mapped_column(String(16), default="unknown", index=True)
    status: Mapped[str] = mapped_column(String(16), default="unknown")
    first_seen: Mapped[datetime] = mapped_column(DateTime)
    last_seen: Mapped[datetime] = mapped_column(DateTime)
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now(), onupdate=func.now())


class SecurityAssetIdentifier(Base):
    """A normalized hostname/IP/cloud id. The unique pair prevents one identifier pointing at two assets."""
    __tablename__ = "security_asset_identifiers"
    id: Mapped[int] = mapped_column(primary_key=True)
    asset_id: Mapped[int] = mapped_column(
        ForeignKey("security_assets.id", ondelete="CASCADE"), index=True
    )
    kind: Mapped[str] = mapped_column(String(32))
    value: Mapped[str] = mapped_column(String(500))
    normalized_value: Mapped[str] = mapped_column(String(500), index=True)
    source_record_id: Mapped[int | None] = mapped_column(
        ForeignKey("security_source_records.id", ondelete="SET NULL"), nullable=True, index=True
    )
    first_seen: Mapped[datetime] = mapped_column(DateTime)
    last_seen: Mapped[datetime] = mapped_column(DateTime)
    __table_args__ = (
        UniqueConstraint("kind", "normalized_value", name="uq_security_asset_identifier"),
    )


class SecurityVulnerability(Base):
    """Public vulnerability metadata. Descriptions are public, so the descriptive columns stay plaintext."""
    __tablename__ = "security_vulnerabilities"
    id: Mapped[int] = mapped_column(primary_key=True)
    canonical_id: Mapped[str] = mapped_column(String(80), unique=True, index=True)
    title: Mapped[str] = mapped_column(String(255), default="")
    description: Mapped[str] = mapped_column(Text, default="")
    severity: Mapped[str] = mapped_column(String(16), default="unknown", index=True)
    cvss_version: Mapped[str] = mapped_column(String(8), default="")
    cvss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    cvss_vector: Mapped[str] = mapped_column(String(255), default="")
    epss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    kev: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    published_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    modified_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    source_url: Mapped[str] = mapped_column(String(500), default="")
    status: Mapped[str] = mapped_column(String(16), default="unknown")
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now(), onupdate=func.now())


class SecurityVulnerabilitySource(Base):
    """A connector-specific observation of a vulnerability's payload, preserved for provenance and re-imports."""
    __tablename__ = "security_vulnerability_sources"
    id: Mapped[int] = mapped_column(primary_key=True)
    vulnerability_id: Mapped[int] = mapped_column(
        ForeignKey("security_vulnerabilities.id", ondelete="CASCADE"), index=True
    )
    connector_id: Mapped[int] = mapped_column(
        ForeignKey("security_connectors.id", ondelete="CASCADE"), index=True
    )
    source_record_id: Mapped[int | None] = mapped_column(
        ForeignKey("security_source_records.id", ondelete="SET NULL"), nullable=True, index=True
    )
    source_url: Mapped[str] = mapped_column(String(500), default="")
    payload_hash: Mapped[str] = mapped_column(String(64))
    fetched_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now())
    __table_args__ = (
        UniqueConstraint(
            "vulnerability_id", "connector_id", "payload_hash", name="uq_security_vulnerability_source",
        ),
    )


class SecurityAdvisory(Base):
    """A vendor advisory and, optionally, the document that carries its narrative text for retrieval."""
    __tablename__ = "security_advisories"
    id: Mapped[int] = mapped_column(primary_key=True)
    document_id: Mapped[int | None] = mapped_column(
        ForeignKey("documents.id", ondelete="SET NULL"), nullable=True, index=True
    )
    vendor: Mapped[str] = mapped_column(String(120), default="")
    advisory_id: Mapped[str] = mapped_column(String(120), default="")
    title: Mapped[str] = mapped_column(String(255), default="")
    url: Mapped[str] = mapped_column(String(500), default="")
    published_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    updated_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    severity: Mapped[str] = mapped_column(String(16), default="unknown")
    source_record_id: Mapped[int | None] = mapped_column(
        ForeignKey("security_source_records.id", ondelete="SET NULL"), nullable=True, index=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now())
    __table_args__ = (
        UniqueConstraint("vendor", "advisory_id", name="uq_security_advisory"),
    )


class SecurityPatch(Base):
    """A vendor patch. The nullable primary links are convenience only; the join tables hold every relationship."""
    __tablename__ = "security_patches"
    id: Mapped[int] = mapped_column(primary_key=True)
    vulnerability_id: Mapped[int | None] = mapped_column(
        ForeignKey("security_vulnerabilities.id", ondelete="SET NULL"), nullable=True, index=True
    )
    advisory_id: Mapped[int | None] = mapped_column(
        ForeignKey("security_advisories.id", ondelete="SET NULL"), nullable=True, index=True
    )
    vendor: Mapped[str] = mapped_column(String(120), default="")
    patch_id: Mapped[str] = mapped_column(String(160), default="")
    title: Mapped[str] = mapped_column(String(255), default="")
    version: Mapped[str] = mapped_column(String(80), default="")
    release_date: Mapped[date | None] = mapped_column(Date, nullable=True)
    url: Mapped[str] = mapped_column(String(500), default="")
    description: Mapped[str] = mapped_column(Text, default="")
    source_record_id: Mapped[int | None] = mapped_column(
        ForeignKey("security_source_records.id", ondelete="SET NULL"), nullable=True, index=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now())
    __table_args__ = (
        UniqueConstraint("vendor", "patch_id", "version", name="uq_security_patch"),
    )


class SecurityVulnerabilityAdvisory(Base):
    __tablename__ = "security_vulnerability_advisories"
    id: Mapped[int] = mapped_column(primary_key=True)
    vulnerability_id: Mapped[int] = mapped_column(
        ForeignKey("security_vulnerabilities.id", ondelete="CASCADE"), index=True
    )
    advisory_id: Mapped[int] = mapped_column(
        ForeignKey("security_advisories.id", ondelete="CASCADE"), index=True
    )
    source_record_id: Mapped[int | None] = mapped_column(
        ForeignKey("security_source_records.id", ondelete="SET NULL"), nullable=True, index=True
    )
    __table_args__ = (
        UniqueConstraint("vulnerability_id", "advisory_id", name="uq_security_vulnerability_advisory"),
    )


class SecurityVulnerabilityPatch(Base):
    __tablename__ = "security_vulnerability_patches"
    id: Mapped[int] = mapped_column(primary_key=True)
    vulnerability_id: Mapped[int] = mapped_column(
        ForeignKey("security_vulnerabilities.id", ondelete="CASCADE"), index=True
    )
    patch_id: Mapped[int] = mapped_column(
        ForeignKey("security_patches.id", ondelete="CASCADE"), index=True
    )
    source_record_id: Mapped[int | None] = mapped_column(
        ForeignKey("security_source_records.id", ondelete="SET NULL"), nullable=True, index=True
    )
    __table_args__ = (
        UniqueConstraint("vulnerability_id", "patch_id", name="uq_security_vulnerability_patch"),
    )


class SecurityFinding(Base):
    """A scanner observation on one asset. The asset's folder decides who may read it."""
    __tablename__ = "security_findings"
    id: Mapped[int] = mapped_column(primary_key=True)
    asset_id: Mapped[int] = mapped_column(
        ForeignKey("security_assets.id", ondelete="CASCADE"), index=True
    )
    vulnerability_id: Mapped[int | None] = mapped_column(
        ForeignKey("security_vulnerabilities.id", ondelete="SET NULL"), nullable=True, index=True
    )
    advisory_id: Mapped[int | None] = mapped_column(
        ForeignKey("security_advisories.id", ondelete="SET NULL"), nullable=True, index=True
    )
    connector_id: Mapped[int] = mapped_column(
        ForeignKey("security_connectors.id", ondelete="RESTRICT"), index=True
    )
    external_id: Mapped[str] = mapped_column(String(160))
    title: Mapped[str] = mapped_column(String(255), default="")
    description_encrypted: Mapped[str] = mapped_column("description", Text, default="")
    scanner_severity: Mapped[str] = mapped_column(String(16), default="unknown")
    status: Mapped[str] = mapped_column(String(24), default="open")
    first_seen: Mapped[datetime] = mapped_column(DateTime)
    last_seen: Mapped[datetime] = mapped_column(DateTime)
    last_seen_estimated: Mapped[bool] = mapped_column(Boolean, default=False)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    protocol: Mapped[str | None] = mapped_column(String(16), nullable=True)
    service: Mapped[str | None] = mapped_column(String(120), nullable=True)
    path: Mapped[str | None] = mapped_column(String(500), nullable=True)
    evidence_encrypted: Mapped[str] = mapped_column("evidence", Text, default="")
    source_record_id: Mapped[int | None] = mapped_column(
        ForeignKey("security_source_records.id", ondelete="SET NULL"), nullable=True, index=True
    )
    assigned_to: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now(), onupdate=func.now())
    __table_args__ = (
        UniqueConstraint("connector_id", "external_id", name="uq_security_finding_connector_external"),
        Index("ix_security_findings_asset_status", "asset_id", "status"),
        Index("ix_security_findings_vulnerability_status", "vulnerability_id", "status"),
        Index("ix_security_findings_status_severity", "status", "scanner_severity"),
        Index("ix_security_findings_last_seen", "last_seen"),
    )

    @property
    def description(self) -> str:
        return decrypt_text(
            self.description_encrypted, SECURITY_FINDING_DESCRIPTION_DOMAIN,
            _binding(self.id, "SecurityFinding"), strict=True,
        ) or ""

    @description.setter
    def description(self, value: str) -> None:
        self.description_encrypted = encrypt_text(
            value, SECURITY_FINDING_DESCRIPTION_DOMAIN, _binding(self.id, "SecurityFinding"),
        ) or ""

    @property
    def evidence(self) -> str:
        return decrypt_text(
            self.evidence_encrypted, SECURITY_FINDING_EVIDENCE_DOMAIN,
            _binding(self.id, "SecurityFinding"), strict=True,
        ) or ""

    @evidence.setter
    def evidence(self, value: str) -> None:
        self.evidence_encrypted = encrypt_text(
            value, SECURITY_FINDING_EVIDENCE_DOMAIN, _binding(self.id, "SecurityFinding"),
        ) or ""


class SecurityFindingEvent(Base):
    """The visible finding history. Audit events still record the action without the comment text."""
    __tablename__ = "security_finding_events"
    id: Mapped[int] = mapped_column(primary_key=True)
    finding_id: Mapped[int] = mapped_column(
        ForeignKey("security_findings.id", ondelete="CASCADE"), index=True
    )
    actor_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    event: Mapped[str] = mapped_column(String(24))
    from_status: Mapped[str | None] = mapped_column(String(24), nullable=True)
    to_status: Mapped[str | None] = mapped_column(String(24), nullable=True)
    comment_encrypted: Mapped[str | None] = mapped_column("comment", Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now())
    __table_args__ = (
        Index("ix_security_finding_events_finding_created", "finding_id", "created_at"),
    )

    @property
    def comment(self) -> str | None:
        return decrypt_text(
            self.comment_encrypted, SECURITY_FINDING_EVENT_COMMENT_DOMAIN,
            _binding(self.id, "SecurityFindingEvent"), strict=True,
        )

    @comment.setter
    def comment(self, value: str | None) -> None:
        self.comment_encrypted = encrypt_text(
            value, SECURITY_FINDING_EVENT_COMMENT_DOMAIN, _binding(self.id, "SecurityFindingEvent"),
        )


class SecurityFindingObservation(Base):
    """What one connector run saw for a finding, so scan summaries do not infer from `last_seen`."""
    __tablename__ = "security_finding_observations"
    id: Mapped[int] = mapped_column(primary_key=True)
    finding_id: Mapped[int] = mapped_column(
        ForeignKey("security_findings.id", ondelete="CASCADE"), index=True
    )
    connector_run_id: Mapped[int] = mapped_column(
        ForeignKey("security_connector_runs.id", ondelete="CASCADE"), index=True
    )
    source_record_id: Mapped[int | None] = mapped_column(
        ForeignKey("security_source_records.id", ondelete="SET NULL"), nullable=True, index=True
    )
    observed_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now())
    scanner_severity: Mapped[str] = mapped_column(String(16), default="unknown")
    status_at_observation: Mapped[str] = mapped_column(String(24), default="open")
    evidence_hash: Mapped[str] = mapped_column(String(64), default="")
    __table_args__ = (
        UniqueConstraint("finding_id", "connector_run_id", name="uq_security_finding_observation"),
        Index("ix_security_finding_observations_run_observed", "connector_run_id", "observed_at"),
    )


class SecurityRiskScore(Base):
    __tablename__ = "security_risk_scores"
    id: Mapped[int] = mapped_column(primary_key=True)
    finding_id: Mapped[int] = mapped_column(
        ForeignKey("security_findings.id", ondelete="CASCADE"), index=True
    )
    score: Mapped[float] = mapped_column(Float)
    band: Mapped[str] = mapped_column(String(16))
    factors_json: Mapped[str] = mapped_column(Text, default="{}")
    algorithm_version: Mapped[str] = mapped_column(String(20), default="risk-v1")
    computed_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now())
    input_hash: Mapped[str] = mapped_column(String(64), default="")
    __table_args__ = (
        UniqueConstraint("finding_id", "algorithm_version", name="uq_security_risk_score"),
    )


class SecurityRemediationTask(Base):
    __tablename__ = "security_remediation_tasks"
    id: Mapped[int] = mapped_column(primary_key=True)
    finding_id: Mapped[int] = mapped_column(
        ForeignKey("security_findings.id", ondelete="CASCADE"), index=True
    )
    status: Mapped[str] = mapped_column(String(24), default="proposed")
    recommendation_encrypted: Mapped[str] = mapped_column("recommendation", Text, default="")
    recommendation_hash: Mapped[str] = mapped_column(String(64), index=True)
    citations_json: Mapped[str] = mapped_column(Text, default="[]")
    approved_by: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    approved_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    external_ticket_id: Mapped[str | None] = mapped_column(String(160), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now(), onupdate=func.now())

    @property
    def recommendation(self) -> str:
        return decrypt_text(
            self.recommendation_encrypted, SECURITY_REMEDIATION_RECOMMENDATION_DOMAIN,
            _binding(self.id, "SecurityRemediationTask"), strict=True,
        ) or ""

    @recommendation.setter
    def recommendation(self, value: str) -> None:
        self.recommendation_encrypted = encrypt_text(
            value, SECURITY_REMEDIATION_RECOMMENDATION_DOMAIN, _binding(self.id, "SecurityRemediationTask"),
        ) or ""


class SecurityFeedback(Base):
    __tablename__ = "security_feedback"
    id: Mapped[int] = mapped_column(primary_key=True)
    answer_id: Mapped[str] = mapped_column(String(36), index=True)
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True
    )
    rating: Mapped[str] = mapped_column(String(16))
    reason: Mapped[str | None] = mapped_column(String(40), nullable=True)
    comment_encrypted: Mapped[str | None] = mapped_column("comment", Text, nullable=True)
    status: Mapped[str] = mapped_column(String(24), default="new", index=True)
    reviewed_by: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    review_note_encrypted: Mapped[str | None] = mapped_column("review_note", Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now())

    @property
    def comment(self) -> str | None:
        return decrypt_text(
            self.comment_encrypted, SECURITY_FEEDBACK_COMMENT_DOMAIN,
            _binding(self.id, "SecurityFeedback"), strict=True,
        )

    @comment.setter
    def comment(self, value: str | None) -> None:
        self.comment_encrypted = encrypt_text(
            value, SECURITY_FEEDBACK_COMMENT_DOMAIN, _binding(self.id, "SecurityFeedback"),
        )

    @property
    def review_note(self) -> str | None:
        return decrypt_text(
            self.review_note_encrypted, SECURITY_FEEDBACK_REVIEW_NOTE_DOMAIN,
            _binding(self.id, "SecurityFeedback"), strict=True,
        )

    @review_note.setter
    def review_note(self, value: str | None) -> None:
        self.review_note_encrypted = encrypt_text(
            value, SECURITY_FEEDBACK_REVIEW_NOTE_DOMAIN, _binding(self.id, "SecurityFeedback"),
        )


class SecurityAnswerTrace(Base):
    """Optional answer trace. The opaque UUID is the answer ID returned to the caller and the encryption binding."""
    __tablename__ = "security_answer_traces"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True
    )
    question_encrypted: Mapped[str] = mapped_column("question", Text, default="")
    answer_encrypted: Mapped[str] = mapped_column("answer", Text, default="")
    citations_json: Mapped[str] = mapped_column(Text, default="[]")
    tool_calls_json: Mapped[str] = mapped_column(Text, default="[]")
    model: Mapped[str] = mapped_column(String(120), default="")
    prompt_version: Mapped[str] = mapped_column(String(40), default="")
    withheld_reason: Mapped[str | None] = mapped_column(String(40), nullable=True)
    latency_ms: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now())
    expires_at: Mapped[datetime] = mapped_column(DateTime, index=True)

    @property
    def question(self) -> str:
        return decrypt_text(
            self.question_encrypted, SECURITY_ANSWER_QUESTION_DOMAIN,
            _binding(self.id, "SecurityAnswerTrace"), strict=True,
        ) or ""

    @question.setter
    def question(self, value: str) -> None:
        self.question_encrypted = encrypt_text(
            value, SECURITY_ANSWER_QUESTION_DOMAIN, _binding(self.id, "SecurityAnswerTrace"),
        ) or ""

    @property
    def answer(self) -> str:
        return decrypt_text(
            self.answer_encrypted, SECURITY_ANSWER_TEXT_DOMAIN,
            _binding(self.id, "SecurityAnswerTrace"), strict=True,
        ) or ""

    @answer.setter
    def answer(self, value: str) -> None:
        self.answer_encrypted = encrypt_text(
            value, SECURITY_ANSWER_TEXT_DOMAIN, _binding(self.id, "SecurityAnswerTrace"),
        ) or ""


class FirewallEvent(Base):
    """One validated firewall record. The natural tuple is unique, so re-importing a log cannot duplicate events."""
    __tablename__ = "firewall_events"
    id: Mapped[int] = mapped_column(primary_key=True)
    occurred_at: Mapped[datetime] = mapped_column(DateTime, index=True)
    direction: Mapped[str] = mapped_column(String(8))
    action: Mapped[str] = mapped_column(String(8))
    protocol: Mapped[str] = mapped_column(String(8))
    src_ip: Mapped[str] = mapped_column(String(45), index=True)
    src_port: Mapped[int] = mapped_column(Integer)
    dst_ip: Mapped[str] = mapped_column(String(45))
    dst_port: Mapped[int] = mapped_column(Integer)
    received_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now())
    __table_args__ = (
        UniqueConstraint(
            "occurred_at", "direction", "action", "protocol",
            "src_ip", "src_port", "dst_ip", "dst_port",
            name="uq_firewall_event_natural",
        ),
        Index("ix_firewall_events_action_time", "action", "occurred_at"),
        Index("ix_firewall_events_direction_time", "direction", "occurred_at"),
    )


class FirewallAlert(Base):
    """One detector finding. Identical evidence produces one row even when detection is re-run over a lookback."""
    __tablename__ = "firewall_alerts"
    id: Mapped[int] = mapped_column(primary_key=True)
    occurred_at: Mapped[datetime] = mapped_column(DateTime, index=True)
    rule: Mapped[str] = mapped_column(String(40), index=True)
    severity: Mapped[str] = mapped_column(String(10), index=True)
    src_ip: Mapped[str] = mapped_column(String(45), index=True)
    details: Mapped[str] = mapped_column(String(500))
    status: Mapped[str] = mapped_column(String(16), default="open", server_default="open", index=True)
    acknowledged_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    acknowledged_by: Mapped[str] = mapped_column(String(80), default="", server_default="")
    acknowledged_by_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now())
    __table_args__ = (
        UniqueConstraint(
            "occurred_at", "rule", "src_ip", "details", name="uq_firewall_alert_natural",
        ),
        Index("ix_firewall_alerts_rule_time", "rule", "occurred_at"),
        Index("ix_firewall_alerts_severity_time", "severity", "occurred_at"),
        Index("ix_firewall_alerts_status_time", "status", "occurred_at"),
    )


class FirewallImportRun(Base):
    """Administrator import history. Errors are bounded messages, never raw log lines or addresses."""
    __tablename__ = "firewall_import_runs"
    id: Mapped[int] = mapped_column(primary_key=True)
    actor_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    actor: Mapped[str] = mapped_column(String(80), default="")
    file_name: Mapped[str] = mapped_column(String(255), default="")
    status: Mapped[str] = mapped_column(String(16), default="running")
    dry_run: Mapped[bool] = mapped_column(Boolean, default=False)
    events_parsed: Mapped[int] = mapped_column(Integer, default=0)
    events_inserted: Mapped[int] = mapped_column(Integer, default=0)
    events_duplicate: Mapped[int] = mapped_column(Integer, default=0)
    alerts_generated: Mapped[int] = mapped_column(Integer, default=0)
    alerts_inserted: Mapped[int] = mapped_column(Integer, default=0)
    skipped: Mapped[int] = mapped_column(Integer, default=0)
    errors_json: Mapped[str] = mapped_column(Text, default="[]")
    error: Mapped[str] = mapped_column(String(500), default="")
    started_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now(), index=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class LocalFolderGrant(Base):
    """A user-granted local folder root the assistant may access in a Personal workspace.
    Path is encrypted; the server re-validates containment on every access."""
    __tablename__ = "local_folder_grants"
    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(160))
    path_encrypted: Mapped[str] = mapped_column("path", Text)
    path_sha256: Mapped[str] = mapped_column(String(64), index=True)  # for revocation lookup without decrypt
    active: Mapped[bool] = mapped_column(Boolean, default=True, server_default="1")
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now())
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)

    @property
    def path(self) -> str:
        return decrypt_text(self.path_encrypted, LOCAL_FOLDER_GRANT_DOMAIN, _binding(self.id, "LocalFolderGrant"), strict=True) or ""

    @path.setter
    def path(self, value: str) -> None:
        self.path_encrypted = encrypt_text(value, LOCAL_FOLDER_GRANT_DOMAIN, _binding(self.id, "LocalFolderGrant")) or ""
        import hashlib
        self.path_sha256 = hashlib.sha256(value.encode("utf-8")).hexdigest()


class ApprovalNonce(Base):
    """A one-time nonce bound to an edit_file approval to prevent replay even if the file is reverted."""
    __tablename__ = "approval_nonces"
    id: Mapped[int] = mapped_column(primary_key=True)
    nonce_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    tool: Mapped[str] = mapped_column(String(32), default="edit_file")
    consumed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now())
