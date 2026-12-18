"""Small, dependency-free schema migration runner for the SQLite prototype.

Each migration is additive and recorded transactionally. Production deployments
should replace this with reviewed Alembic migrations before multi-database use.
"""
from sqlalchemy import Column, Integer, MetaData, String, Table, inspect, select, text
from sqlalchemy.engine import Connection, Engine
from .config import get_settings
from .db import Base
# Register ORM tables when this module is invoked from a standalone migration command.
from . import models as _models  # noqa: F401


def _add_chunk_embedding_model(connection: Connection) -> None:
    """Record which embedding model produced each vector; legacy rows get '' (unknown)."""
    columns = {column["name"] for column in inspect(connection).get_columns("chunks")}
    if "embedding_model" not in columns:
        connection.execute(text("ALTER TABLE chunks ADD COLUMN embedding_model VARCHAR(120) NOT NULL DEFAULT ''"))


def _add_document_lifecycle(connection: Connection) -> None:
    """Superseded policies must not compete with their replacements; existing documents stay 'current'."""
    columns = {column["name"] for column in inspect(connection).get_columns("documents")}
    if "lifecycle" not in columns:
        connection.execute(text("ALTER TABLE documents ADD COLUMN lifecycle VARCHAR(16) NOT NULL DEFAULT 'current'"))
    if "effective_at" not in columns:
        connection.execute(text("ALTER TABLE documents ADD COLUMN effective_at DATE"))


def _add_document_revisions(connection: Connection) -> None:
    """Preserve a linear revision chain instead of deleting the previous document."""
    columns = {column["name"] for column in inspect(connection).get_columns("documents")}
    if "supersedes_id" not in columns:
        connection.execute(text(
            "ALTER TABLE documents ADD COLUMN supersedes_id INTEGER "
            "REFERENCES documents(id) ON DELETE SET NULL"
        ))
    if "revision_root_id" not in columns:
        connection.execute(text("ALTER TABLE documents ADD COLUMN revision_root_id INTEGER"))
    connection.execute(text("CREATE INDEX IF NOT EXISTS ix_documents_supersedes_id ON documents(supersedes_id)"))
    connection.execute(text("CREATE INDEX IF NOT EXISTS ix_documents_revision_root_id ON documents(revision_root_id)"))


def _add_security_document_scope(connection: Connection) -> None:
    """Mark narrative security documents without changing existing ACLs; every legacy row stays general."""
    columns = {column["name"] for column in inspect(connection).get_columns("documents")}
    if "security_kind" not in columns:
        connection.execute(text("ALTER TABLE documents ADD COLUMN security_kind VARCHAR(20) NOT NULL DEFAULT ''"))
    connection.execute(text("CREATE INDEX IF NOT EXISTS ix_documents_security_kind ON documents(security_kind)"))


def _add_user_session_version(connection: Connection) -> None:
    """Invalidate outstanding login tokens when access is withdrawn and later restored."""
    columns = {column["name"] for column in inspect(connection).get_columns("users")}
    if "session_version" not in columns:
        connection.execute(text("ALTER TABLE users ADD COLUMN session_version INTEGER NOT NULL DEFAULT 0"))


def _add_user_temporary_access(connection: Connection) -> None:
    """Add expiring company file-access tiers without changing existing account roles."""
    columns = {column["name"] for column in inspect(connection).get_columns("users")}
    if "temporary_role" not in columns:
        connection.execute(text("ALTER TABLE users ADD COLUMN temporary_role VARCHAR(16)"))
    if "expires_at" not in columns:
        connection.execute(text("ALTER TABLE users ADD COLUMN expires_at DATETIME"))
    connection.execute(text("CREATE INDEX IF NOT EXISTS ix_users_expires_at ON users(expires_at)"))


def _add_external_sign_in(connection: Connection) -> None:
    """Store admin-provisioned email matches and stable provider subject links."""
    columns = {column["name"] for column in inspect(connection).get_columns("users")}
    if "email" not in columns:
        connection.execute(text("ALTER TABLE users ADD COLUMN email VARCHAR(320)"))
    connection.execute(text("CREATE UNIQUE INDEX IF NOT EXISTS ix_users_email ON users(email)"))


def _seed_group_chats(connection: Connection) -> None:
    """Give pre-existing company groups a private room while keeping group membership authoritative."""
    connection.execute(text(
        "INSERT INTO group_chats (group_id) "
        "SELECT groups.id FROM groups "
        "WHERE NOT EXISTS (SELECT 1 FROM group_chats WHERE group_chats.group_id = groups.id)"
    ))


def _add_document_folder(connection: Connection) -> None:
    """Attach existing documents to the new folder tree without changing their current ACLs."""
    columns = {column["name"] for column in inspect(connection).get_columns("documents")}
    if "folder_id" not in columns:
        connection.execute(text("ALTER TABLE documents ADD COLUMN folder_id INTEGER REFERENCES folders(id) ON DELETE RESTRICT"))
    connection.execute(text("CREATE INDEX IF NOT EXISTS ix_documents_folder_id ON documents(folder_id)"))


def _add_audit_and_token_indexes(connection: Connection) -> None:
    """Index the columns that audit-log paging/pruning and MCP-token lookup/expiry filter on.

    The names match what SQLAlchemy generates for index=True, so databases created from the current models already have them."""
    connection.execute(text("CREATE INDEX IF NOT EXISTS ix_audit_events_created_at ON audit_events(created_at)"))
    connection.execute(text("CREATE INDEX IF NOT EXISTS ix_mcp_tokens_user_id ON mcp_tokens(user_id)"))
    connection.execute(text("CREATE INDEX IF NOT EXISTS ix_mcp_tokens_expires_at ON mcp_tokens(expires_at)"))


def _content_specs(include_chat: bool):
    """(table, column, domain, row binding) for every encrypted content column that exists at this migration point."""
    specs = [
        ("documents", "text", "documents.text", lambda row: str(row["id"])),
        ("chunks", "text", "chunks.text", lambda row: f"{row['document_id']}:{row['ordinal']}"),
        ("chunks", "embedding", "chunks.embedding", lambda row: f"{row['document_id']}:{row['ordinal']}"),
        ("user_files", "content", "user_files.content", lambda row: str(row["id"])),
    ]
    if include_chat:
        specs.extend([
            ("chat_messages", "body", "chat_messages.body", lambda row: f"{row['chat_id']}:{row['id']}"),
            ("direct_chat_messages", "body", "direct_chat_messages.body", lambda row: f"{row['chat_id']}:{row['id']}"),
        ])
    return specs


def _reencrypt_content(connection: Connection, include_chat: bool) -> None:
    """Encrypt plaintext and upgrade legacy domain-only ciphertext to row-bound ciphertext.

    A v2 value that does not authenticate under its row binding is corrupt or was moved between rows; fail the startup
    instead of re-encrypting the ciphertext as if it were plaintext. Rows are read in id batches so a large corpus does
    not have to fit in memory during the upgrade.
    """
    from .storage_crypto import ciphertext_version, decrypt_text, encrypt_text, is_encrypted_text

    settings = get_settings()
    batch_size = 500
    for table, column, domain, binding_of in _content_specs(include_chat):
        last_id = -1  # every content table uses a positive integer primary key
        while True:
            rows = connection.execute(
                text(f"SELECT * FROM {table} WHERE id > :last_id ORDER BY id LIMIT :batch_size"),
                {"last_id": last_id, "batch_size": batch_size},
            ).mappings().all()
            if not rows:
                break
            for row in rows:
                value = row[column]
                if value is None:
                    continue
                binding = binding_of(row)
                version = ciphertext_version(value)
                if version == 2:
                    if is_encrypted_text(value, domain, binding, settings=settings):
                        continue  # already row-bound and authenticated
                    plaintext = value  # marker-prefixed plaintext collision, not real ciphertext
                elif version == 1 and is_encrypted_text(value, domain, settings=settings):
                    plaintext = decrypt_text(value, domain, settings=settings)
                else:
                    plaintext = value
                encrypted = encrypt_text(plaintext, domain, binding, settings=settings)
                connection.execute(text(f"UPDATE {table} SET {column} = :value WHERE id = :id"), {"value": encrypted, "id": row["id"]})
            last_id = rows[-1]["id"]


def _encrypt_existing_content(connection: Connection) -> None:
    """Encrypt legacy plaintext document-derived data before the app serves requests."""
    _reencrypt_content(connection, include_chat=False)


def _row_bind_existing_content(connection: Connection) -> None:
    """Upgrade every encrypted content column, including chat, to ciphertext bound to its row."""
    _reencrypt_content(connection, include_chat=True)


# Explicit security-domain indexes. Table creation already emits these from model metadata; this step repairs an
# upgraded or partially created database, matching SQLAlchemy's `ix_<table>_<column>` names.
_SECURITY_INDEXES = (
    ("ix_security_connectors_name", "security_connectors", "name", True),
    ("ix_security_connectors_created_by", "security_connectors", "created_by", False),
    ("ix_security_connector_runs_connector_id", "security_connector_runs", "connector_id", False),
    ("ix_security_connector_runs_connector_started", "security_connector_runs", "connector_id, started_at", False),
    ("ix_security_source_records_connector_id", "security_source_records", "connector_id", False),
    ("ix_security_source_records_payload_hash", "security_source_records", "payload_hash", False),
    ("ix_security_assets_asset_key", "security_assets", "asset_key", True),
    ("ix_security_assets_kind", "security_assets", "kind", False),
    ("ix_security_assets_folder_id", "security_assets", "folder_id", False),
    ("ix_security_assets_owner_user_id", "security_assets", "owner_user_id", False),
    ("ix_security_assets_owner_group_id", "security_assets", "owner_group_id", False),
    ("ix_security_assets_criticality", "security_assets", "criticality", False),
    ("ix_security_assets_exposure", "security_assets", "exposure", False),
    ("ix_security_assets_environment", "security_assets", "environment", False),
    ("ix_security_asset_identifiers_asset_id", "security_asset_identifiers", "asset_id", False),
    ("ix_security_asset_identifiers_normalized_value", "security_asset_identifiers", "normalized_value", False),
    ("ix_security_asset_identifiers_source_record_id", "security_asset_identifiers", "source_record_id", False),
    ("ix_security_vulnerabilities_canonical_id", "security_vulnerabilities", "canonical_id", True),
    ("ix_security_vulnerabilities_severity", "security_vulnerabilities", "severity", False),
    ("ix_security_vulnerabilities_kev", "security_vulnerabilities", "kev", False),
    ("ix_security_vulnerability_sources_vulnerability_id", "security_vulnerability_sources", "vulnerability_id", False),
    ("ix_security_vulnerability_sources_connector_id", "security_vulnerability_sources", "connector_id", False),
    ("ix_security_vulnerability_sources_source_record_id", "security_vulnerability_sources", "source_record_id", False),
    ("ix_security_advisories_document_id", "security_advisories", "document_id", False),
    ("ix_security_advisories_source_record_id", "security_advisories", "source_record_id", False),
    ("ix_security_patches_vulnerability_id", "security_patches", "vulnerability_id", False),
    ("ix_security_patches_advisory_id", "security_patches", "advisory_id", False),
    ("ix_security_patches_source_record_id", "security_patches", "source_record_id", False),
    ("ix_security_vulnerability_advisories_vulnerability_id", "security_vulnerability_advisories", "vulnerability_id", False),
    ("ix_security_vulnerability_advisories_advisory_id", "security_vulnerability_advisories", "advisory_id", False),
    ("ix_security_vulnerability_advisories_source_record_id", "security_vulnerability_advisories", "source_record_id", False),
    ("ix_security_vulnerability_patches_vulnerability_id", "security_vulnerability_patches", "vulnerability_id", False),
    ("ix_security_vulnerability_patches_patch_id", "security_vulnerability_patches", "patch_id", False),
    ("ix_security_vulnerability_patches_source_record_id", "security_vulnerability_patches", "source_record_id", False),
    ("ix_security_findings_asset_id", "security_findings", "asset_id", False),
    ("ix_security_findings_vulnerability_id", "security_findings", "vulnerability_id", False),
    ("ix_security_findings_advisory_id", "security_findings", "advisory_id", False),
    ("ix_security_findings_connector_id", "security_findings", "connector_id", False),
    ("ix_security_findings_source_record_id", "security_findings", "source_record_id", False),
    ("ix_security_findings_assigned_to", "security_findings", "assigned_to", False),
    ("ix_security_findings_asset_status", "security_findings", "asset_id, status", False),
    ("ix_security_findings_vulnerability_status", "security_findings", "vulnerability_id, status", False),
    ("ix_security_findings_status_severity", "security_findings", "status, scanner_severity", False),
    ("ix_security_findings_last_seen", "security_findings", "last_seen", False),
    ("ix_security_finding_events_finding_id", "security_finding_events", "finding_id", False),
    ("ix_security_finding_events_actor_id", "security_finding_events", "actor_id", False),
    ("ix_security_finding_events_finding_created", "security_finding_events", "finding_id, created_at", False),
    ("ix_security_finding_observations_finding_id", "security_finding_observations", "finding_id", False),
    ("ix_security_finding_observations_connector_run_id", "security_finding_observations", "connector_run_id", False),
    ("ix_security_finding_observations_source_record_id", "security_finding_observations", "source_record_id", False),
    ("ix_security_finding_observations_run_observed", "security_finding_observations", "connector_run_id, observed_at", False),
    ("ix_security_risk_scores_finding_id", "security_risk_scores", "finding_id", False),
    ("ix_security_remediation_tasks_finding_id", "security_remediation_tasks", "finding_id", False),
    ("ix_security_remediation_tasks_recommendation_hash", "security_remediation_tasks", "recommendation_hash", False),
    ("ix_security_remediation_tasks_approved_by", "security_remediation_tasks", "approved_by", False),
    ("ix_security_feedback_answer_id", "security_feedback", "answer_id", False),
    ("ix_security_feedback_user_id", "security_feedback", "user_id", False),
    ("ix_security_feedback_status", "security_feedback", "status", False),
    ("ix_security_feedback_reviewed_by", "security_feedback", "reviewed_by", False),
    ("ux_security_feedback_answer_user", "security_feedback", "answer_id, user_id", True),
    ("ix_security_answer_traces_user_id", "security_answer_traces", "user_id", False),
    ("ix_security_answer_traces_expires_at", "security_answer_traces", "expires_at", False),
)


def _add_security_indexes(connection: Connection) -> None:
    """Create every security-domain index explicitly; SQLite never adds one retroactively from ORM metadata."""
    for name, table, columns, unique in _SECURITY_INDEXES:
        keyword = "UNIQUE " if unique else ""
        connection.execute(text(f"CREATE {keyword}INDEX IF NOT EXISTS {name} ON {table} ({columns})"))


# Firewall indexes follow the same repair rule: table creation emits them from model metadata, and this step repairs an
# upgraded or partially created database using SQLAlchemy's `ix_<table>_<column>` names.
_FIREWALL_INDEXES = (
    ("ix_firewall_events_occurred_at", "firewall_events", "occurred_at", False),
    ("ix_firewall_events_src_ip", "firewall_events", "src_ip", False),
    ("ix_firewall_events_action_time", "firewall_events", "action, occurred_at", False),
    ("ix_firewall_events_direction_time", "firewall_events", "direction, occurred_at", False),
    ("ix_firewall_alerts_occurred_at", "firewall_alerts", "occurred_at", False),
    ("ix_firewall_alerts_rule", "firewall_alerts", "rule", False),
    ("ix_firewall_alerts_severity", "firewall_alerts", "severity", False),
    ("ix_firewall_alerts_src_ip", "firewall_alerts", "src_ip", False),
    ("ix_firewall_alerts_rule_time", "firewall_alerts", "rule, occurred_at", False),
    ("ix_firewall_alerts_severity_time", "firewall_alerts", "severity, occurred_at", False),
    ("ix_firewall_import_runs_actor_id", "firewall_import_runs", "actor_id", False),
    ("ix_firewall_import_runs_started_at", "firewall_import_runs", "started_at", False),
)


def _add_firewall_indexes(connection: Connection) -> None:
    """Create every firewall index explicitly, matching the ORM names."""
    for name, table, columns, unique in _FIREWALL_INDEXES:
        keyword = "UNIQUE " if unique else ""
        connection.execute(text(f"CREATE {keyword}INDEX IF NOT EXISTS {name} ON {table} ({columns})"))


def _add_firewall_alert_status(connection: Connection) -> None:
    """Let an administrator acknowledge an alert without changing its evidence; existing alerts start open."""
    columns = {column["name"] for column in inspect(connection).get_columns("firewall_alerts")}
    if "status" not in columns:
        connection.execute(text(
            "ALTER TABLE firewall_alerts ADD COLUMN status VARCHAR(16) NOT NULL DEFAULT 'open'"
        ))
    if "acknowledged_at" not in columns:
        connection.execute(text("ALTER TABLE firewall_alerts ADD COLUMN acknowledged_at DATETIME"))
    if "acknowledged_by" not in columns:
        connection.execute(text(
            "ALTER TABLE firewall_alerts ADD COLUMN acknowledged_by VARCHAR(80) NOT NULL DEFAULT ''"
        ))
    if "acknowledged_by_id" not in columns:
        connection.execute(text(
            "ALTER TABLE firewall_alerts ADD COLUMN acknowledged_by_id INTEGER "
            "REFERENCES users(id) ON DELETE SET NULL"
        ))
    connection.execute(text(
        "CREATE INDEX IF NOT EXISTS ix_firewall_alerts_status ON firewall_alerts(status)"
    ))
    connection.execute(text(
        "CREATE INDEX IF NOT EXISTS ix_firewall_alerts_status_time "
        "ON firewall_alerts(status, occurred_at)"
    ))


def _add_security_feedback_review(connection: Connection) -> None:
    """Add the encrypted review note and the per-user feedback uniqueness the SA3-4 workflow relies on."""
    columns = {column["name"] for column in inspect(connection).get_columns("security_feedback")}
    if "review_note" not in columns:
        connection.execute(text("ALTER TABLE security_feedback ADD COLUMN review_note TEXT"))
    connection.execute(text(
        "CREATE UNIQUE INDEX IF NOT EXISTS ux_security_feedback_answer_user "
        "ON security_feedback(answer_id, user_id)"
    ))


def _add_chat_message_mutation_metadata(connection: Connection) -> None:
    """Track message edits and tombstones without changing existing history rows."""
    group_columns = {column["name"] for column in inspect(connection).get_columns("chat_messages")}
    direct_columns = {column["name"] for column in inspect(connection).get_columns("direct_chat_messages")}
    for columns, column_name, statement in (
        (group_columns, "edited_at", "ALTER TABLE chat_messages ADD COLUMN edited_at DATETIME"),
        (group_columns, "deleted_at", "ALTER TABLE chat_messages ADD COLUMN deleted_at DATETIME"),
        (direct_columns, "edited_at", "ALTER TABLE direct_chat_messages ADD COLUMN edited_at DATETIME"),
        (direct_columns, "deleted_at", "ALTER TABLE direct_chat_messages ADD COLUMN deleted_at DATETIME"),
    ):
        if column_name not in columns:
            connection.execute(text(statement))


def _backfill_chat_message_documents(connection: Connection) -> None:
    """Preserve the existing single-document chat link in the new ordered link tables."""
    # Join the document table so an old row that points at a deleted document cannot abort the
    # migration on a foreign-key violation; the read path already omits links it cannot resolve.
    connection.execute(text(
        "INSERT OR IGNORE INTO chat_message_documents (message_id, document_id, position) "
        "SELECT message.id, message.document_id, 0 FROM chat_messages AS message "
        "JOIN documents AS document ON document.id = message.document_id "
        "WHERE message.document_id IS NOT NULL"
    ))
    connection.execute(text(
        "INSERT OR IGNORE INTO direct_chat_message_documents (message_id, document_id, position) "
        "SELECT message.id, message.document_id, 0 FROM direct_chat_messages AS message "
        "JOIN documents AS document ON document.id = message.document_id "
        "WHERE message.document_id IS NOT NULL"
    ))


def apply_migrations(engine: Engine) -> None:
    metadata = MetaData()
    versions = Table("schema_migrations", metadata, Column("version", String(64), primary_key=True), Column("applied_order", Integer, nullable=False))
    metadata.create_all(engine)
    with engine.begin() as connection:
        applied = {row[0] for row in connection.execute(select(versions.c.version))}
        migrations = [
            ("001_initial", list(Base.metadata.tables.values()), None),
            ("002_document_acls_and_indexing_jobs", [Base.metadata.tables["document_acls"], Base.metadata.tables["indexing_jobs"]], None),
            ("003_chunk_embedding_model", [], _add_chunk_embedding_model),
            ("004_document_lifecycle", [], _add_document_lifecycle),
            ("005_user_ai_settings", [Base.metadata.tables["user_ai_settings"]], None),
            ("006_mcp_tokens", [Base.metadata.tables["mcp_tokens"]], None),
            ("007_user_files", [Base.metadata.tables["user_files"]], None),
            ("008_revoked_tokens", [Base.metadata.tables["revoked_tokens"]], None),
            ("009_user_session_version", [], _add_user_session_version),
            ("010_company_folders", [Base.metadata.tables["folders"], Base.metadata.tables["folder_acls"]], _add_document_folder),
        ]
        if get_settings().storage_encryption_enabled:
            migrations.append(("011_encrypt_company_content", [], _encrypt_existing_content))
        migrations.append(("012_group_chat", [Base.metadata.tables["group_chats"], Base.metadata.tables["chat_messages"]], _seed_group_chats))
        migrations.append(("013_direct_chat", [Base.metadata.tables["direct_chats"], Base.metadata.tables["direct_chat_messages"]], None))
        if get_settings().storage_encryption_enabled:
            # Re-check legacy marker-prefixed values with authentication. This repairs plaintext
            # collisions left by 011 while safely skipping valid ciphertext.
            migrations.append(("014_validate_encrypted_content", [], _encrypt_existing_content))
        migrations.append(("015_document_revisions", [], _add_document_revisions))
        if get_settings().storage_encryption_enabled:
            # Bind ciphertext to its row as well as its column, upgrading any v1 values left by earlier releases.
            migrations.append(("016_row_bound_encryption", [], _row_bind_existing_content))
        migrations.append(("017_audit_and_token_indexes", [], _add_audit_and_token_indexes))
        migrations.append(("018_security_domain", [
            Base.metadata.tables["security_connectors"],
            Base.metadata.tables["security_connector_runs"],
            Base.metadata.tables["security_source_records"],
            Base.metadata.tables["security_assets"],
            Base.metadata.tables["security_asset_identifiers"],
            Base.metadata.tables["security_vulnerabilities"],
            Base.metadata.tables["security_vulnerability_sources"],
            Base.metadata.tables["security_advisories"],
            Base.metadata.tables["security_patches"],
            Base.metadata.tables["security_vulnerability_advisories"],
            Base.metadata.tables["security_vulnerability_patches"],
            Base.metadata.tables["security_findings"],
            Base.metadata.tables["security_finding_events"],
            Base.metadata.tables["security_finding_observations"],
            Base.metadata.tables["security_risk_scores"],
            Base.metadata.tables["security_remediation_tasks"],
            Base.metadata.tables["security_feedback"],
            Base.metadata.tables["security_answer_traces"],
        ], _add_security_indexes))
        migrations.append(("019_security_document_scope", [], _add_security_document_scope))
        migrations.append(("020_firewall_domain", [
            Base.metadata.tables["firewall_events"],
            Base.metadata.tables["firewall_alerts"],
            Base.metadata.tables["firewall_import_runs"],
        ], _add_firewall_indexes))
        migrations.append(("021_firewall_alert_status", [], _add_firewall_alert_status))
        migrations.append(("022_security_feedback_review", [], _add_security_feedback_review))
        migrations.append(("023_user_temporary_access", [], _add_user_temporary_access))
        migrations.append(("024_document_change_requests", [Base.metadata.tables["document_change_requests"]], None))
        migrations.append(("025_external_sign_in", [Base.metadata.tables["user_identities"]], _add_external_sign_in))
        migrations.append(("026_chat_read_states", [Base.metadata.tables["group_chat_read_states"], Base.metadata.tables["direct_chat_read_states"]], _backfill_chat_read_states))
        migrations.append(("027_company_invitations", [
            Base.metadata.tables["company_invitations"],
            Base.metadata.tables["company_invitation_groups"],
        ], None))
        migrations.append(("028_chat_message_mutations", [], _add_chat_message_mutation_metadata))
        migrations.append(("029_chat_message_documents", [
            Base.metadata.tables["chat_message_documents"],
            Base.metadata.tables["direct_chat_message_documents"],
        ], _backfill_chat_message_documents))
        migrations.append(("030_local_folder_grants", [Base.metadata.tables["local_folder_grants"], Base.metadata.tables["approval_nonces"]], None))
        for ordinal, (version, tables, step) in enumerate(migrations, 1):
            if version in applied: continue
            for table in tables: table.create(connection, checkfirst=True)
            if step: step(connection)
            connection.execute(versions.insert().values(version=version, applied_order=ordinal))


def _backfill_chat_read_states(connection: Connection) -> None:
    """Treat all existing messages as read for current room members at rollout."""
    connection.execute(text(
        "INSERT OR IGNORE INTO group_chat_read_states (user_id, chat_id, last_read_message_id) "
        "SELECT ug.user_id, gc.id, COALESCE(MAX(cm.id), 0) "
        "FROM user_groups ug JOIN group_chats gc ON gc.group_id=ug.group_id "
        "LEFT JOIN chat_messages cm ON cm.chat_id=gc.id GROUP BY ug.user_id, gc.id"
    ))
    connection.execute(text(
        "INSERT OR IGNORE INTO direct_chat_read_states (user_id, chat_id, last_read_message_id) "
        "SELECT participant.user_id, dc.id, COALESCE(MAX(dm.id), 0) "
        "FROM direct_chats dc JOIN (SELECT id, low_user_id AS user_id FROM direct_chats "
        "UNION ALL SELECT id, high_user_id AS user_id FROM direct_chats) participant ON participant.id=dc.id "
        "LEFT JOIN direct_chat_messages dm ON dm.chat_id=dc.id GROUP BY participant.user_id, dc.id"
    ))
