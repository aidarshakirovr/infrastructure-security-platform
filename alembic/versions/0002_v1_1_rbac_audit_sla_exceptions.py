"""v1.1: RBAC, Keycloak OIDC sessions, service accounts, audit log, finding cases/SLA, exception approval workflow.

Revision ID: 0002_v1_1_rbac_audit_sla
Revises: 0001_initial_schema
Create Date: 2026-12-27 21:00:00+00:00
"""

from __future__ import annotations

import sqlalchemy as sa

from alembic import op

revision = "0002_v1_1_rbac_audit_sla"
down_revision = "0001_initial_schema"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    existing_tables = set(inspector.get_table_names())
    if "users" in existing_tables and "audit_logs" in existing_tables and "finding_cases" in existing_tables:
        existing_exc_cols = {c["name"] for c in inspector.get_columns("policy_exceptions")}
        if "approval_status" in existing_exc_cols and "exception_history" in existing_tables:
            return
    op.create_table(
        "users",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("username", sa.String(length=128), nullable=False),
        sa.Column("email", sa.String(length=255), nullable=False, server_default=""),
        sa.Column("display_name", sa.String(length=255), nullable=False, server_default=""),
        sa.Column("external_sub", sa.String(length=255), nullable=True),
        sa.Column("role", sa.String(length=32), nullable=False, server_default="read_only"),
        sa.Column("password_hash", sa.String(length=255), nullable=True),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("token_version", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("username"),
        sa.UniqueConstraint("external_sub"),
    )
    op.create_index("ix_users_username", "users", ["username"], unique=True)
    op.create_index("ix_users_external_sub", "users", ["external_sub"], unique=True)
    op.create_index("ix_users_role", "users", ["role"], unique=False)

    op.create_table(
        "user_server_assignments",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("server_id", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["server_id"], ["servers.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("user_id", "server_id", name="uq_user_server_assignment"),
    )
    op.create_index("ix_user_server_assignments_user_id", "user_server_assignments", ["user_id"], unique=False)
    op.create_index("ix_user_server_assignments_server_id", "user_server_assignments", ["server_id"], unique=False)

    op.create_table(
        "user_sessions",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("auth_method", sa.String(length=32), nullable=False, server_default="local"),
        sa.Column("token_version", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("id_token_hint", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("token_hash"),
    )
    op.create_index("ix_user_sessions_user_id", "user_sessions", ["user_id"], unique=False)
    op.create_index("ix_user_sessions_token_hash", "user_sessions", ["token_hash"], unique=True)
    op.create_index("ix_user_sessions_expires_at", "user_sessions", ["expires_at"], unique=False)

    op.create_table(
        "service_accounts",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("description", sa.String(length=255), nullable=False, server_default=""),
        sa.Column("scopes_json", sa.Text(), nullable=False, server_default="[]"),
        sa.Column("allowed_server_ids_json", sa.Text(), nullable=False, server_default="[]"),
        sa.Column("token_prefix", sa.String(length=24), nullable=False),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_by", sa.String(length=128), nullable=False, server_default="system"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("name"),
        sa.UniqueConstraint("token_hash"),
    )
    op.create_index("ix_service_accounts_name", "service_accounts", ["name"], unique=True)
    op.create_index("ix_service_accounts_token_hash", "service_accounts", ["token_hash"], unique=True)

    op.create_table(
        "audit_logs",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("timestamp", sa.DateTime(timezone=True), nullable=False),
        sa.Column("actor_id", sa.String(length=160), nullable=False),
        sa.Column("actor_role", sa.String(length=64), nullable=False, server_default=""),
        sa.Column("action", sa.String(length=96), nullable=False),
        sa.Column("object_type", sa.String(length=64), nullable=False),
        sa.Column("object_id", sa.String(length=160), nullable=False, server_default=""),
        sa.Column("result", sa.String(length=32), nullable=False),
        sa.Column("request_id", sa.String(length=64), nullable=False),
        sa.Column("details_json", sa.Text(), nullable=False, server_default="{}"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_audit_logs_timestamp", "audit_logs", ["timestamp"], unique=False)
    op.create_index("ix_audit_logs_actor_id", "audit_logs", ["actor_id"], unique=False)
    op.create_index("ix_audit_logs_action", "audit_logs", ["action"], unique=False)
    op.create_index("ix_audit_logs_object_type", "audit_logs", ["object_type"], unique=False)
    op.create_index("ix_audit_logs_object_id", "audit_logs", ["object_id"], unique=False)
    op.create_index("ix_audit_logs_result", "audit_logs", ["result"], unique=False)
    op.create_index("ix_audit_logs_request_id", "audit_logs", ["request_id"], unique=False)
    op.create_index("ix_audit_logs_ts_actor", "audit_logs", ["timestamp", "actor_id"], unique=False)
    op.create_index("ix_audit_logs_obj", "audit_logs", ["object_type", "object_id"], unique=False)

    op.create_table(
        "finding_cases",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("server_id", sa.Integer(), nullable=False),
        sa.Column("check_id", sa.String(length=64), nullable=False),
        sa.Column("title", sa.String(length=255), nullable=False, server_default=""),
        sa.Column("category", sa.String(length=64), nullable=False, server_default=""),
        sa.Column("severity", sa.String(length=16), nullable=False, server_default="medium"),
        sa.Column("latest_check_status", sa.String(length=16), nullable=False, server_default="FAIL"),
        sa.Column("latest_finding_id", sa.Integer(), nullable=True),
        sa.Column("task_status", sa.String(length=32), nullable=False, server_default="open"),
        sa.Column("owner_user_id", sa.Integer(), nullable=True),
        sa.Column("assignee", sa.String(length=128), nullable=True),
        sa.Column("decision_reason", sa.Text(), nullable=False, server_default=""),
        sa.Column("decision_author", sa.String(length=128), nullable=False, server_default=""),
        sa.Column("opened_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("due_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("reopened_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("last_notified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("escalated_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["server_id"], ["servers.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["latest_finding_id"], ["findings.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["owner_user_id"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("server_id", "check_id", name="uq_finding_case_server_check"),
    )
    op.create_index("ix_finding_cases_server_id", "finding_cases", ["server_id"], unique=False)
    op.create_index("ix_finding_cases_check_id", "finding_cases", ["check_id"], unique=False)
    op.create_index("ix_finding_cases_severity", "finding_cases", ["severity"], unique=False)
    op.create_index("ix_finding_cases_task_status", "finding_cases", ["task_status"], unique=False)
    op.create_index("ix_finding_cases_due_at", "finding_cases", ["due_at"], unique=False)
    op.create_index("ix_finding_cases_status_due", "finding_cases", ["task_status", "due_at"], unique=False)

    op.create_table(
        "finding_history",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("case_id", sa.Integer(), nullable=False),
        sa.Column("actor_id", sa.String(length=160), nullable=False, server_default="system"),
        sa.Column("old_status", sa.String(length=32), nullable=True),
        sa.Column("new_status", sa.String(length=32), nullable=False),
        sa.Column("check_status", sa.String(length=16), nullable=True),
        sa.Column("comment", sa.Text(), nullable=False, server_default=""),
        sa.Column("scan_id", sa.Integer(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["case_id"], ["finding_cases.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["scan_id"], ["scans.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_finding_history_case_id", "finding_history", ["case_id"], unique=False)
    op.create_index("ix_finding_history_created_at", "finding_history", ["created_at"], unique=False)

    op.create_table(
        "sla_policies",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("critical_hours", sa.Integer(), nullable=False, server_default="24"),
        sa.Column("high_hours", sa.Integer(), nullable=False, server_default="168"),
        sa.Column("medium_hours", sa.Integer(), nullable=False, server_default="720"),
        sa.Column("low_hours", sa.Integer(), nullable=False, server_default="2160"),
        sa.Column("escalation_manager", sa.String(length=255), nullable=False, server_default="sec-lead@example.local"),
        sa.Column("exception_reminder_hours", sa.Integer(), nullable=False, server_default="72"),
        sa.Column("updated_by", sa.String(length=128), nullable=False, server_default="system"),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )

    op.create_table(
        "notification_events",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("event_type", sa.String(length=64), nullable=False),
        sa.Column("recipient", sa.String(length=255), nullable=False),
        sa.Column("subject", sa.String(length=255), nullable=False),
        sa.Column("message", sa.Text(), nullable=False),
        sa.Column("object_type", sa.String(length=64), nullable=False),
        sa.Column("object_id", sa.String(length=128), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False, server_default="recorded"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_notification_events_event_type", "notification_events", ["event_type"], unique=False)
    op.create_index("ix_notification_events_recipient", "notification_events", ["recipient"], unique=False)
    op.create_index("ix_notification_events_object_type", "notification_events", ["object_type"], unique=False)
    op.create_index("ix_notification_events_object_id", "notification_events", ["object_id"], unique=False)
    op.create_index("ix_notification_events_created_at", "notification_events", ["created_at"], unique=False)

    with op.batch_alter_table("policy_exceptions") as batch_op:
        batch_op.add_column(sa.Column("resource_owner", sa.String(length=128), nullable=False, server_default=""))
        batch_op.add_column(sa.Column("requested_by", sa.String(length=128), nullable=False, server_default=""))
        batch_op.add_column(sa.Column("requested_by_user_id", sa.Integer(), nullable=True))
        batch_op.add_column(sa.Column("approver_username", sa.String(length=128), nullable=True))
        batch_op.add_column(sa.Column("approver_user_id", sa.Integer(), nullable=True))
        batch_op.add_column(sa.Column("compensating_controls", sa.Text(), nullable=False, server_default=""))
        batch_op.add_column(sa.Column("jira_url", sa.String(length=512), nullable=True))
        batch_op.add_column(sa.Column("approval_status", sa.String(length=32), nullable=False, server_default="approved"))
        batch_op.add_column(sa.Column("approved_at", sa.DateTime(timezone=True), nullable=True))
        batch_op.add_column(sa.Column("rejected_by", sa.String(length=128), nullable=True))
        batch_op.add_column(sa.Column("rejected_at", sa.DateTime(timezone=True), nullable=True))
        batch_op.add_column(sa.Column("rejection_reason", sa.Text(), nullable=True))
        batch_op.add_column(sa.Column("revoked_by", sa.String(length=128), nullable=True))
        batch_op.add_column(sa.Column("revocation_reason", sa.Text(), nullable=True))
        batch_op.add_column(sa.Column("reminder_sent_at", sa.DateTime(timezone=True), nullable=True))
        batch_op.create_index("ix_policy_exceptions_approval_status", ["approval_status"], unique=False)

    op.create_table(
        "exception_history",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("exception_id", sa.Integer(), nullable=False),
        sa.Column("action", sa.String(length=32), nullable=False),
        sa.Column("actor_id", sa.String(length=160), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False, server_default=""),
        sa.Column("old_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("new_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["exception_id"], ["policy_exceptions.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_exception_history_exception_id", "exception_history", ["exception_id"], unique=False)
    op.create_index("ix_exception_history_created_at", "exception_history", ["created_at"], unique=False)


def downgrade() -> None:
    op.drop_table("exception_history")
    with op.batch_alter_table("policy_exceptions") as batch_op:
        batch_op.drop_index("ix_policy_exceptions_approval_status")
        for col in (
            "reminder_sent_at",
            "revocation_reason",
            "revoked_by",
            "rejection_reason",
            "rejected_at",
            "rejected_by",
            "approved_at",
            "approval_status",
            "jira_url",
            "compensating_controls",
            "approver_user_id",
            "approver_username",
            "requested_by_user_id",
            "requested_by",
            "resource_owner",
        ):
            batch_op.drop_column(col)
    op.drop_table("notification_events")
    op.drop_table("sla_policies")
    op.drop_table("finding_history")
    op.drop_table("finding_cases")
    op.drop_table("audit_logs")
    op.drop_table("service_accounts")
    op.drop_table("user_sessions")
    op.drop_table("user_server_assignments")
    op.drop_table("users")
