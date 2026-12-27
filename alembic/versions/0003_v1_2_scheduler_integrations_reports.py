"""v1.2: scheduler, background job queue, scan run_id deduplication, integrations & SIEM deliveries.

Revision ID: 0003_v1_2_scheduler_integrations
Revises: 0002_v1_1_rbac_audit_sla
Create Date: 2026-12-27 21:30:00+00:00
"""

from __future__ import annotations

import sqlalchemy as sa

from alembic import op

revision = "0003_v1_2_scheduler_integrations"
down_revision = "0002_v1_1_rbac_audit_sla"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    existing_tables = set(inspector.get_table_names())

    scan_cols = {c["name"] for c in inspector.get_columns("scans")}
    if "run_id" not in scan_cols:
        op.add_column("scans", sa.Column("run_id", sa.String(length=128), nullable=True))
        op.create_index("ix_scans_run_id", "scans", ["run_id"], unique=True)
    if "duration_ms" not in scan_cols:
        op.add_column("scans", sa.Column("duration_ms", sa.Integer(), nullable=True))

    case_cols = {c["name"] for c in inspector.get_columns("finding_cases")}
    if "external_ticket_ref" not in case_cols:
        op.add_column("finding_cases", sa.Column("external_ticket_ref", sa.String(length=128), nullable=True))
    if "external_ticket_url" not in case_cols:
        op.add_column("finding_cases", sa.Column("external_ticket_url", sa.String(length=512), nullable=True))

    if "audit_schedules" not in existing_tables:
        op.create_table(
            "audit_schedules",
            sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
            sa.Column("name", sa.String(length=128), nullable=False),
            sa.Column("target_type", sa.String(length=32), nullable=False, server_default="server"),
            sa.Column("server_id", sa.Integer(), sa.ForeignKey("servers.id", ondelete="CASCADE"), nullable=True),
            sa.Column("target_group", sa.String(length=128), nullable=True),
            sa.Column("cron_expr", sa.String(length=64), nullable=False, server_default=""),
            sa.Column("interval_minutes", sa.Integer(), nullable=False, server_default="1440"),
            sa.Column("timezone", sa.String(length=64), nullable=False, server_default="Europe/Moscow"),
            sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
            sa.Column("max_retries", sa.Integer(), nullable=False, server_default="3"),
            sa.Column("backoff_seconds", sa.Integer(), nullable=False, server_default="60"),
            sa.Column("next_run_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("last_run_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("last_success_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("last_status", sa.String(length=32), nullable=False, server_default="never"),
            sa.Column("last_error", sa.Text(), nullable=False, server_default=""),
            sa.Column("created_by", sa.String(length=160), nullable=False, server_default="system"),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        )
        op.create_index("ix_audit_schedules_name", "audit_schedules", ["name"], unique=True)
        op.create_index("ix_audit_schedules_target_type", "audit_schedules", ["target_type"])
        op.create_index("ix_audit_schedules_server_id", "audit_schedules", ["server_id"])
        op.create_index("ix_audit_schedules_target_group", "audit_schedules", ["target_group"])
        op.create_index("ix_audit_schedules_next_run_at", "audit_schedules", ["next_run_at"])

    if "background_jobs" not in existing_tables:
        op.create_table(
            "background_jobs",
            sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
            sa.Column("run_id", sa.String(length=128), nullable=False),
            sa.Column("job_type", sa.String(length=32), nullable=False),
            sa.Column("schedule_id", sa.Integer(), sa.ForeignKey("audit_schedules.id", ondelete="SET NULL"), nullable=True),
            sa.Column("server_id", sa.Integer(), sa.ForeignKey("servers.id", ondelete="SET NULL"), nullable=True),
            sa.Column("target_group", sa.String(length=128), nullable=True),
            sa.Column("status", sa.String(length=16), nullable=False, server_default="pending"),
            sa.Column("attempt", sa.Integer(), nullable=False, server_default="0"),
            sa.Column("max_retries", sa.Integer(), nullable=False, server_default="3"),
            sa.Column("backoff_seconds", sa.Integer(), nullable=False, server_default="60"),
            sa.Column("scheduled_for", sa.DateTime(timezone=True), nullable=False),
            sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("payload_json", sa.Text(), nullable=False, server_default="{}"),
            sa.Column("result_json", sa.Text(), nullable=False, server_default="{}"),
            sa.Column("node_statuses_json", sa.Text(), nullable=False, server_default="[]"),
            sa.Column("error_message", sa.Text(), nullable=False, server_default=""),
            sa.Column("created_by", sa.String(length=160), nullable=False, server_default="system"),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        )
        op.create_index("ix_background_jobs_run_id", "background_jobs", ["run_id"], unique=True)
        op.create_index("ix_background_jobs_job_type", "background_jobs", ["job_type"])
        op.create_index("ix_background_jobs_status", "background_jobs", ["status"])
        op.create_index("ix_jobs_status_scheduled", "background_jobs", ["status", "scheduled_for"])

    if "integration_deliveries" not in existing_tables:
        op.create_table(
            "integration_deliveries",
            sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
            sa.Column("event_key", sa.String(length=255), nullable=False),
            sa.Column("event_type", sa.String(length=64), nullable=False),
            sa.Column("channel", sa.String(length=32), nullable=False),
            sa.Column("severity", sa.String(length=16), nullable=False, server_default="medium"),
            sa.Column("object_type", sa.String(length=64), nullable=False, server_default=""),
            sa.Column("object_id", sa.String(length=128), nullable=False, server_default=""),
            sa.Column("external_ref", sa.String(length=128), nullable=True),
            sa.Column("status", sa.String(length=16), nullable=False, server_default="delivered"),
            sa.Column("http_status", sa.Integer(), nullable=True),
            sa.Column("error_message", sa.Text(), nullable=False, server_default=""),
            sa.Column("payload_json", sa.Text(), nullable=False, server_default="{}"),
            sa.Column("attempts", sa.Integer(), nullable=False, server_default="1"),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("delivered_at", sa.DateTime(timezone=True), nullable=True),
            sa.UniqueConstraint("channel", "event_key", name="uq_delivery_channel_event"),
        )
        op.create_index("ix_integration_deliveries_event_key", "integration_deliveries", ["event_key"])
        op.create_index("ix_integration_deliveries_event_type", "integration_deliveries", ["event_type"])
        op.create_index("ix_integration_deliveries_channel", "integration_deliveries", ["channel"])
        op.create_index("ix_integration_deliveries_status", "integration_deliveries", ["status"])
        op.create_index("ix_integration_deliveries_created_at", "integration_deliveries", ["created_at"])


def downgrade() -> None:
    op.drop_table("integration_deliveries")
    op.drop_table("background_jobs")
    op.drop_table("audit_schedules")
    with op.batch_alter_table("finding_cases") as batch_op:
        batch_op.drop_column("external_ticket_url")
        batch_op.drop_column("external_ticket_ref")
    with op.batch_alter_table("scans") as batch_op:
        batch_op.drop_index("ix_scans_run_id")
        batch_op.drop_column("duration_ms")
        batch_op.drop_column("run_id")
