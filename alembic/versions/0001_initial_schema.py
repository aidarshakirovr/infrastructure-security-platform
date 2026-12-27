"""Baseline schema for Infrastructure Security Platform v1.0.0.

Идемпотентная базовая миграция: корректно накатывается как на пустую БД,
так и на существующую БД, созданную ранее через SQLAlchemy Base.metadata.create_all().

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-12-27
"""

from __future__ import annotations

import sqlalchemy as sa

from alembic import op

revision = "0001_initial_schema"
down_revision = None
branch_labels = None
depends_on = None


def _existing_tables() -> set[str]:
    bind = op.get_bind()
    return set(sa.inspect(bind).get_table_names())


def _existing_indexes(table_name: str) -> set[str]:
    bind = op.get_bind()
    return {idx["name"] for idx in sa.inspect(bind).get_indexes(table_name) if idx.get("name")}


def upgrade() -> None:
    tables = _existing_tables()

    if "servers" not in tables:
        op.create_table(
            "servers",
            sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
            sa.Column("hostname", sa.String(length=255), nullable=False),
            sa.Column("environment", sa.String(length=64), nullable=False, server_default="production"),
            sa.Column("role", sa.String(length=64), nullable=False, server_default="linux-server"),
            sa.Column("os_name", sa.String(length=128), nullable=False, server_default="Ubuntu Linux"),
            sa.Column("ip_address", sa.String(length=64), nullable=True),
            sa.Column("tags", sa.String(length=255), nullable=False, server_default=""),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
            sa.UniqueConstraint("hostname", name="uq_servers_hostname"),
        )
    if "ix_servers_hostname" not in _existing_indexes("servers"):
        op.create_index("ix_servers_hostname", "servers", ["hostname"], unique=True)

    if "scans" not in tables:
        op.create_table(
            "scans",
            sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
            sa.Column("server_id", sa.Integer(), sa.ForeignKey("servers.id", ondelete="CASCADE"), nullable=False),
            sa.Column("tool", sa.String(length=64), nullable=False, server_default="linux-audit"),
            sa.Column("version", sa.String(length=32), nullable=False, server_default="1.0.0"),
            sa.Column("root", sa.String(length=512), nullable=False, server_default="/"),
            sa.Column("generated_at", sa.String(length=64), nullable=False, server_default=""),
            sa.Column("scanned_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("raw_score", sa.Integer(), nullable=False, server_default="0"),
            sa.Column("total_checks", sa.Integer(), nullable=False, server_default="0"),
            sa.Column("pass_count", sa.Integer(), nullable=False, server_default="0"),
            sa.Column("fail_count", sa.Integer(), nullable=False, server_default="0"),
            sa.Column("warn_count", sa.Integer(), nullable=False, server_default="0"),
            sa.Column("skip_count", sa.Integer(), nullable=False, server_default="0"),
            sa.Column("privileged", sa.Boolean(), nullable=False, server_default=sa.false()),
            sa.Column("notes_json", sa.Text(), nullable=False, server_default="[]"),
            sa.Column("is_demo", sa.Boolean(), nullable=False, server_default=sa.false()),
        )
    scan_idx = _existing_indexes("scans")
    if "ix_scans_server_id" not in scan_idx:
        op.create_index("ix_scans_server_id", "scans", ["server_id"])
    if "ix_scans_scanned_at" not in scan_idx:
        op.create_index("ix_scans_scanned_at", "scans", ["scanned_at"])

    if "findings" not in tables:
        op.create_table(
            "findings",
            sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
            sa.Column("scan_id", sa.Integer(), sa.ForeignKey("scans.id", ondelete="CASCADE"), nullable=False),
            sa.Column("server_id", sa.Integer(), sa.ForeignKey("servers.id", ondelete="CASCADE"), nullable=False),
            sa.Column("check_id", sa.String(length=64), nullable=False),
            sa.Column("title", sa.String(length=255), nullable=False),
            sa.Column("category", sa.String(length=64), nullable=False),
            sa.Column("cis", sa.String(length=64), nullable=False, server_default=""),
            sa.Column("cis_title", sa.String(length=255), nullable=False, server_default=""),
            sa.Column("severity", sa.String(length=16), nullable=False),
            sa.Column("status", sa.String(length=16), nullable=False),
            sa.Column("found", sa.Text(), nullable=False, server_default=""),
            sa.Column("remediation", sa.Text(), nullable=False, server_default=""),
            sa.Column("rationale", sa.Text(), nullable=False, server_default=""),
            sa.Column("mitre_json", sa.Text(), nullable=False, server_default="[]"),
            sa.Column("mitre_names_json", sa.Text(), nullable=False, server_default="[]"),
        )
    find_idx = _existing_indexes("findings")
    for idx_name, cols in (
        ("ix_findings_scan_id", ["scan_id"]),
        ("ix_findings_server_id", ["server_id"]),
        ("ix_findings_check_id", ["check_id"]),
        ("ix_findings_category", ["category"]),
        ("ix_findings_severity", ["severity"]),
        ("ix_findings_status", ["status"]),
        ("ix_findings_scan_status_sev", ["scan_id", "status", "severity"]),
        ("ix_findings_server_check", ["server_id", "check_id"]),
    ):
        if idx_name not in find_idx:
            op.create_index(idx_name, "findings", cols)

    if "drift_events" not in tables:
        op.create_table(
            "drift_events",
            sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
            sa.Column("server_id", sa.Integer(), sa.ForeignKey("servers.id", ondelete="CASCADE"), nullable=False),
            sa.Column("prev_scan_id", sa.Integer(), sa.ForeignKey("scans.id", ondelete="CASCADE"), nullable=False),
            sa.Column("curr_scan_id", sa.Integer(), sa.ForeignKey("scans.id", ondelete="CASCADE"), nullable=False),
            sa.Column("check_id", sa.String(length=64), nullable=False),
            sa.Column("title", sa.String(length=255), nullable=False, server_default=""),
            sa.Column("category", sa.String(length=64), nullable=False, server_default=""),
            sa.Column("severity", sa.String(length=16), nullable=False, server_default="medium"),
            sa.Column("old_status", sa.String(length=16), nullable=True),
            sa.Column("new_status", sa.String(length=16), nullable=True),
            sa.Column("old_found", sa.Text(), nullable=False, server_default=""),
            sa.Column("new_found", sa.Text(), nullable=False, server_default=""),
            sa.Column("change_type", sa.String(length=32), nullable=False),
            sa.Column("detected_at", sa.DateTime(timezone=True), nullable=False),
        )
    drift_idx = _existing_indexes("drift_events")
    for idx_name, cols in (
        ("ix_drift_events_server_id", ["server_id"]),
        ("ix_drift_events_curr_scan_id", ["curr_scan_id"]),
        ("ix_drift_events_check_id", ["check_id"]),
        ("ix_drift_events_change_type", ["change_type"]),
        ("ix_drift_events_detected_at", ["detected_at"]),
    ):
        if idx_name not in drift_idx:
            op.create_index(idx_name, "drift_events", cols)

    if "policy_exceptions" not in tables:
        op.create_table(
            "policy_exceptions",
            sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
            sa.Column("server_id", sa.Integer(), sa.ForeignKey("servers.id", ondelete="CASCADE"), nullable=True),
            sa.Column("check_id", sa.String(length=64), nullable=False),
            sa.Column("reason", sa.Text(), nullable=False),
            sa.Column("approved_by", sa.String(length=128), nullable=False),
            sa.Column("ticket_ref", sa.String(length=128), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("status", sa.String(length=16), nullable=False, server_default="active"),
            sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        )
    exc_idx = _existing_indexes("policy_exceptions")
    for idx_name, cols in (
        ("ix_policy_exceptions_server_id", ["server_id"]),
        ("ix_policy_exceptions_check_id", ["check_id"]),
        ("ix_policy_exceptions_expires_at", ["expires_at"]),
        ("ix_policy_exceptions_status", ["status"]),
    ):
        if idx_name not in exc_idx:
            op.create_index(idx_name, "policy_exceptions", cols)


def downgrade() -> None:
    op.drop_table("policy_exceptions")
    op.drop_table("drift_events")
    op.drop_table("findings")
    op.drop_table("scans")
    op.drop_table("servers")
