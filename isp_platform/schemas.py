"""Pydantic-схемы API (v1.0 совместимые + расширения v1.1)."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field


class ServerMetadata(BaseModel):
    hostname: str | None = None
    environment: str = "production"
    role: str = "linux-server"
    os_name: str = "Ubuntu Linux"
    ip_address: str | None = None
    tags: str = ""


class ScanIngestRequest(BaseModel):
    """Загрузка JSON-отчёта, сформированного linux-audit."""

    report: dict[str, Any]
    server: ServerMetadata | None = None
    scanned_at: datetime | None = None
    is_demo: bool = False
    run_id: str | None = Field(default=None, max_length=128)


class LocalScanRunRequest(BaseModel):
    """Запуск встроенного движка linux-audit по корню системы или фикстуре."""

    root: str = "/"
    hostname_override: str | None = None
    environment: str = "production"
    role: str = "linux-server"
    os_name: str = "Ubuntu Linux"
    ip_address: str | None = None
    tags: str = ""
    run_id: str | None = Field(default=None, max_length=128)
    only: list[str] | None = None
    skip: list[str] | None = None
    min_severity: Literal["low", "medium", "high", "critical"] | None = None


class FindingOut(BaseModel):
    id: int
    scan_id: int
    server_id: int
    hostname: str
    check_id: str
    title: str
    category: str
    cis: str
    cis_title: str
    severity: str
    status: str
    effective_status: str
    waived_by_exception_id: int | None = None
    found: str
    remediation: str
    rationale: str
    mitre: list[str]
    mitre_names: list[str]
    # Жизненный цикл задачи (v1.1)
    case_id: int | None = None
    task_status: str = "open"
    assignee: str | None = None
    due_at: datetime | None = None
    is_overdue: bool = False
    reopened_count: int = 0
    decision_reason: str = ""
    decision_author: str = ""


class FindingHistoryOut(BaseModel):
    id: int
    case_id: int
    actor_id: str
    old_status: str | None
    new_status: str
    check_status: str | None
    comment: str
    scan_id: int | None
    created_at: datetime


class FindingCaseOut(BaseModel):
    id: int
    server_id: int
    hostname: str
    environment: str
    check_id: str
    title: str
    category: str
    severity: str
    latest_check_status: str
    task_status: str
    owner_user_id: int | None = None
    assignee: str | None = None
    decision_reason: str = ""
    decision_author: str = ""
    opened_at: datetime
    due_at: datetime
    resolved_at: datetime | None = None
    reopened_count: int = 0
    is_overdue: bool = False
    escalated_at: datetime | None = None
    last_notified_at: datetime | None = None
    updated_at: datetime
    history: list[FindingHistoryOut] = Field(default_factory=list)


class FindingCaseUpdateRequest(BaseModel):
    task_status: Literal[
        "open",
        "in_progress",
        "pending_verification",
        "resolved",
        "accepted_risk",
        "false_positive",
        "reopened",
    ] | None = None
    assignee: str | None = Field(default=None, max_length=128)
    owner_user_id: int | None = None
    comment: str = Field(default="", max_length=2000)
    reason: str = Field(default="", max_length=2000)


class SlaPolicyOut(BaseModel):
    critical_hours: int
    high_hours: int
    medium_hours: int
    low_hours: int
    escalation_manager: str
    exception_reminder_hours: int
    updated_by: str
    updated_at: datetime


class SlaPolicyUpdateRequest(BaseModel):
    critical_hours: int = Field(ge=1, le=8760)
    high_hours: int = Field(ge=1, le=8760)
    medium_hours: int = Field(ge=1, le=8760)
    low_hours: int = Field(ge=1, le=8760)
    escalation_manager: str = Field(min_length=2, max_length=255)
    exception_reminder_hours: int = Field(default=72, ge=1, le=720)


class NotificationEventOut(BaseModel):
    id: int
    event_type: str
    recipient: str
    subject: str
    message: str
    object_type: str
    object_id: str
    status: str
    created_at: datetime


class DriftEventOut(BaseModel):
    id: int
    server_id: int
    hostname: str
    prev_scan_id: int
    curr_scan_id: int
    check_id: str
    title: str
    category: str
    severity: str
    old_status: str | None
    new_status: str | None
    old_found: str
    new_found: str
    change_type: str
    detected_at: datetime


class ScanSummaryOut(BaseModel):
    id: int
    server_id: int
    hostname: str
    tool: str
    version: str
    root: str
    generated_at: str
    scanned_at: datetime
    raw_score: int
    effective_score: int
    total_checks: int
    pass_count: int
    fail_count: int
    warn_count: int
    skip_count: int
    waived_count: int = 0
    privileged: bool
    is_demo: bool
    run_id: str | None = None
    deduplicated: bool = False
    duration_ms: int | None = None
    drift_summary: dict[str, int] = Field(default_factory=dict)


class ScanDetailOut(ScanSummaryOut):
    notes: list[str] = Field(default_factory=list)
    findings: list[FindingOut] = Field(default_factory=list)


class ServerSummaryOut(BaseModel):
    id: int
    hostname: str
    environment: str
    role: str
    os_name: str
    ip_address: str | None
    tags: str
    scans_count: int
    latest_scan_id: int | None
    latest_scanned_at: datetime | None
    raw_score: int | None
    effective_score: int | None
    critical_open: int = 0
    high_open: int = 0
    medium_open: int = 0
    low_open: int = 0
    waived_count: int = 0
    score_delta: int | None = None
    fail_count: int = 0
    warn_count: int = 0
    pass_count: int = 0
    open_cases_count: int = 0
    overdue_cases_count: int = 0
    is_demo: bool = False
    # Закреплённые Infrastructure Owner. Заполняется только для тех, кому разрешено видеть ответственных;
    # None означает «скрыто для текущего пользователя», [] — «ответственный не назначен».
    owners: list[str] | None = None


class ExceptionHistoryOut(BaseModel):
    id: int
    exception_id: int
    action: str
    actor_id: str
    reason: str
    old_expires_at: datetime | None = None
    new_expires_at: datetime | None = None
    created_at: datetime


class PolicyExceptionCreate(BaseModel):
    server_id: int | None = None
    hostname: str | None = None
    check_id: str = Field(..., min_length=2, max_length=64)
    reason: str = Field(..., min_length=5, max_length=2000)
    approved_by: str = Field(default="", max_length=128)
    ticket_ref: str | None = Field(default=None, max_length=128)
    resource_owner: str = Field(default="", max_length=128)
    approver_username: str | None = Field(default=None, max_length=128)
    approver_user_id: int | None = None
    compensating_controls: str = Field(default="", max_length=2000)
    jira_url: str | None = Field(default=None, max_length=512)
    expires_at: datetime


class PolicyExceptionUpdate(BaseModel):
    reason: str | None = Field(default=None, min_length=5, max_length=2000)
    expires_at: datetime | None = None
    status: Literal["active", "revoked"] | None = None
    change_reason: str = Field(default="", max_length=2000)
    compensating_controls: str | None = Field(default=None, max_length=2000)
    jira_url: str | None = Field(default=None, max_length=512)


class PolicyExceptionDecisionRequest(BaseModel):
    reason: str = Field(default="", max_length=2000)


class PolicyExceptionOut(BaseModel):
    id: int
    server_id: int | None
    hostname: str | None
    check_id: str
    reason: str
    approved_by: str
    ticket_ref: str | None
    resource_owner: str = ""
    requested_by: str = ""
    requested_by_user_id: int | None = None
    approver_username: str | None = None
    approver_user_id: int | None = None
    compensating_controls: str = ""
    jira_url: str | None = None
    approval_status: str = "approved"
    approved_at: datetime | None = None
    rejected_by: str | None = None
    rejected_at: datetime | None = None
    rejection_reason: str | None = None
    revoked_by: str | None = None
    revocation_reason: str | None = None
    created_at: datetime
    expires_at: datetime
    status: str
    effective_state: Literal["pending", "active", "expired", "rejected", "revoked"]
    revoked_at: datetime | None = None
    history: list[ExceptionHistoryOut] = Field(default_factory=list)


class DashboardStatsOut(BaseModel):
    servers_count: int
    scans_count: int
    rules_count: int = 138
    checks_count: int = 138
    real_scans_count: int = 0
    demo_scans_count: int = 0
    has_demo_data: bool = False
    has_real_data: bool = False
    data_source: str = "all"
    period_days: int = 30
    compliance_pct: int = 0
    raw_compliance_pct: int = 0
    critical_findings: int = 0
    total_scans: int = 0
    open_findings_by_severity: dict[str, int] = Field(default_factory=dict)
    avg_raw_score: int | None
    avg_effective_score: int | None
    score_delta: int | None = None
    critical_open: int
    high_open: int
    medium_open: int
    low_open: int
    remediated_findings: int
    resolved_cases_count: int = 0
    active_exceptions: int
    pending_exceptions: int = 0
    expired_exceptions: int
    open_cases_count: int = 0
    overdue_cases_count: int = 0
    stale_servers_count: int = 0
    mttr_hours: float | None = None
    mttr_resolved_sample_size: int = 0
    mttr_explanation: str = ""
    severity_distribution: dict[str, int] = Field(default_factory=dict)
    trend_series: list[dict[str, Any]] = Field(default_factory=list)
    environment_breakdown: list[dict[str, Any]] = Field(default_factory=list)
    problem_servers: list[dict[str, Any]] = Field(default_factory=list)
    category_compliance: list[dict[str, Any]]
    recent_drift: list[DriftEventOut]
    top_failing_checks: list[dict[str, Any]]


class CheckCatalogItemOut(BaseModel):
    id: str
    title: str
    category: str
    cis: str
    cis_title: str
    severity: str
    mitre: list[str]
    mitre_names: list[str]
    rationale: str


# --- Auth, Users, Service Accounts, Audit Log ---

class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=128)
    password: str = Field(min_length=1, max_length=256)


class AuthMeOut(BaseModel):
    authenticated: bool
    auth_method: str
    actor_id: str
    user_id: int | None = None
    username: str
    display_name: str
    role: str
    role_label: str
    permissions: list[str]
    assigned_server_ids: list[int] | None = None
    oidc_enabled: bool
    local_auth_enabled: bool
    auth_required: bool
    csrf_token: str | None = None


class UserCreateRequest(BaseModel):
    username: str = Field(min_length=2, max_length=128)
    email: str = Field(default="", max_length=255)
    display_name: str = Field(default="", max_length=255)
    role: Literal[
        "administrator",
        "security_analyst",
        "security_auditor",
        "read_only",
        "infrastructure_owner",
    ] = "read_only"
    password: str | None = Field(default=None, min_length=6, max_length=256)
    assigned_server_ids: list[int] = Field(default_factory=list)


class UserUpdateRequest(BaseModel):
    email: str | None = Field(default=None, max_length=255)
    display_name: str | None = Field(default=None, max_length=255)
    role: Literal[
        "administrator",
        "security_analyst",
        "security_auditor",
        "read_only",
        "infrastructure_owner",
    ] | None = None
    is_active: bool | None = None
    password: str | None = Field(default=None, min_length=6, max_length=256)
    assigned_server_ids: list[int] | None = None


class UserOut(BaseModel):
    id: int
    username: str
    email: str
    display_name: str
    role: str
    role_label: str
    is_active: bool
    assigned_server_ids: list[int]
    assigned_hostnames: list[str]
    created_at: datetime
    updated_at: datetime


class ServiceAccountCreateRequest(BaseModel):
    name: str = Field(min_length=2, max_length=128)
    description: str = Field(default="", max_length=255)
    scopes: list[str] = Field(min_length=1)
    allowed_server_ids: list[int] = Field(default_factory=list)
    expires_at: datetime | None = None


class ServiceAccountOut(BaseModel):
    id: int
    name: str
    description: str
    scopes: list[str]
    allowed_server_ids: list[int]
    token_prefix: str
    is_active: bool
    created_by: str
    created_at: datetime
    expires_at: datetime | None = None
    last_used_at: datetime | None = None
    revoked_at: datetime | None = None


class ServiceAccountCreatedOut(ServiceAccountOut):
    token: str


class AuditLogOut(BaseModel):
    id: int
    timestamp: datetime
    actor_id: str
    actor_role: str
    action: str
    object_type: str
    object_id: str
    result: str
    request_id: str
    details: dict[str, Any]


# --- v1.2: Планировщик, очередь задач, свежесть данных ---

class AuditScheduleCreate(BaseModel):
    name: str = Field(..., min_length=2, max_length=128)
    target_type: Literal["server", "group", "sla_check", "exception_expiry", "stale_check"] = "server"
    server_id: int | None = None
    target_group: str | None = Field(default=None, max_length=128)
    cron_expr: str = Field(default="", max_length=64)
    interval_minutes: int = Field(default=1440, ge=1, le=43200)
    timezone: str = Field(default="Europe/Moscow", min_length=2, max_length=64)
    enabled: bool = True
    max_retries: int = Field(default=3, ge=0, le=10)
    backoff_seconds: int = Field(default=60, ge=1, le=86400)


class AuditScheduleUpdate(BaseModel):
    cron_expr: str | None = Field(default=None, max_length=64)
    interval_minutes: int | None = Field(default=None, ge=1, le=43200)
    timezone: str | None = Field(default=None, min_length=2, max_length=64)
    enabled: bool | None = None
    max_retries: int | None = Field(default=None, ge=0, le=10)
    backoff_seconds: int | None = Field(default=None, ge=1, le=86400)


class AuditScheduleOut(BaseModel):
    id: int
    name: str
    target_type: str
    server_id: int | None
    server_hostname: str | None = None
    target_group: str | None
    cron_expr: str
    interval_minutes: int
    timezone: str
    enabled: bool
    max_retries: int
    backoff_seconds: int
    next_run_at: datetime | None
    next_run_local: str | None = None
    last_run_at: datetime | None
    last_success_at: datetime | None
    last_status: str
    last_error: str
    created_by: str
    created_at: datetime


class BackgroundJobCreate(BaseModel):
    job_type: Literal["audit_scan", "sla_check", "exception_expiry", "stale_check", "ansible_collect"]
    server_id: int | None = None
    target_group: str | None = Field(default=None, max_length=128)
    run_id: str | None = Field(default=None, max_length=128)
    max_retries: int = Field(default=3, ge=0, le=10)
    backoff_seconds: int = Field(default=60, ge=1, le=86400)
    payload: dict[str, Any] = Field(default_factory=dict)


class BackgroundJobOut(BaseModel):
    id: int
    run_id: str
    job_type: str
    schedule_id: int | None
    server_id: int | None
    server_hostname: str | None = None
    target_group: str | None
    status: str
    attempt: int
    max_retries: int
    backoff_seconds: int
    scheduled_for: datetime
    started_at: datetime | None
    finished_at: datetime | None
    payload: dict[str, Any] = Field(default_factory=dict)
    result: dict[str, Any] = Field(default_factory=dict)
    node_statuses: list[dict[str, Any]] = Field(default_factory=list)
    error_message: str
    created_by: str
    created_at: datetime


class ServerFreshnessOut(BaseModel):
    server_id: int
    hostname: str
    environment: str
    is_demo: bool
    last_success_at: datetime | None
    hours_since_last_scan: float | None
    is_stale: bool
    stale_threshold_hours: int
    failure_count: int
    recent_failures: list[dict[str, Any]] = Field(default_factory=list)


# --- v1.2: Интеграции и SIEM ---

class IntegrationChannelStatusOut(BaseModel):
    channel: str
    enabled: bool
    configured: bool
    target_summary: str
    delivered_count: int = 0
    failed_count: int = 0


class IntegrationDeliveryOut(BaseModel):
    id: int
    event_key: str
    event_type: str
    channel: str
    severity: str
    object_type: str
    object_id: str
    external_ref: str | None
    status: str
    http_status: int | None
    error_message: str
    payload: dict[str, Any] = Field(default_factory=dict)
    attempts: int
    created_at: datetime
    delivered_at: datetime | None


class IntegrationTestDispatchRequest(BaseModel):
    event_type: Literal[
        "critical_finding",
        "score_drop",
        "reopened_finding",
        "sla_overdue",
        "exception_expiring",
        "scan_error",
        "stale_server",
    ] = "critical_finding"
    event_key: str | None = Field(default=None, max_length=200)
    severity: Literal["critical", "high", "medium", "low"] = "critical"
    hostname: str = Field(default="demo-host.prod", max_length=255)
    environment: str = Field(default="production", max_length=64)
    check_id: str = Field(default="SSH-01", max_length=64)
    case_id: int | None = None
    summary: str = Field(default="Тестовое событие безопасности", min_length=3, max_length=500)
