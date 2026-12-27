"""Pydantic-схемы API."""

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


class LocalScanRunRequest(BaseModel):
    """Запуск встроенного движка linux-audit по корню системы или фикстуре."""

    root: str = "/"
    hostname_override: str | None = None
    environment: str = "production"
    role: str = "linux-server"
    os_name: str = "Ubuntu Linux"
    ip_address: str | None = None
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


class PolicyExceptionCreate(BaseModel):
    server_id: int | None = None
    hostname: str | None = None
    check_id: str = Field(..., min_length=2, max_length=64)
    reason: str = Field(..., min_length=5, max_length=2000)
    approved_by: str = Field(..., min_length=2, max_length=128)
    ticket_ref: str | None = Field(default=None, max_length=128)
    expires_at: datetime


class PolicyExceptionUpdate(BaseModel):
    reason: str | None = Field(default=None, min_length=5, max_length=2000)
    expires_at: datetime | None = None
    status: Literal["active", "revoked"] | None = None


class PolicyExceptionOut(BaseModel):
    id: int
    server_id: int | None
    hostname: str | None
    check_id: str
    reason: str
    approved_by: str
    ticket_ref: str | None
    created_at: datetime
    expires_at: datetime
    status: str
    effective_state: Literal["active", "expired", "revoked"]
    revoked_at: datetime | None


class DashboardStatsOut(BaseModel):
    servers_count: int
    checks_count: int
    compliance_pct: int
    critical_findings: int
    remediated_findings: int
    expired_exceptions: int
    active_exceptions: int
    total_scans: int
    open_findings_by_severity: dict[str, int]
    category_compliance: list[dict[str, Any]]
    recent_drift: list[DriftEventOut]
    top_failing_checks: list[dict[str, Any]]
    has_demo_data: bool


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
