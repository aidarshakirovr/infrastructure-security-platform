"""Дашборд и каталог проверок CIS / MITRE (с учётом RBAC)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from linux_audit.checks.registry import load_checks
from sqlalchemy.orm import Session

from isp_platform.auth import Principal, require_permission
from isp_platform.database import get_db
from isp_platform.schemas import CheckCatalogItemOut, DashboardStatsOut
from isp_platform.services.dashboard_service import get_dashboard_stats

router = APIRouter(prefix="/api/v1", tags=["dashboard"])


@router.get("/dashboard/stats", response_model=DashboardStatsOut)
def read_dashboard_stats(
    principal: Principal = Depends(require_permission("servers:read")),
    db: Session = Depends(get_db),
) -> DashboardStatsOut:
    return get_dashboard_stats(db, scoped_server_ids=principal.scoped_server_ids)


@router.get("/catalog", response_model=list[CheckCatalogItemOut])
def read_check_catalog(
    category: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    search: str | None = Query(default=None),
    _principal: Principal = Depends(require_permission("servers:read")),
) -> list[CheckCatalogItemOut]:
    specs = load_checks()
    out: list[CheckCatalogItemOut] = []
    q = (search or "").strip().lower()
    for s in specs:
        if category and s.category.lower() != category.lower():
            continue
        if severity and s.severity.lower() != severity.lower():
            continue
        if q and not any(q in field.lower() for field in (s.id, s.title, s.cis, s.cis_title, s.category)):
            continue
        out.append(
            CheckCatalogItemOut(
                id=s.id,
                title=s.title,
                category=s.category,
                cis=s.cis,
                cis_title=s.cis_title,
                severity=s.severity,
                mitre=list(s.mitre),
                mitre_names=list(s.mitre_names),
                rationale=s.rationale,
            )
        )
    return out
