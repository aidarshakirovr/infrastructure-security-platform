"""Дашборд мониторинга (7/30/90 дней, среды, демо/рабочие) и каталог проверок CIS / MITRE."""

from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from linux_audit.checks.registry import load_checks
from sqlalchemy.orm import Session

from isp_platform.auth import Principal, assert_server_access, require_permission
from isp_platform.database import get_db
from isp_platform.schemas import CheckCatalogItemOut, DashboardStatsOut
from isp_platform.services.dashboard_service import get_dashboard_stats

router = APIRouter(prefix="/api/v1", tags=["dashboard"])


@router.get("/dashboard/stats", response_model=DashboardStatsOut)
def read_dashboard_stats(
    request: Request,
    period_days: int = Query(default=30),
    environment: str | None = Query(default=None),
    data_source: Literal["all", "real", "demo"] = Query(default="all"),
    search: str | None = Query(default=None),
    server_id: int | None = Query(default=None),
    stale_hours: int | None = Query(default=None, ge=1, le=720),
    principal: Principal = Depends(require_permission("servers:read")),
    db: Session = Depends(get_db),
) -> DashboardStatsOut:
    if period_days not in (7, 30, 90):
        raise HTTPException(status_code=422, detail="period_days должен быть равен 7, 30 или 90")
    if server_id is not None:
        assert_server_access(principal, server_id, db=db, request=request)
    return get_dashboard_stats(
        db,
        scoped_server_ids=principal.scoped_server_ids,
        period_days=period_days,
        environment=environment,
        data_source=data_source,
        search=search,
        server_id=server_id,
        stale_hours=stale_hours,
        viewer=principal,
    )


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
