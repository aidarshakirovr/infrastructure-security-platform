"""Серверы под контролем и история проверок (с учётом RBAC и server-level scoping)."""

from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from isp_platform.auth import Principal, assert_server_access, require_permission
from isp_platform.database import get_db
from isp_platform.models import DriftEvent, Scan, Server
from isp_platform.schemas import ScanSummaryOut, ServerSummaryOut
from isp_platform.services.audit_service import compute_effective_score_for_findings
from isp_platform.services.dashboard_service import get_server_summaries
from isp_platform.services.exception_service import ensure_utc, get_active_exception_lookup

router = APIRouter(prefix="/api/v1/servers", tags=["servers"])


@router.get("", response_model=list[ServerSummaryOut])
def list_servers(
    environment: str | None = Query(default=None),
    search: str | None = Query(default=None),
    data_source: Literal["all", "real", "demo"] = Query(default="all"),
    principal: Principal = Depends(require_permission("servers:read")),
    db: Session = Depends(get_db),
) -> list[ServerSummaryOut]:
    return get_server_summaries(
        db,
        environment=environment,
        search=search,
        scoped_server_ids=principal.scoped_server_ids,
        data_source=data_source,
        viewer=principal,
    )


@router.get("/{server_id}/history", response_model=list[ScanSummaryOut])
def server_scan_history(
    server_id: int,
    request: Request,
    principal: Principal = Depends(require_permission("servers:read")),
    db: Session = Depends(get_db),
) -> list[ScanSummaryOut]:
    # Сначала проверяем доступ к серверу, чтобы не раскрывать даже факт его существования чужому владельцу
    assert_server_access(principal, server_id, db=db, request=request)

    srv = db.get(Server, server_id)
    if not srv:
        raise HTTPException(status_code=404, detail="Сервер не найден")

    scans = db.scalars(
        select(Scan)
        .options(selectinload(Scan.findings))
        .where(Scan.server_id == server_id)
        .order_by(Scan.scanned_at.desc(), Scan.id.desc())
    ).all()

    waiver_lookup = get_active_exception_lookup(db)
    scan_ids = [s.id for s in scans]
    drifts = (
        db.scalars(select(DriftEvent).where(DriftEvent.curr_scan_id.in_(scan_ids))).all() if scan_ids else []
    )
    drift_by_scan: dict[int, dict[str, int]] = {}
    for d in drifts:
        bucket = drift_by_scan.setdefault(
            d.curr_scan_id, {"improved": 0, "regressed": 0, "config_changed": 0, "added": 0, "removed": 0}
        )
        if d.change_type in bucket:
            bucket[d.change_type] += 1

    out: list[ScanSummaryOut] = []
    for sc in scans:
        eff_score, waived_count = compute_effective_score_for_findings(sc.findings, waiver_lookup)
        out.append(
            ScanSummaryOut(
                id=sc.id,
                server_id=sc.server_id,
                hostname=srv.hostname,
                tool=sc.tool,
                version=sc.version,
                root=sc.root,
                generated_at=sc.generated_at,
                scanned_at=ensure_utc(sc.scanned_at),
                raw_score=sc.raw_score,
                effective_score=eff_score,
                total_checks=sc.total_checks,
                pass_count=sc.pass_count,
                fail_count=sc.fail_count,
                warn_count=sc.warn_count,
                skip_count=sc.skip_count,
                waived_count=waived_count,
                privileged=sc.privileged,
                is_demo=sc.is_demo,
                drift_summary=drift_by_scan.get(sc.id, {}),
            )
        )
    return out
