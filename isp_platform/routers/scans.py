"""Приём отчётов linux-audit (ingest) и запуск локального сканирования с RBAC и журналом действий."""

from __future__ import annotations

import json
import socket

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from isp_platform.auth import Principal, assert_server_access, require_permission
from isp_platform.config import settings
from isp_platform.database import get_db
from isp_platform.models import Scan, Server
from isp_platform.schemas import LocalScanRunRequest, ScanDetailOut, ScanIngestRequest, ScanSummaryOut
from isp_platform.services.audit_log_service import record_audit_event
from isp_platform.services.audit_service import (
    compute_effective_score_for_findings,
    ingest_report,
    run_local_audit_and_ingest,
    serialize_finding,
)
from isp_platform.services.exception_service import ensure_utc, get_active_exception_lookup

router = APIRouter(prefix="/api/v1/scans", tags=["scans"])


@router.post("/ingest", response_model=ScanSummaryOut, status_code=201)
def ingest_scan_report(
    payload: ScanIngestRequest,
    request: Request,
    response: Response,
    principal: Principal = Depends(require_permission("scans:ingest", is_write=True)),
    db: Session = Depends(get_db),
) -> ScanSummaryOut:
    # Если у субъекта ограниченный список серверов, проверяем привязку строго (пустой hostname тоже запрещён)
    hostname = (
        payload.server.hostname if payload.server and payload.server.hostname else payload.report.get("hostname")
    )
    hostname_str = str(hostname).strip() if hostname else ""
    if principal.is_server_scoped:
        existing = db.scalar(select(Server).where(Server.hostname == hostname_str)) if hostname_str else None
        if not hostname_str or existing is None or not principal.can_access_server(existing.id):
            record_audit_event(
                db,
                actor_id=principal.actor_id,
                actor_role=principal.role,
                action="scan.ingest",
                object_type="server",
                object_id=str(hostname),
                result="denied",
                request=request,
            )
            raise HTTPException(status_code=403, detail="Загрузка отчёта для этого сервера запрещена")

    try:
        res = ingest_report(
            db,
            payload.report,
            server_meta=payload.server,
            scanned_at=payload.scanned_at,
            is_demo=payload.is_demo,
            actor_id=principal.actor_id,
            run_id=payload.run_id,
        )
    except ValueError as exc:
        record_audit_event(
            db,
            actor_id=principal.actor_id,
            actor_role=principal.role,
            action="scan.ingest",
            object_type="scan",
            object_id=str(hostname or "unknown"),
            result="failure",
            request=request,
            details={"error": str(exc)},
        )
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    record_audit_event(
        db,
        actor_id=principal.actor_id,
        actor_role=principal.role,
        action="scan.ingest",
        object_type="scan",
        object_id=str(res.id),
        result="success",
        request=request,
        details={"server_id": res.server_id, "hostname": res.hostname, "raw_score": res.raw_score, "deduplicated": res.deduplicated},
    )
    if res.deduplicated:
        response.headers["X-ISP-Deduplicated"] = "true"
    return res


@router.post("/run", response_model=ScanSummaryOut, status_code=201)
def run_local_scan(
    payload: LocalScanRunRequest,
    request: Request,
    principal: Principal = Depends(require_permission("scans:run", is_write=True)),
    db: Session = Depends(get_db),
) -> ScanSummaryOut:
    if not settings.allow_local_scan:
        raise HTTPException(status_code=403, detail="Локальный запуск сканирования отключён в настройках сервера")
    if principal.is_server_scoped:
        target_host = (payload.hostname_override or socket.gethostname() or "").strip()
        existing = db.scalar(select(Server).where(Server.hostname == target_host)) if target_host else None
        if not target_host or existing is None or not principal.can_access_server(existing.id):
            record_audit_event(
                db,
                actor_id=principal.actor_id,
                actor_role=principal.role,
                action="scan.run",
                object_type="server",
                object_id=target_host or "unknown",
                result="denied",
                request=request,
            )
            raise HTTPException(status_code=403, detail="Запуск сканирования для этого сервера запрещён")
    try:
        res = run_local_audit_and_ingest(db, payload, actor_id=principal.actor_id)
    except ValueError as exc:
        record_audit_event(
            db,
            actor_id=principal.actor_id,
            actor_role=principal.role,
            action="scan.run",
            object_type="scan",
            object_id=payload.hostname_override or payload.root,
            result="failure",
            request=request,
            details={"error": str(exc)},
        )
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    record_audit_event(
        db,
        actor_id=principal.actor_id,
        actor_role=principal.role,
        action="scan.run",
        object_type="scan",
        object_id=str(res.id),
        result="success",
        request=request,
        details={"server_id": res.server_id, "hostname": res.hostname, "raw_score": res.raw_score},
    )
    return res


@router.get("/{scan_id}", response_model=ScanDetailOut)
def get_scan_detail(
    scan_id: int,
    request: Request,
    principal: Principal = Depends(require_permission("servers:read")),
    db: Session = Depends(get_db),
) -> ScanDetailOut:
    scan = db.scalar(select(Scan).options(selectinload(Scan.findings)).where(Scan.id == scan_id))
    if not scan:
        raise HTTPException(status_code=404, detail="Скан не найден")
    assert_server_access(principal, scan.server_id, db=db, request=request)

    srv = db.get(Server, scan.server_id)
    hostname = srv.hostname if srv else f"server-{scan.server_id}"
    waiver_lookup = get_active_exception_lookup(db)
    eff_score, waived_count = compute_effective_score_for_findings(scan.findings, waiver_lookup)

    return ScanDetailOut(
        id=scan.id,
        server_id=scan.server_id,
        hostname=hostname,
        tool=scan.tool,
        version=scan.version,
        root=scan.root,
        generated_at=scan.generated_at,
        scanned_at=ensure_utc(scan.scanned_at),
        raw_score=scan.raw_score,
        effective_score=eff_score,
        total_checks=scan.total_checks,
        pass_count=scan.pass_count,
        fail_count=scan.fail_count,
        warn_count=scan.warn_count,
        skip_count=scan.skip_count,
        waived_count=waived_count,
        privileged=scan.privileged,
        is_demo=scan.is_demo,
        notes=json.loads(scan.notes_json or "[]"),
        findings=[serialize_finding(f, hostname, waiver_lookup) for f in scan.findings],
    )


@router.get("/{scan_id}/diff")
def read_scan_drift(
    scan_id: int,
    request: Request,
    principal: Principal = Depends(require_permission("drift:read")),
    db: Session = Depends(get_db),
):
    from isp_platform.models import DriftEvent
    from isp_platform.services.audit_service import serialize_drift

    scan = db.get(Scan, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Скан не найден")
    assert_server_access(principal, scan.server_id, db=db, request=request)
    drifts = db.scalars(
        select(DriftEvent).where(DriftEvent.curr_scan_id == scan_id).order_by(DriftEvent.id.asc())
    ).all()
    servers = {s.id: s.hostname for s in db.scalars(select(Server)).all()}
    return [serialize_drift(d, servers) for d in drifts]


@router.get("/{scan_id}/remediation")
def read_scan_remediation(
    scan_id: int,
    request: Request,
    principal: Principal = Depends(require_permission("servers:read")),
    db: Session = Depends(get_db),
) -> dict:
    from linux_audit.models import Status

    sev_order = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    scan = db.scalar(select(Scan).options(selectinload(Scan.findings)).where(Scan.id == scan_id))
    if not scan:
        raise HTTPException(status_code=404, detail="Скан не найден")
    assert_server_access(principal, scan.server_id, db=db, request=request)
    srv = db.get(Server, scan.server_id)
    hostname = srv.hostname if srv else f"server-{scan.server_id}"
    waiver_lookup = get_active_exception_lookup(db)

    items = []
    for f in scan.findings:
        if f.status not in (Status.FAIL.value, Status.WARN.value):
            continue
        ser = serialize_finding(f, hostname, waiver_lookup)
        if ser.effective_status == "WAIVED":
            continue
        items.append(ser)

    items.sort(key=lambda x: (-sev_order.get(x.severity, 0), x.check_id))
    return {
        "scan_id": scan.id,
        "hostname": hostname,
        "open_items_count": len(items),
        "recommendations": [
            {
                "check_id": x.check_id,
                "title": x.title,
                "category": x.category,
                "severity": x.severity,
                "status": x.status,
                "cis": x.cis,
                "cis_title": x.cis_title,
                "found": x.found,
                "remediation": x.remediation,
                "rationale": x.rationale,
                "mitre": x.mitre,
            }
            for x in items
        ],
    }
