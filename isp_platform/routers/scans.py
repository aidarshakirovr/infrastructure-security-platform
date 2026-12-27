"""Приём отчётов linux-audit, запуск проверок, история, diff и рекомендации."""

from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from linux_audit.models import SEVERITY_ORDER, Status

from isp_platform.auth import require_api_token
from isp_platform.config import settings
from isp_platform.database import get_db
from isp_platform.models import DriftEvent, Scan, Server
from isp_platform.schemas import (
    DriftEventOut,
    LocalScanRunRequest,
    ScanDetailOut,
    ScanIngestRequest,
    ScanSummaryOut,
)
from isp_platform.services.audit_service import (
    compute_effective_score_for_findings,
    get_scan_detail,
    ingest_report,
    run_local_audit_and_ingest,
    serialize_drift,
    serialize_finding,
)
from isp_platform.services.exception_service import ensure_utc, get_active_exception_lookup

router = APIRouter(prefix="/api/v1/scans", tags=["scans"])


@router.post("/ingest", response_model=ScanSummaryOut, status_code=201, dependencies=[Depends(require_api_token)])
def api_ingest_scan(payload: ScanIngestRequest, db: Session = Depends(get_db)) -> ScanSummaryOut:
    try:
        return ingest_report(
            db,
            report_data=payload.report,
            server_meta=payload.server,
            scanned_at=payload.scanned_at,
            is_demo=payload.is_demo,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.post("/run", response_model=ScanSummaryOut, status_code=201, dependencies=[Depends(require_api_token)])
def api_run_local_scan(payload: LocalScanRunRequest, db: Session = Depends(get_db)) -> ScanSummaryOut:
    if not settings.allow_local_scan:
        raise HTTPException(status_code=403, detail="Локальный запуск проверок отключён настройками")
    root_path = Path(payload.root)
    if not root_path.exists() or not root_path.is_dir():
        raise HTTPException(status_code=400, detail=f"Указанный корень не существует: {payload.root}")
    try:
        return run_local_audit_and_ingest(db, payload)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.get("", response_model=list[ScanSummaryOut])
def list_scans(
    server_id: int | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
) -> list[ScanSummaryOut]:
    stmt = (
        select(Scan)
        .options(selectinload(Scan.findings))
        .order_by(Scan.scanned_at.desc(), Scan.id.desc())
        .limit(limit)
    )
    if server_id is not None:
        stmt = stmt.where(Scan.server_id == server_id)
    scans = db.scalars(stmt).all()
    servers = {s.id: s.hostname for s in db.scalars(select(Server)).all()}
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
                hostname=servers.get(sc.server_id, f"server-{sc.server_id}"),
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


@router.get("/{scan_id}", response_model=ScanDetailOut)
def read_scan(scan_id: int, db: Session = Depends(get_db)) -> ScanDetailOut:
    detail = get_scan_detail(db, scan_id)
    if not detail:
        raise HTTPException(status_code=404, detail="Скан не найден")
    return detail


@router.get("/{scan_id}/diff", response_model=list[DriftEventOut])
def read_scan_diff(scan_id: int, db: Session = Depends(get_db)) -> list[DriftEventOut]:
    scan = db.get(Scan, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Скан не найден")
    drifts = db.scalars(
        select(DriftEvent).where(DriftEvent.curr_scan_id == scan_id).order_by(DriftEvent.id.asc())
    ).all()
    servers = {s.id: s.hostname for s in db.scalars(select(Server)).all()}
    return [serialize_drift(d, servers) for d in drifts]


@router.get("/{scan_id}/remediation")
def read_scan_remediation(scan_id: int, db: Session = Depends(get_db)) -> dict:
    scan = db.scalar(select(Scan).options(selectinload(Scan.findings)).where(Scan.id == scan_id))
    if not scan:
        raise HTTPException(status_code=404, detail="Скан не найден")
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

    items.sort(key=lambda x: (-SEVERITY_ORDER.get(x.severity, 0), x.check_id))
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
