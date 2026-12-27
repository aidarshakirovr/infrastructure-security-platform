"""Нарушения и рекомендации по устранению."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from linux_audit.models import SEVERITY_ORDER

from isp_platform.database import get_db
from isp_platform.models import Scan, Server
from isp_platform.schemas import FindingOut
from isp_platform.services.audit_service import serialize_finding
from isp_platform.services.exception_service import get_active_exception_lookup

router = APIRouter(prefix="/api/v1/findings", tags=["findings"])


@router.get("", response_model=list[FindingOut])
def list_findings(
    server_id: int | None = Query(default=None),
    scan_id: int | None = Query(default=None),
    severity: str | None = Query(default=None),
    status: str | None = Query(default=None),
    category: str | None = Query(default=None),
    only_open: bool = Query(default=True),
    search: str | None = Query(default=None),
    limit: int = Query(default=300, ge=1, le=2000),
    db: Session = Depends(get_db),
) -> list[FindingOut]:
    servers = {s.id: s.hostname for s in db.scalars(select(Server)).all()}
    waiver_lookup = get_active_exception_lookup(db)

    if scan_id is not None:
        scans = db.scalars(
            select(Scan).options(selectinload(Scan.findings)).where(Scan.id == scan_id)
        ).all()
    else:
        stmt = (
            select(Scan)
            .options(selectinload(Scan.findings))
            .order_by(Scan.scanned_at.desc(), Scan.id.desc())
        )
        if server_id is not None:
            stmt = stmt.where(Scan.server_id == server_id)
        all_scans = db.scalars(stmt).all()
        latest_by_srv: dict[int, Scan] = {}
        for sc in all_scans:
            if sc.server_id not in latest_by_srv:
                latest_by_srv[sc.server_id] = sc
        scans = list(latest_by_srv.values())

    q = (search or "").strip().lower()
    out: list[FindingOut] = []
    for sc in scans:
        hostname = servers.get(sc.server_id, f"server-{sc.server_id}")
        for f in sc.findings:
            ser = serialize_finding(f, hostname, waiver_lookup)
            if only_open and ser.effective_status not in ("FAIL", "WARN"):
                continue
            if status and ser.effective_status.upper() != status.upper() and ser.status.upper() != status.upper():
                continue
            if severity and ser.severity.lower() != severity.lower():
                continue
            if category and ser.category.lower() != category.lower():
                continue
            if q and not any(
                q in fld.lower()
                for fld in (ser.check_id, ser.title, ser.hostname, ser.cis, ser.found, ser.remediation, ser.category)
            ):
                continue
            out.append(ser)

    out.sort(key=lambda x: (-SEVERITY_ORDER.get(x.severity, 0), x.hostname, x.check_id))
    return out[:limit]
