"""Список нарушений, жизненный цикл задач (FindingCase) и контроль SLA."""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from linux_audit.models import Status
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from isp_platform.auth import Principal, assert_server_access, require_permission
from isp_platform.database import get_db
from isp_platform.models import Finding, FindingCase, Scan, Server
from isp_platform.schemas import FindingCaseOut, FindingCaseUpdateRequest, FindingOut
from isp_platform.services.audit_service import serialize_finding
from isp_platform.services.exception_service import get_active_exception_lookup
from isp_platform.services.sla_service import (
    ACTIVE_TASK_STATUSES,
    check_overdue_and_notify,
    ensure_utc,
    is_case_overdue,
    serialize_case,
    update_finding_case,
)

router = APIRouter(prefix="/api/v1/findings", tags=["findings"])

_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


@router.get("", response_model=list[FindingOut])
def list_findings(
    request: Request,
    server_id: int | None = Query(default=None),
    severity: str | None = Query(default=None),
    status: str | None = Query(default=None, description="FAIL | WARN | PASS | SKIP | WAIVED"),
    category: str | None = Query(default=None),
    task_status: str | None = Query(default=None),
    search: str | None = Query(default=None),
    only_open: bool = Query(default=True, description="Только открытые нарушения (FAIL/WARN) без учёта PASS/SKIP"),
    limit: int = Query(default=200, ge=1, le=1000),
    principal: Principal = Depends(require_permission("findings:read")),
    db: Session = Depends(get_db),
) -> list[FindingOut]:
    if server_id is not None:
        assert_server_access(principal, server_id, db=db, request=request)

    srv_stmt = select(Server)
    if principal.scoped_server_ids is not None:
        if not principal.scoped_server_ids:
            return []
        srv_stmt = srv_stmt.where(Server.id.in_(principal.scoped_server_ids))
    servers = {s.id: s.hostname for s in db.scalars(srv_stmt).all()}
    if not servers:
        return []

    scan_stmt = select(Scan).order_by(Scan.scanned_at.desc(), Scan.id.desc())
    if server_id is not None:
        scan_stmt = scan_stmt.where(Scan.server_id == server_id)
    elif principal.scoped_server_ids is not None:
        scan_stmt = scan_stmt.where(Scan.server_id.in_(principal.scoped_server_ids))

    latest_scan_ids: dict[int, int] = {}
    for sc in db.scalars(scan_stmt).all():
        if sc.server_id not in latest_scan_ids:
            latest_scan_ids[sc.server_id] = sc.id

    if not latest_scan_ids:
        return []

    stmt = select(Finding).where(Finding.scan_id.in_(list(latest_scan_ids.values())))
    if severity:
        stmt = stmt.where(Finding.severity == severity.lower())
    if category:
        stmt = stmt.where(Finding.category == category)

    rows = db.scalars(stmt).all()
    now = datetime.now(timezone.utc)
    waiver_lookup = get_active_exception_lookup(db, now)

    case_rows = db.scalars(
        select(FindingCase).where(FindingCase.server_id.in_(list(latest_scan_ids.keys())))
    ).all()
    cases_map = {(c.server_id, c.check_id.upper()): c for c in case_rows}

    q = (search or "").strip().lower()
    st_filter = status.upper() if status else None
    ts_filter = task_status.lower() if task_status else None

    out: list[FindingOut] = []
    for f in rows:
        host = servers.get(f.server_id, f"server-{f.server_id}")
        item = serialize_finding(f, host, waiver_lookup)
        case = cases_map.get((f.server_id, f.check_id.upper()))
        if case is not None:
            item.case_id = case.id
            item.task_status = case.task_status
            item.assignee = case.assignee
            item.due_at = ensure_utc(case.due_at)
            item.is_overdue = is_case_overdue(case, now)
            item.reopened_count = case.reopened_count
            item.decision_reason = case.decision_reason
            item.decision_author = case.decision_author

        if st_filter:
            if st_filter == "WAIVED":
                if item.effective_status != "WAIVED":
                    continue
            elif item.status != st_filter:
                continue
        elif only_open:
            if item.effective_status not in (Status.FAIL.value, Status.WARN.value):
                continue

        if ts_filter and item.task_status != ts_filter:
            continue

        if q and not any(
            q in field.lower()
            for field in (item.check_id, item.title, item.hostname, item.category, item.cis, item.found)
        ):
            continue
        out.append(item)

    out.sort(key=lambda x: (_SEV_ORDER.get(x.severity, 9), x.hostname, x.check_id))
    return out[:limit]


@router.get("/cases", response_model=list[FindingCaseOut])
def list_finding_cases(
    request: Request,
    server_id: int | None = Query(default=None),
    task_status: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    overdue_only: bool = Query(default=False),
    assignee: str | None = Query(default=None),
    search: str | None = Query(default=None),
    limit: int = Query(default=200, ge=1, le=1000),
    principal: Principal = Depends(require_permission("findings:read")),
    db: Session = Depends(get_db),
) -> list[FindingCaseOut]:
    if server_id is not None:
        assert_server_access(principal, server_id, db=db, request=request)

    now = datetime.now(timezone.utc)
    get_active_exception_lookup(db, now)  # автоистечение исключений до чтения задач

    stmt = select(FindingCase).options(selectinload(FindingCase.history))
    if server_id is not None:
        stmt = stmt.where(FindingCase.server_id == server_id)
    elif principal.scoped_server_ids is not None:
        if not principal.scoped_server_ids:
            return []
        stmt = stmt.where(FindingCase.server_id.in_(principal.scoped_server_ids))
    if task_status:
        stmt = stmt.where(FindingCase.task_status == task_status.strip().lower())
    if severity:
        stmt = stmt.where(FindingCase.severity == severity.strip().lower())
    if assignee:
        stmt = stmt.where(FindingCase.assignee.ilike(f"%{assignee.strip()}%"))

    rows = db.scalars(stmt.order_by(FindingCase.due_at.asc(), FindingCase.id.asc())).all()
    servers = {s.id: s for s in db.scalars(select(Server)).all()}

    q = (search or "").strip().lower()
    out: list[FindingCaseOut] = []
    for c in rows:
        if overdue_only and not is_case_overdue(c, now):
            continue
        item = serialize_case(c, servers, include_history=True, now=now)
        if q and not any(q in field.lower() for field in (item.check_id, item.title, item.hostname, item.assignee or "")):
            continue
        out.append(item)
    return out[:limit]


@router.get("/overdue", response_model=list[FindingCaseOut])
def list_overdue_findings(
    principal: Principal = Depends(require_permission("findings:read")),
    db: Session = Depends(get_db),
) -> list[FindingCaseOut]:
    now = datetime.now(timezone.utc)
    get_active_exception_lookup(db, now)
    stmt = (
        select(FindingCase)
        .options(selectinload(FindingCase.history))
        .where(FindingCase.task_status.in_(ACTIVE_TASK_STATUSES))
        .order_by(FindingCase.due_at.asc(), FindingCase.id.asc())
    )
    if principal.scoped_server_ids is not None:
        if not principal.scoped_server_ids:
            return []
        stmt = stmt.where(FindingCase.server_id.in_(principal.scoped_server_ids))
    rows = db.scalars(stmt).all()
    servers = {s.id: s for s in db.scalars(select(Server)).all()}
    return [serialize_case(c, servers, now=now) for c in rows if is_case_overdue(c, now)]


@router.get("/cases/{case_id}", response_model=FindingCaseOut)
def get_finding_case(
    case_id: int,
    request: Request,
    principal: Principal = Depends(require_permission("findings:read")),
    db: Session = Depends(get_db),
) -> FindingCaseOut:
    case = db.scalar(
        select(FindingCase).options(selectinload(FindingCase.history)).where(FindingCase.id == case_id)
    )
    if not case:
        raise HTTPException(status_code=404, detail="Задача по нарушению не найдена")
    assert_server_access(principal, case.server_id, db=db, request=request)
    servers = {s.id: s for s in db.scalars(select(Server)).all()}
    return serialize_case(case, servers)


@router.patch("/cases/{case_id}", response_model=FindingCaseOut)
def patch_finding_case(
    case_id: int,
    payload: FindingCaseUpdateRequest,
    request: Request,
    principal: Principal = Depends(require_permission("findings:triage", is_write=True)),
    db: Session = Depends(get_db),
) -> FindingCaseOut:
    case = db.get(FindingCase, case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Задача по нарушению не найдена")
    assert_server_access(principal, case.server_id, db=db, request=request)
    try:
        return update_finding_case(db, case_id, payload, principal=principal, request=request)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.post("/sla/check")
def run_sla_overdue_check(
    principal: Principal = Depends(require_permission("findings:triage", is_write=True)),
    db: Session = Depends(get_db),
) -> dict[str, int]:
    return check_overdue_and_notify(db, scoped_server_ids=principal.scoped_server_ids)
