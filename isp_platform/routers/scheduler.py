"""REST API планировщика проверок, очереди фоновых задач и контроля свежести данных."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from isp_platform.auth import Principal, assert_server_access, require_permission
from isp_platform.database import get_db
from isp_platform.models import AuditSchedule, BackgroundJob, Server
from isp_platform.schemas import (
    AuditScheduleCreate,
    AuditScheduleOut,
    AuditScheduleUpdate,
    BackgroundJobCreate,
    BackgroundJobOut,
    ServerFreshnessOut,
)
from isp_platform.services.audit_log_service import record_audit_event
from isp_platform.services.scheduler_service import (
    create_schedule,
    enqueue_job,
    get_servers_freshness,
    run_worker_once,
    serialize_job,
    serialize_schedule,
    update_schedule,
)

router = APIRouter(prefix="/api/v1/scheduler", tags=["scheduler"])


@router.get("/schedules", response_model=list[AuditScheduleOut])
def list_schedules(
    principal: Principal = Depends(require_permission("schedules:read")),
    db: Session = Depends(get_db),
) -> list[AuditScheduleOut]:
    server_map = {s.id: s.hostname for s in db.scalars(select(Server)).all()}
    stmt = select(AuditSchedule).order_by(AuditSchedule.name.asc())
    if principal.scoped_server_ids is not None:
        if not principal.scoped_server_ids:
            return []
        stmt = stmt.where(AuditSchedule.server_id.in_(principal.scoped_server_ids))
    rows = db.scalars(stmt).all()
    return [serialize_schedule(r, server_map) for r in rows]


@router.post("/schedules", response_model=AuditScheduleOut, status_code=201)
def create_schedule_endpoint(
    payload: AuditScheduleCreate,
    request: Request,
    principal: Principal = Depends(require_permission("schedules:manage", is_write=True)),
    db: Session = Depends(get_db),
) -> AuditScheduleOut:
    if payload.server_id is not None:
        assert_server_access(principal, payload.server_id, db=db, request=request)
    elif principal.is_server_scoped:
        raise HTTPException(status_code=403, detail="Ограниченной учётной записи требуется указать разрешённый server_id")
    if db.scalar(select(AuditSchedule).where(AuditSchedule.name == payload.name.strip())):
        raise HTTPException(status_code=409, detail=f"Расписание '{payload.name}' уже существует")
    try:
        sched = create_schedule(db, payload, actor_id=principal.actor_id)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    record_audit_event(
        db,
        actor_id=principal.actor_id,
        actor_role=principal.role,
        action="schedule.create",
        object_type="audit_schedule",
        object_id=str(sched.id),
        result="success",
        request=request,
        details={"name": sched.name, "target_type": sched.target_type, "timezone": sched.timezone},
    )
    server_map = {s.id: s.hostname for s in db.scalars(select(Server)).all()}
    return serialize_schedule(sched, server_map)


@router.patch("/schedules/{schedule_id}", response_model=AuditScheduleOut)
def update_schedule_endpoint(
    schedule_id: int,
    payload: AuditScheduleUpdate,
    request: Request,
    principal: Principal = Depends(require_permission("schedules:manage", is_write=True)),
    db: Session = Depends(get_db),
) -> AuditScheduleOut:
    sched = db.get(AuditSchedule, schedule_id)
    if not sched:
        raise HTTPException(status_code=404, detail="Расписание не найдено")
    if sched.server_id is not None:
        assert_server_access(principal, sched.server_id, db=db, request=request)
    try:
        sched = update_schedule(db, sched, payload)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    record_audit_event(
        db,
        actor_id=principal.actor_id,
        actor_role=principal.role,
        action="schedule.update",
        object_type="audit_schedule",
        object_id=str(sched.id),
        result="success",
        request=request,
        details={"enabled": sched.enabled, "timezone": sched.timezone},
    )
    server_map = {s.id: s.hostname for s in db.scalars(select(Server)).all()}
    return serialize_schedule(sched, server_map)


@router.get("/jobs", response_model=list[BackgroundJobOut])
def list_jobs(
    status_filter: str | None = Query(default=None, alias="status"),
    limit: int = Query(default=50, ge=1, le=200),
    principal: Principal = Depends(require_permission("schedules:read")),
    db: Session = Depends(get_db),
) -> list[BackgroundJobOut]:
    server_map = {s.id: s.hostname for s in db.scalars(select(Server)).all()}
    stmt = select(BackgroundJob).order_by(BackgroundJob.created_at.desc(), BackgroundJob.id.desc())
    if status_filter:
        stmt = stmt.where(BackgroundJob.status == status_filter)
    if principal.scoped_server_ids is not None:
        if not principal.scoped_server_ids:
            return []
        stmt = stmt.where(BackgroundJob.server_id.in_(principal.scoped_server_ids))
    rows = db.scalars(stmt.limit(limit)).all()
    return [serialize_job(r, server_map) for r in rows]


@router.post("/jobs", response_model=BackgroundJobOut, status_code=201)
def enqueue_job_endpoint(
    payload: BackgroundJobCreate,
    request: Request,
    principal: Principal = Depends(require_permission("schedules:manage", is_write=True)),
    db: Session = Depends(get_db),
) -> BackgroundJobOut:
    if payload.server_id is not None:
        assert_server_access(principal, payload.server_id, db=db, request=request)
    elif principal.is_server_scoped:
        raise HTTPException(status_code=403, detail="Ограниченной учётной записи требуется указать разрешённый server_id")
    job = enqueue_job(db, payload, actor_id=principal.actor_id)
    record_audit_event(
        db,
        actor_id=principal.actor_id,
        actor_role=principal.role,
        action="job.enqueue",
        object_type="background_job",
        object_id=str(job.id),
        result="success",
        request=request,
        details={"run_id": job.run_id, "job_type": job.job_type},
    )
    server_map = {s.id: s.hostname for s in db.scalars(select(Server)).all()}
    return serialize_job(job, server_map)


@router.post("/worker/tick", response_model=list[BackgroundJobOut])
def trigger_worker_tick(
    request: Request,
    principal: Principal = Depends(require_permission("schedules:manage", is_write=True)),
    db: Session = Depends(get_db),
) -> list[BackgroundJobOut]:
    if principal.is_server_scoped:
        raise HTTPException(status_code=403, detail="Запуск общего цикла воркера недоступен для ограниченной учётной записи")
    processed = run_worker_once(db)
    record_audit_event(
        db,
        actor_id=principal.actor_id,
        actor_role=principal.role,
        action="worker.tick",
        object_type="worker",
        object_id="manual",
        result="success",
        request=request,
        details={"processed": len(processed)},
    )
    server_map = {s.id: s.hostname for s in db.scalars(select(Server)).all()}
    return [serialize_job(j, server_map) for j in processed]


@router.get("/freshness", response_model=list[ServerFreshnessOut])
def read_servers_freshness(
    stale_hours: int | None = Query(default=None, ge=1, le=720),
    principal: Principal = Depends(require_permission("schedules:read")),
    db: Session = Depends(get_db),
) -> list[ServerFreshnessOut]:
    return get_servers_freshness(db, scoped_server_ids=principal.scoped_server_ids, stale_hours=stale_hours)
