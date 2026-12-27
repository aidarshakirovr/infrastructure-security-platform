"""Планировщик регулярных проверок, очередь фоновых задач в БД и контроль давности данных."""

from __future__ import annotations

import json
import logging
import subprocess
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from sqlalchemy import select
from sqlalchemy.orm import Session

from isp_platform.config import settings
from isp_platform.models import AuditSchedule, BackgroundJob, Scan, Server
from isp_platform.schemas import (
    AuditScheduleCreate,
    AuditScheduleOut,
    AuditScheduleUpdate,
    BackgroundJobCreate,
    BackgroundJobOut,
    LocalScanRunRequest,
    ServerFreshnessOut,
)
from isp_platform.services.audit_service import run_local_audit_and_ingest
from isp_platform.services.exception_service import sync_exception_expirations
from isp_platform.services.integration_service import dispatch_security_event
from isp_platform.services.sla_service import check_overdue_and_notify, ensure_utc

logger = logging.getLogger("isp_platform.scheduler")


def validate_timezone(tz_name: str) -> ZoneInfo:
    try:
        return ZoneInfo(tz_name.strip())
    except (ZoneInfoNotFoundError, KeyError, ValueError) as exc:
        raise ValueError(f"Неизвестный часовой пояс: {tz_name}") from exc


def _parse_cron_field(field: str, min_val: int, max_val: int) -> set[int]:
    result: set[int] = set()
    for part in field.split(","):
        part = part.strip()
        if not part:
            continue
        if "/" in part:
            base, step_s = part.split("/", 1)
            step = int(step_s)
            if step <= 0:
                raise ValueError("Шаг cron должен быть > 0")
            if base == "*":
                start, end = min_val, max_val
            elif "-" in base:
                s1, s2 = base.split("-", 1)
                start, end = int(s1), int(s2)
            else:
                start, end = int(base), max_val
            result.update(range(start, end + 1, step))
        elif part == "*":
            result.update(range(min_val, max_val + 1))
        elif "-" in part:
            s1, s2 = part.split("-", 1)
            start, end = int(s1), int(s2)
            if start > end:
                raise ValueError("Некорректный диапазон cron")
            result.update(range(start, end + 1))
        else:
            result.add(int(part))
    if not result or any(v < min_val or v > max_val for v in result):
        raise ValueError(f"Поле cron вне допустимого диапазона [{min_val}..{max_val}]: {field}")
    return result


def compute_next_run(
    *,
    cron_expr: str,
    interval_minutes: int,
    tz_name: str,
    from_dt: datetime | None = None,
) -> datetime:
    """Вычисляет время следующего запуска в UTC с учётом часового пояса расписания."""
    tz = validate_timezone(tz_name)
    base_utc = ensure_utc(from_dt) if from_dt else datetime.now(timezone.utc)
    expr = (cron_expr or "").strip()
    if not expr:
        return base_utc + timedelta(minutes=max(1, interval_minutes))

    parts = expr.split()
    if len(parts) != 5:
        raise ValueError("Cron-выражение должно состоять из 5 полей: 'min hour dom month dow'")
    mins = _parse_cron_field(parts[0], 0, 59)
    hours = _parse_cron_field(parts[1], 0, 23)
    doms = _parse_cron_field(parts[2], 1, 31)
    months = _parse_cron_field(parts[3], 1, 12)
    dows = _parse_cron_field(parts[4], 0, 6)  # 0=Sunday..6=Saturday (cron)

    candidate = (base_utc.astimezone(tz) + timedelta(minutes=1)).replace(second=0, microsecond=0)
    # Ищем ближайшее совпадение в пределах 366 дней
    for _ in range(366 * 24 * 60):
        cron_dow = (candidate.weekday() + 1) % 7
        if (
            candidate.month in months
            and candidate.day in doms
            and cron_dow in dows
            and candidate.hour in hours
            and candidate.minute in mins
        ):
            return candidate.astimezone(timezone.utc)
        if candidate.month not in months:
            # Перепрыгиваем на 1-е число следующего месяца
            nxt_month = candidate.month + 1
            nxt_year = candidate.year + (1 if nxt_month > 12 else 0)
            nxt_month = 1 if nxt_month > 12 else nxt_month
            candidate = candidate.replace(year=nxt_year, month=nxt_month, day=1, hour=0, minute=0)
        elif candidate.day not in doms or cron_dow not in dows:
            candidate = (candidate + timedelta(days=1)).replace(hour=0, minute=0)
        elif candidate.hour not in hours:
            candidate = (candidate + timedelta(hours=1)).replace(minute=0)
        else:
            candidate = candidate + timedelta(minutes=1)
    return base_utc + timedelta(minutes=max(1, interval_minutes))


def serialize_schedule(sched: AuditSchedule, server_map: dict[int, str]) -> AuditScheduleOut:
    nxt = ensure_utc(sched.next_run_at) if sched.next_run_at else None
    nxt_local = None
    if nxt is not None:
        try:
            tz = ZoneInfo(sched.timezone)
            nxt_local = nxt.astimezone(tz).strftime(f"%Y-%m-%d %H:%M ({sched.timezone})")
        except Exception:
            nxt_local = nxt.isoformat()
    return AuditScheduleOut(
        id=sched.id,
        name=sched.name,
        target_type=sched.target_type,
        server_id=sched.server_id,
        server_hostname=server_map.get(sched.server_id) if sched.server_id else None,
        target_group=sched.target_group,
        cron_expr=sched.cron_expr,
        interval_minutes=sched.interval_minutes,
        timezone=sched.timezone,
        enabled=sched.enabled,
        max_retries=sched.max_retries,
        backoff_seconds=sched.backoff_seconds,
        next_run_at=nxt,
        next_run_local=nxt_local,
        last_run_at=ensure_utc(sched.last_run_at) if sched.last_run_at else None,
        last_success_at=ensure_utc(sched.last_success_at) if sched.last_success_at else None,
        last_status=sched.last_status,
        last_error=sched.last_error,
        created_by=sched.created_by,
        created_at=ensure_utc(sched.created_at),
    )


def serialize_job(job: BackgroundJob, server_map: dict[int, str]) -> BackgroundJobOut:
    return BackgroundJobOut(
        id=job.id,
        run_id=job.run_id,
        job_type=job.job_type,
        schedule_id=job.schedule_id,
        server_id=job.server_id,
        server_hostname=server_map.get(job.server_id) if job.server_id else None,
        target_group=job.target_group,
        status=job.status,
        attempt=job.attempt,
        max_retries=job.max_retries,
        backoff_seconds=job.backoff_seconds,
        scheduled_for=ensure_utc(job.scheduled_for),
        started_at=ensure_utc(job.started_at) if job.started_at else None,
        finished_at=ensure_utc(job.finished_at) if job.finished_at else None,
        payload=json.loads(job.payload_json or "{}"),
        result=json.loads(job.result_json or "{}"),
        node_statuses=json.loads(job.node_statuses_json or "[]"),
        error_message=job.error_message,
        created_by=job.created_by,
        created_at=ensure_utc(job.created_at),
    )


def create_schedule(db: Session, payload: AuditScheduleCreate, *, actor_id: str) -> AuditSchedule:
    validate_timezone(payload.timezone)
    if payload.target_type == "server" and payload.server_id is None:
        raise ValueError("Для расписания типа 'server' необходимо указать server_id")
    if payload.target_type == "group" and not (payload.target_group or "").strip():
        raise ValueError("Для расписания типа 'group' необходимо указать target_group")
    if payload.server_id is not None and db.get(Server, payload.server_id) is None:
        raise ValueError("Указанный сервер не найден")

    nxt = compute_next_run(
        cron_expr=payload.cron_expr,
        interval_minutes=payload.interval_minutes,
        tz_name=payload.timezone,
    )
    sched = AuditSchedule(
        name=payload.name.strip(),
        target_type=payload.target_type,
        server_id=payload.server_id,
        target_group=payload.target_group.strip() if payload.target_group else None,
        cron_expr=payload.cron_expr.strip(),
        interval_minutes=payload.interval_minutes,
        timezone=payload.timezone.strip(),
        enabled=payload.enabled,
        max_retries=payload.max_retries,
        backoff_seconds=payload.backoff_seconds,
        next_run_at=nxt if payload.enabled else None,
        created_by=actor_id,
    )
    db.add(sched)
    db.commit()
    db.refresh(sched)
    return sched


def update_schedule(db: Session, sched: AuditSchedule, payload: AuditScheduleUpdate) -> AuditSchedule:
    if payload.timezone is not None:
        validate_timezone(payload.timezone)
        sched.timezone = payload.timezone.strip()
    if payload.cron_expr is not None:
        sched.cron_expr = payload.cron_expr.strip()
    if payload.interval_minutes is not None:
        sched.interval_minutes = payload.interval_minutes
    if payload.max_retries is not None:
        sched.max_retries = payload.max_retries
    if payload.backoff_seconds is not None:
        sched.backoff_seconds = payload.backoff_seconds
    if payload.enabled is not None:
        sched.enabled = payload.enabled

    sched.next_run_at = (
        compute_next_run(
            cron_expr=sched.cron_expr,
            interval_minutes=sched.interval_minutes,
            tz_name=sched.timezone,
        )
        if sched.enabled
        else None
    )
    db.commit()
    db.refresh(sched)
    return sched


def enqueue_job(
    db: Session,
    payload: BackgroundJobCreate,
    *,
    actor_id: str,
    schedule_id: int | None = None,
    scheduled_for: datetime | None = None,
) -> BackgroundJob:
    run_id = (payload.run_id or "").strip() or f"run-{uuid.uuid4().hex[:16]}"
    existing = db.scalar(select(BackgroundJob).where(BackgroundJob.run_id == run_id))
    if existing is not None:
        return existing

    job = BackgroundJob(
        run_id=run_id,
        job_type=payload.job_type,
        schedule_id=schedule_id,
        server_id=payload.server_id,
        target_group=payload.target_group,
        status="pending",
        attempt=0,
        max_retries=payload.max_retries,
        backoff_seconds=payload.backoff_seconds,
        scheduled_for=ensure_utc(scheduled_for) if scheduled_for else datetime.now(timezone.utc),
        payload_json=json.dumps(payload.payload or {}, ensure_ascii=False),
        created_by=actor_id,
    )
    db.add(job)
    db.commit()
    db.refresh(job)
    return job


def enqueue_due_schedules(db: Session, *, now: datetime | None = None) -> list[BackgroundJob]:
    """Проверяет расписания с наступившим next_run_at и ставит задачи в очередь."""
    now_dt = ensure_utc(now) if now else datetime.now(timezone.utc)
    due = db.scalars(
        select(AuditSchedule)
        .where(
            AuditSchedule.enabled.is_(True),
            AuditSchedule.next_run_at.is_not(None),
            AuditSchedule.next_run_at <= now_dt,
        )
        .order_by(AuditSchedule.next_run_at.asc())
    ).all()

    created: list[BackgroundJob] = []
    for sched in due:
        jt_map = {
            "server": "audit_scan",
            "group": "ansible_collect",
            "sla_check": "sla_check",
            "exception_expiry": "exception_expiry",
            "stale_check": "stale_check",
        }
        job_type = jt_map.get(sched.target_type, "audit_scan")
        run_id = f"sched-{sched.id}-{now_dt.strftime('%Y%m%d%H%M%S')}-{uuid.uuid4().hex[:6]}"
        job = BackgroundJob(
            run_id=run_id,
            job_type=job_type,
            schedule_id=sched.id,
            server_id=sched.server_id,
            target_group=sched.target_group,
            status="pending",
            attempt=0,
            max_retries=sched.max_retries,
            backoff_seconds=sched.backoff_seconds,
            scheduled_for=now_dt,
            payload_json=json.dumps({"schedule_name": sched.name}, ensure_ascii=False),
            created_by=f"scheduler:{sched.name}",
        )
        db.add(job)
        sched.last_run_at = now_dt
        sched.next_run_at = compute_next_run(
            cron_expr=sched.cron_expr,
            interval_minutes=sched.interval_minutes,
            tz_name=sched.timezone,
            from_dt=now_dt,
        )
        created.append(job)

    if created:
        db.commit()
        for j in created:
            db.refresh(j)
    return created


def check_stale_servers_and_notify(
    db: Session,
    *,
    stale_hours: int | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    now_dt = ensure_utc(now) if now else datetime.now(timezone.utc)
    threshold = stale_hours if stale_hours is not None else settings.stale_server_hours
    cutoff = now_dt - timedelta(hours=threshold)
    stale_list: list[str] = []

    for srv in db.scalars(select(Server).order_by(Server.hostname.asc())).all():
        last_scan = db.scalar(
            select(Scan)
            .where(Scan.server_id == srv.id)
            .order_by(Scan.scanned_at.desc(), Scan.id.desc())
            .limit(1)
        )
        if last_scan is None or ensure_utc(last_scan.scanned_at) < cutoff:
            stale_list.append(srv.hostname)
            dispatch_security_event(
                db,
                event_key=f"stale:{srv.id}:{now_dt.strftime('%Y-%m-%d')}",
                event_type="stale_server",
                severity="medium",
                object_type="server",
                object_id=str(srv.id),
                raw_payload={
                    "hostname": srv.hostname,
                    "server_id": srv.id,
                    "environment": srv.environment,
                    "actor_id": "system:scheduler",
                    "summary": f"Сервер {srv.hostname} не присылал результаты аудита более {threshold} ч.",
                },
            )
    return {"stale_servers": stale_list, "stale_count": len(stale_list), "threshold_hours": threshold}


def _execute_audit_scan_job(db: Session, job: BackgroundJob, payload: dict[str, Any]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    if payload.get("simulate_failure"):
        raise RuntimeError(str(payload.get("failure_reason") or "Симулированный сбой фоновой проверки"))

    srv = db.get(Server, job.server_id) if job.server_id else None
    root_path = str(payload.get("root") or "/")
    if not Path(root_path).exists():
        raise FileNotFoundError(f"Каталог для аудита не найден: {root_path}")

    req = LocalScanRunRequest(
        root=root_path,
        hostname_override=str(payload.get("hostname_override") or (srv.hostname if srv else "") or "") or None,
        environment=str(payload.get("environment") or (srv.environment if srv else "production")),
        role=str(payload.get("role") or (srv.role if srv else "linux-server")),
        os_name=str(payload.get("os_name") or (srv.os_name if srv else "Ubuntu Linux")),
        run_id=job.run_id,
    )
    res = run_local_audit_and_ingest(db, req, actor_id=f"worker:{job.run_id}")
    return (
        {
            "scan_id": res.id,
            "server_id": res.server_id,
            "hostname": res.hostname,
            "raw_score": res.raw_score,
            "deduplicated": res.deduplicated,
        },
        [{"hostname": res.hostname, "status": "ok", "scan_id": res.id, "raw_score": res.raw_score}],
    )


def _execute_ansible_collect_job(db: Session, job: BackgroundJob, payload: dict[str, Any]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Массовый сбор по узлам: сбой одного узла не останавливает остальные, статус каждого узла фиксируется отдельно."""
    nodes = payload.get("nodes")
    if isinstance(nodes, list) and nodes:
        node_statuses: list[dict[str, Any]] = []
        ok_count = 0
        err_count = 0
        for idx, node in enumerate(nodes):
            host_name = str(node.get("hostname") or f"node-{idx + 1}")
            root_path = str(node.get("root") or "/")
            try:
                if node.get("simulate_failure"):
                    raise RuntimeError(str(node.get("failure_reason") or "Узел недоступен (SSH timeout)"))
                if not Path(root_path).exists():
                    raise FileNotFoundError(f"Каталог узла не найден: {root_path}")
                req = LocalScanRunRequest(
                    root=root_path,
                    hostname_override=host_name,
                    environment=str(node.get("environment") or job.target_group or "stage"),
                    role=str(node.get("role") or "linux-server"),
                    run_id=f"{job.run_id}:{host_name}",
                )
                res = run_local_audit_and_ingest(db, req, actor_id=f"ansible:{job.run_id}")
                ok_count += 1
                node_statuses.append({
                    "hostname": host_name,
                    "status": "ok",
                    "scan_id": res.id,
                    "raw_score": res.raw_score,
                    "deduplicated": res.deduplicated,
                    "error": "",
                })
            except Exception as exc:
                err_count += 1
                node_statuses.append({
                    "hostname": host_name,
                    "status": "failed",
                    "scan_id": None,
                    "raw_score": None,
                    "error": f"{type(exc).__name__}: {exc}",
                })
        summary = {"total_nodes": len(nodes), "succeeded": ok_count, "failed": err_count}
        if ok_count == 0 and err_count > 0:
            job.node_statuses_json = json.dumps(node_statuses, ensure_ascii=False)
            raise RuntimeError(f"Все узлы ({err_count}) завершились с ошибкой")
        return summary, node_statuses

    # Режим реального запуска ansible-playbook, если передан inventory
    inventory = str(payload.get("inventory") or "").strip()
    if not inventory:
        raise ValueError("Для ansible_collect требуется список nodes или путь inventory")
    playbook = Path(__file__).resolve().parents[2] / "ansible" / "collect_audit.yml"
    cmd = ["ansible-playbook", "-i", inventory, str(playbook), "-e", f"isp_run_id={job.run_id}"]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300, check=False)  # noqa: S603
    if proc.returncode != 0:
        raise RuntimeError(f"ansible-playbook exited with {proc.returncode}: {(proc.stderr or proc.stdout)[-400:]}")
    return {"returncode": proc.returncode, "output_tail": proc.stdout[-500:]}, []


def execute_job(db: Session, job: BackgroundJob, *, now: datetime | None = None) -> BackgroundJob:
    """Выполняет одну задачу из очереди с учётом повторов, backoff и уведомлением при окончательном отказе."""
    now_dt = ensure_utc(now) if now else datetime.now(timezone.utc)
    job.status = "running"
    job.attempt += 1
    job.started_at = now_dt
    db.commit()

    payload = json.loads(job.payload_json or "{}")
    try:
        node_statuses: list[dict[str, Any]] = []
        if job.job_type == "audit_scan":
            result, node_statuses = _execute_audit_scan_job(db, job, payload)
        elif job.job_type == "ansible_collect":
            result, node_statuses = _execute_ansible_collect_job(db, job, payload)
        elif job.job_type == "sla_check":
            result = check_overdue_and_notify(db, now=now_dt)
            if result.get("overdue_cases", 0) > 0:
                dispatch_security_event(
                    db,
                    event_key=f"sla_overdue:{now_dt.strftime('%Y-%m-%d')}:{result['overdue_cases']}",
                    event_type="sla_overdue",
                    severity="high",
                    object_type="sla_policy",
                    object_id="global",
                    raw_payload={
                        "hostname": "cluster",
                        "environment": "all",
                        "actor_id": "system:scheduler",
                        "summary": f"Обнаружено просроченных SLA-нарушений: {result['overdue_cases']}",
                    },
                )
        elif job.job_type == "exception_expiry":
            result = sync_exception_expirations(db, now=now_dt)
            if result.get("reminders_sent", 0) > 0 or result.get("expired_now", 0) > 0:
                dispatch_security_event(
                    db,
                    event_key=f"exception_expiry:{now_dt.strftime('%Y-%m-%d')}:{result.get('expired_now', 0)}:{result.get('reminders_sent', 0)}",
                    event_type="exception_expiring",
                    severity="medium",
                    object_type="policy_exception",
                    object_id="batch",
                    raw_payload={
                        "hostname": "cluster",
                        "environment": "all",
                        "actor_id": "system:scheduler",
                        "summary": (
                            f"Проверка сроков исключений: истекло {result.get('expired_now', 0)}, "
                            f"напоминаний отправлено {result.get('reminders_sent', 0)}"
                        ),
                    },
                )
        elif job.job_type == "stale_check":
            result = check_stale_servers_and_notify(db, now=now_dt)
        else:
            raise ValueError(f"Неизвестный тип фоновой задачи: {job.job_type}")

        job.status = "done"
        job.finished_at = datetime.now(timezone.utc)
        job.result_json = json.dumps(result, ensure_ascii=False)
        job.node_statuses_json = json.dumps(node_statuses, ensure_ascii=False)
        job.error_message = ""

        if job.schedule_id:
            sched = db.get(AuditSchedule, job.schedule_id)
            if sched is not None:
                sched.last_status = "done"
                sched.last_success_at = job.finished_at
                sched.last_error = ""

        db.commit()
        db.refresh(job)
        return job

    except Exception as exc:
        err_text = f"{type(exc).__name__}: {exc}"
        logger.warning("Сбой фоновой задачи %s (попытка %d/%d): %s", job.run_id, job.attempt, job.max_retries + 1, err_text)
        job.error_message = err_text[:1000]

        if job.attempt <= job.max_retries:
            # Ограниченные повторы с экспоненциальным backoff
            delay = job.backoff_seconds * (2 ** (job.attempt - 1))
            job.status = "pending"
            job.scheduled_for = now_dt + timedelta(seconds=delay)
        else:
            job.status = "failed"
            job.finished_at = datetime.now(timezone.utc)
            if job.schedule_id:
                sched = db.get(AuditSchedule, job.schedule_id)
                if sched is not None:
                    sched.last_status = "failed"
                    sched.last_error = job.error_message

            srv = db.get(Server, job.server_id) if job.server_id else None
            dispatch_security_event(
                db,
                event_key=f"scan_error:{job.run_id}",
                event_type="scan_error",
                severity="high",
                object_type="background_job",
                object_id=str(job.id),
                raw_payload={
                    "hostname": srv.hostname if srv else (job.target_group or "cluster"),
                    "server_id": srv.id if srv else None,
                    "environment": srv.environment if srv else "all",
                    "actor_id": "system:worker",
                    "summary": f"Окончательный отказ задачи {job.job_type} ({job.run_id}) после {job.attempt} попыток: {job.error_message}",
                },
            )

        db.commit()
        db.refresh(job)
        return job


def run_worker_once(db: Session, *, now: datetime | None = None, max_jobs: int = 10) -> list[BackgroundJob]:
    """Один цикл воркера: ставит созревшие расписания и выполняет готовые pending-задачи."""
    now_dt = ensure_utc(now) if now else datetime.now(timezone.utc)
    enqueue_due_schedules(db, now=now_dt)

    processed: list[BackgroundJob] = []
    for _ in range(max_jobs):
        job = db.scalar(
            select(BackgroundJob)
            .where(BackgroundJob.status == "pending", BackgroundJob.scheduled_for <= now_dt)
            .order_by(BackgroundJob.scheduled_for.asc(), BackgroundJob.id.asc())
            .limit(1)
        )
        if job is None:
            break
        processed.append(execute_job(db, job, now=now_dt))
    return processed


def get_servers_freshness(
    db: Session,
    *,
    scoped_server_ids: frozenset[int] | None = None,
    stale_hours: int | None = None,
    now: datetime | None = None,
) -> list[ServerFreshnessOut]:
    now_dt = ensure_utc(now) if now else datetime.now(timezone.utc)
    threshold = stale_hours if stale_hours is not None else settings.stale_server_hours

    stmt = select(Server).order_by(Server.hostname.asc())
    if scoped_server_ids is not None:
        if not scoped_server_ids:
            return []
        stmt = stmt.where(Server.id.in_(scoped_server_ids))
    servers = db.scalars(stmt).all()

    out: list[ServerFreshnessOut] = []
    for srv in servers:
        last_scan = db.scalar(
            select(Scan)
            .where(Scan.server_id == srv.id)
            .order_by(Scan.scanned_at.desc(), Scan.id.desc())
            .limit(1)
        )
        last_ts = ensure_utc(last_scan.scanned_at) if last_scan else None
        hours_ago = round((now_dt - last_ts).total_seconds() / 3600.0, 2) if last_ts else None
        is_stale = last_ts is None or (hours_ago is not None and hours_ago > threshold)

        failed_jobs = db.scalars(
            select(BackgroundJob)
            .where(BackgroundJob.server_id == srv.id, BackgroundJob.status == "failed")
            .order_by(BackgroundJob.finished_at.desc(), BackgroundJob.id.desc())
            .limit(5)
        ).all()

        out.append(
            ServerFreshnessOut(
                server_id=srv.id,
                hostname=srv.hostname,
                environment=srv.environment,
                is_demo=bool(last_scan.is_demo) if last_scan else False,
                last_success_at=last_ts,
                hours_since_last_scan=hours_ago,
                is_stale=is_stale,
                stale_threshold_hours=threshold,
                failure_count=len(failed_jobs),
                recent_failures=[
                    {
                        "job_id": j.id,
                        "run_id": j.run_id,
                        "finished_at": ensure_utc(j.finished_at).isoformat() if j.finished_at else None,
                        "attempts": j.attempt,
                        "error_message": j.error_message,
                    }
                    for j in failed_jobs
                ],
            )
        )
    out.sort(key=lambda x: (not x.is_stale, -(x.hours_since_last_scan or 999999), x.hostname))
    return out
