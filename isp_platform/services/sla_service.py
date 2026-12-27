"""Жизненный цикл нарушений (FindingCase), настраиваемые сроки SLA и уведомления о просрочках."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi import Request
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from isp_platform.auth import Principal
from isp_platform.config import settings
from isp_platform.models import (
    Finding,
    FindingCase,
    FindingHistory,
    NotificationEvent,
    Server,
    SlaPolicy,
    User,
)
from isp_platform.schemas import (
    FindingCaseOut,
    FindingCaseUpdateRequest,
    FindingHistoryOut,
    SlaPolicyOut,
    SlaPolicyUpdateRequest,
)
from isp_platform.services.audit_log_service import record_audit_event

ACTIVE_TASK_STATUSES = {"open", "in_progress", "pending_verification", "reopened"}
CLOSED_TASK_STATUSES = {"resolved", "accepted_risk", "false_positive"}


def ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def get_or_create_sla_policy(db: Session) -> SlaPolicy:
    policy = db.scalar(select(SlaPolicy).order_by(SlaPolicy.id.asc()).limit(1))
    if policy is None:
        policy = SlaPolicy(
            critical_hours=settings.default_sla_critical_hours,
            high_hours=settings.default_sla_high_hours,
            medium_hours=settings.default_sla_medium_hours,
            low_hours=settings.default_sla_low_hours,
            escalation_manager=settings.default_escalation_manager,
            exception_reminder_hours=settings.default_exception_reminder_hours,
            updated_by="system",
        )
        db.add(policy)
        db.commit()
        db.refresh(policy)
    return policy


def sla_hours_for_severity(policy: SlaPolicy, severity: str) -> int:
    sev = (severity or "medium").lower()
    if sev == "critical":
        return policy.critical_hours
    if sev == "high":
        return policy.high_hours
    if sev == "low":
        return policy.low_hours
    return policy.medium_hours


def serialize_sla_policy(policy: SlaPolicy) -> SlaPolicyOut:
    return SlaPolicyOut(
        critical_hours=policy.critical_hours,
        high_hours=policy.high_hours,
        medium_hours=policy.medium_hours,
        low_hours=policy.low_hours,
        escalation_manager=policy.escalation_manager,
        exception_reminder_hours=policy.exception_reminder_hours,
        updated_by=policy.updated_by,
        updated_at=ensure_utc(policy.updated_at),
    )


def update_sla_policy(
    db: Session,
    payload: SlaPolicyUpdateRequest,
    *,
    principal: Principal,
    request: Request | None = None,
) -> SlaPolicyOut:
    policy = get_or_create_sla_policy(db)
    old = {
        "critical_hours": policy.critical_hours,
        "high_hours": policy.high_hours,
        "medium_hours": policy.medium_hours,
        "low_hours": policy.low_hours,
        "escalation_manager": policy.escalation_manager,
        "exception_reminder_hours": policy.exception_reminder_hours,
    }
    policy.critical_hours = payload.critical_hours
    policy.high_hours = payload.high_hours
    policy.medium_hours = payload.medium_hours
    policy.low_hours = payload.low_hours
    policy.escalation_manager = payload.escalation_manager.strip()
    policy.exception_reminder_hours = payload.exception_reminder_hours
    policy.updated_by = principal.actor_id
    policy.updated_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(policy)

    record_audit_event(
        db,
        actor_id=principal.actor_id,
        actor_role=principal.role,
        action="policy.sla_update",
        object_type="policy",
        object_id="sla",
        result="success",
        request=request,
        details={"old": old, "new": payload.model_dump()},
    )
    return serialize_sla_policy(policy)


def is_case_overdue(case: FindingCase, now: datetime | None = None) -> bool:
    if case.task_status not in ACTIVE_TASK_STATUSES:
        return False
    ref = now or datetime.now(timezone.utc)
    return ensure_utc(case.due_at) < ref


def serialize_case(
    case: FindingCase,
    servers: dict[int, Server],
    *,
    include_history: bool = True,
    now: datetime | None = None,
) -> FindingCaseOut:
    srv = servers.get(case.server_id)
    ref = now or datetime.now(timezone.utc)
    hist: list[FindingHistoryOut] = []
    if include_history:
        hist = [
            FindingHistoryOut(
                id=h.id,
                case_id=h.case_id,
                actor_id=h.actor_id,
                old_status=h.old_status,
                new_status=h.new_status,
                check_status=h.check_status,
                comment=h.comment,
                scan_id=h.scan_id,
                created_at=ensure_utc(h.created_at),
            )
            for h in case.history
        ]
    return FindingCaseOut(
        id=case.id,
        server_id=case.server_id,
        hostname=srv.hostname if srv else f"server-{case.server_id}",
        environment=srv.environment if srv else "",
        check_id=case.check_id,
        title=case.title,
        category=case.category,
        severity=case.severity,
        latest_check_status=case.latest_check_status,
        task_status=case.task_status,
        owner_user_id=case.owner_user_id,
        assignee=case.assignee,
        decision_reason=case.decision_reason,
        decision_author=case.decision_author,
        opened_at=ensure_utc(case.opened_at),
        due_at=ensure_utc(case.due_at),
        resolved_at=ensure_utc(case.resolved_at) if case.resolved_at else None,
        reopened_count=case.reopened_count,
        is_overdue=is_case_overdue(case, ref),
        escalated_at=ensure_utc(case.escalated_at) if case.escalated_at else None,
        last_notified_at=ensure_utc(case.last_notified_at) if case.last_notified_at else None,
        updated_at=ensure_utc(case.updated_at),
        history=hist,
    )


def sync_cases_from_scan(
    db: Session,
    *,
    server_id: int,
    scan_id: int,
    scan_ts: datetime,
    findings: list[Finding],
    waived_check_ids: set[str] | None = None,
    actor_id: str = "system:scan",
) -> None:
    """Синхронизирует карточки задач FindingCase с результатами нового скана.

    - Новое FAIL/WARN -> task_status='open' с расчётом due_at по SLA.
    - PASS на активной задаче -> автоматически 'resolved' (с сохранением истории).
    - Повторный FAIL/WARN после 'resolved' -> 'reopened', reopened_count += 1, история сохраняется.
    - FAIL -> WARN обновляет latest_check_status='WARN', но не закрывает задачу.
    """
    policy = get_or_create_sla_policy(db)
    waived = waived_check_ids or set()
    existing_cases = {
        c.check_id: c
        for c in db.scalars(select(FindingCase).where(FindingCase.server_id == server_id)).all()
    }

    ts = ensure_utc(scan_ts)
    for f in findings:
        cid = f.check_id.upper()
        case = existing_cases.get(cid)
        hours = sla_hours_for_severity(policy, f.severity)

        if f.status in {"FAIL", "WARN"}:
            if case is None:
                initial_status = "accepted_risk" if cid in waived else "open"
                case = FindingCase(
                    server_id=server_id,
                    check_id=cid,
                    title=f.title,
                    category=f.category,
                    severity=f.severity,
                    latest_check_status=f.status,
                    latest_finding_id=f.id,
                    task_status=initial_status,
                    opened_at=ts,
                    due_at=ts + timedelta(hours=hours),
                    updated_at=ts,
                )
                db.add(case)
                db.flush()
                db.add(
                    FindingHistory(
                        case_id=case.id,
                        actor_id=actor_id,
                        old_status=None,
                        new_status=initial_status,
                        check_status=f.status,
                        comment=f"Обнаружено нарушение при сканировании #{scan_id} ({f.status})",
                        scan_id=scan_id,
                        created_at=ts,
                    )
                )
                existing_cases[cid] = case
            else:
                prev_check = case.latest_check_status
                prev_task = case.task_status
                case.title = f.title
                case.category = f.category
                case.severity = f.severity
                case.latest_check_status = f.status
                case.latest_finding_id = f.id
                case.updated_at = ts

                if prev_task == "resolved":
                    case.task_status = "reopened"
                    case.resolved_at = None
                    case.reopened_count += 1
                    case.due_at = ts + timedelta(hours=hours)
                    case.escalated_at = None
                    db.add(
                        FindingHistory(
                            case_id=case.id,
                            actor_id=actor_id,
                            old_status=prev_task,
                            new_status="reopened",
                            check_status=f.status,
                            comment=f"Повторное обнаружение нарушения в скане #{scan_id} ({f.status})",
                            scan_id=scan_id,
                            created_at=ts,
                        )
                    )
                elif prev_check == "FAIL" and f.status == "WARN":
                    db.add(
                        FindingHistory(
                            case_id=case.id,
                            actor_id=actor_id,
                            old_status=prev_task,
                            new_status=prev_task,
                            check_status="WARN",
                            comment=f"Улучшение результата проверки FAIL -> WARN в скане #{scan_id}; для закрытия требуется PASS",
                            scan_id=scan_id,
                            created_at=ts,
                        )
                    )
        elif f.status == "PASS" and case is not None:
            prev_task = case.task_status
            case.latest_check_status = "PASS"
            case.latest_finding_id = f.id
            case.updated_at = ts
            if prev_task in ACTIVE_TASK_STATUSES:
                case.task_status = "resolved"
                case.resolved_at = ts
                db.add(
                    FindingHistory(
                        case_id=case.id,
                        actor_id=actor_id,
                        old_status=prev_task,
                        new_status="resolved",
                        check_status="PASS",
                        comment=f"Подтверждено исправление (PASS) в скане #{scan_id}",
                        scan_id=scan_id,
                        created_at=ts,
                    )
                )


def update_finding_case(
    db: Session,
    case_id: int,
    payload: FindingCaseUpdateRequest,
    *,
    principal: Principal,
    request: Request | None = None,
) -> FindingCaseOut:
    case = db.scalar(
        select(FindingCase).options(selectinload(FindingCase.history)).where(FindingCase.id == case_id)
    )
    if case is None:
        raise LookupError("Задача по нарушению не найдена")

    old_status = case.task_status
    target_status = payload.task_status
    comment = (payload.comment or "").strip()
    reason = (payload.reason or comment).strip()

    # Назначение исполнителя переводит Open / Reopened в In Progress
    assigned_now = False
    if payload.owner_user_id is not None:
        user = db.get(User, payload.owner_user_id)
        if not user:
            raise ValueError(f"Пользователь id={payload.owner_user_id} не найден")
        case.owner_user_id = user.id
        case.assignee = payload.assignee.strip() if payload.assignee else (user.display_name or user.username)
        assigned_now = True
    elif payload.assignee is not None and payload.assignee.strip():
        case.assignee = payload.assignee.strip()
        assigned_now = True

    if target_status is None and assigned_now and old_status in {"open", "reopened"}:
        target_status = "in_progress"

    if target_status == "resolved":
        if not principal.has_permission("findings:resolve"):
            raise PermissionError("Закрытие нарушения требует права findings:resolve")
        if case.latest_check_status != "PASS":
            raise ValueError(
                f"Нельзя перевести задачу в Resolved: текущий результат проверки — {case.latest_check_status}, требуется подтверждение PASS"
            )
        case.resolved_at = datetime.now(timezone.utc)

    if target_status in {"accepted_risk", "false_positive"}:
        if not principal.has_permission("findings:resolve"):
            raise PermissionError("Установка особого решения (Accepted Risk / False Positive) требует роли Security Analyst или Administrator")
        if not reason or len(reason) < 3:
            raise ValueError(f"Для статуса {target_status} необходимо указать причину")
        case.decision_reason = reason
        case.decision_author = principal.actor_id

    if target_status == "reopened":
        case.resolved_at = None
        case.reopened_count += 1

    new_status = target_status or old_status
    case.task_status = new_status
    case.updated_at = datetime.now(timezone.utc)

    hist_comment = comment or reason
    if assigned_now and not hist_comment:
        hist_comment = f"Назначен исполнитель: {case.assignee}"
    if not hist_comment:
        hist_comment = f"Статус изменён: {old_status} -> {new_status}"

    db.add(
        FindingHistory(
            case_id=case.id,
            actor_id=principal.actor_id,
            old_status=old_status,
            new_status=new_status,
            check_status=case.latest_check_status,
            comment=hist_comment,
            created_at=datetime.now(timezone.utc),
        )
    )
    db.commit()
    db.refresh(case)

    record_audit_event(
        db,
        actor_id=principal.actor_id,
        actor_role=principal.role,
        action="finding.update",
        object_type="finding_case",
        object_id=str(case.id),
        result="success",
        request=request,
        details={
            "server_id": case.server_id,
            "check_id": case.check_id,
            "old_status": old_status,
            "new_status": new_status,
            "assignee": case.assignee,
            "comment": hist_comment,
        },
    )

    servers = {s.id: s for s in db.scalars(select(Server)).all()}
    return serialize_case(case, servers)


def check_overdue_and_notify(
    db: Session,
    *,
    now: datetime | None = None,
    scoped_server_ids: frozenset[int] | None = None,
) -> dict[str, int]:
    """Проверяет просроченные нарушения, записывает уведомления владельцу и эскалацию руководителю."""
    ref = now or datetime.now(timezone.utc)
    policy = get_or_create_sla_policy(db)

    stmt = select(FindingCase).where(FindingCase.task_status.in_(ACTIVE_TASK_STATUSES))
    if scoped_server_ids is not None:
        if not scoped_server_ids:
            return {"overdue_count": 0, "owner_notifications": 0, "escalations": 0}
        stmt = stmt.where(FindingCase.server_id.in_(scoped_server_ids))
    cases = list(db.scalars(stmt).all())
    servers = {s.id: s for s in db.scalars(select(Server)).all()}

    overdue_count = 0
    owner_notifs = 0
    escalations = 0
    cooldown = timedelta(hours=24)

    for case in cases:
        if not is_case_overdue(case, ref):
            continue
        overdue_count += 1
        srv = servers.get(case.server_id)
        host = srv.hostname if srv else f"server-{case.server_id}"
        owner_target = case.assignee or f"owner:{host}"

        if case.last_notified_at is None or (ref - ensure_utc(case.last_notified_at)) >= cooldown:
            db.add(
                NotificationEvent(
                    event_type="sla_overdue_owner",
                    recipient=owner_target,
                    subject=f"Просрочка SLA: {case.check_id} на {host}",
                    message=f"Нарушение {case.check_id} ({case.severity}) на сервере {host} просрочило срок SLA ({ensure_utc(case.due_at).isoformat()}).",
                    object_type="finding_case",
                    object_id=str(case.id),
                    status="recorded",
                    created_at=ref,
                )
            )
            case.last_notified_at = ref
            owner_notifs += 1

        if case.escalated_at is None:
            db.add(
                NotificationEvent(
                    event_type="sla_escalation_manager",
                    recipient=policy.escalation_manager,
                    subject=f"Эскалация просрочки SLA: {case.check_id} на {host}",
                    message=f"Эскалация руководителю: задача #{case.id} ({case.check_id}, {case.severity}) на {host} не устранена в срок (исполнитель: {owner_target}).",
                    object_type="finding_case",
                    object_id=str(case.id),
                    status="recorded",
                    created_at=ref,
                )
            )
            case.escalated_at = ref
            escalations += 1

    if owner_notifs or escalations:
        db.commit()
    return {
        "overdue_count": overdue_count,
        "owner_notifications": owner_notifs,
        "escalations": escalations,
    }
