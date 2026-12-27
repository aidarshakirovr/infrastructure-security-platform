"""Сервис согласования, жизненного цикла и автоистечения исключений из политик ИБ."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi import Request
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from isp_platform.auth import ROLE_ADMINISTRATOR, Principal
from isp_platform.models import (
    ExceptionHistory,
    FindingCase,
    FindingHistory,
    NotificationEvent,
    PolicyException,
    Server,
    User,
)
from isp_platform.schemas import (
    ExceptionHistoryOut,
    PolicyExceptionCreate,
    PolicyExceptionOut,
    PolicyExceptionUpdate,
)
from isp_platform.services.audit_log_service import record_audit_event
from isp_platform.services.sla_service import get_or_create_sla_policy


def ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def compute_effective_state(exc: PolicyException, now: datetime | None = None) -> str:
    ref = now or datetime.now(timezone.utc)
    if exc.status == "revoked" or exc.approval_status == "revoked":
        return "revoked"
    if exc.status == "rejected" or exc.approval_status == "rejected":
        return "rejected"
    if exc.status == "pending" or exc.approval_status == "pending":
        return "pending"
    if exc.status == "expired" or exc.approval_status == "expired":
        return "expired"
    if ensure_utc(exc.expires_at) <= ref:
        return "expired"
    return "active"


def _reopen_cases_for_exception(
    db: Session,
    exc: PolicyException,
    *,
    reason_comment: str,
    actor_id: str,
    now: datetime,
) -> int:
    """Возвращает в список открытых (reopened) сохраняющиеся FAIL/WARN задачи при истечении или отзыве исключения."""
    stmt = select(FindingCase).where(
        FindingCase.check_id == exc.check_id,
        FindingCase.task_status == "accepted_risk",
        FindingCase.latest_check_status.in_(["FAIL", "WARN"]),
    )
    if exc.server_id is not None:
        stmt = stmt.where(FindingCase.server_id == exc.server_id)
    cases = list(db.scalars(stmt).all())
    reopened = 0
    for c in cases:
        old = c.task_status
        c.task_status = "reopened"
        c.reopened_count += 1
        c.updated_at = now
        db.add(
            FindingHistory(
                case_id=c.id,
                actor_id=actor_id,
                old_status=old,
                new_status="reopened",
                check_status=c.latest_check_status,
                comment=reason_comment,
                created_at=now,
            )
        )
        reopened += 1
    return reopened


def _accept_cases_for_exception(
    db: Session,
    exc: PolicyException,
    *,
    actor_id: str,
    now: datetime,
) -> None:
    """Помечает активные задачи как accepted_risk при согласовании исключения (не меняя FAIL в отчёте аудита)."""
    stmt = select(FindingCase).where(
        FindingCase.check_id == exc.check_id,
        FindingCase.task_status.in_(["open", "in_progress", "pending_verification", "reopened"]),
    )
    if exc.server_id is not None:
        stmt = stmt.where(FindingCase.server_id == exc.server_id)
    for c in db.scalars(stmt).all():
        old = c.task_status
        c.task_status = "accepted_risk"
        c.decision_reason = exc.reason
        c.decision_author = exc.approved_by or actor_id
        c.updated_at = now
        db.add(
            FindingHistory(
                case_id=c.id,
                actor_id=actor_id,
                old_status=old,
                new_status="accepted_risk",
                check_status=c.latest_check_status,
                comment=f"Согласовано временное исключение #{exc.id} до {ensure_utc(exc.expires_at).strftime('%Y-%m-%d %H:%M UTC')}",
                created_at=now,
            )
        )


def sync_exception_expirations(db: Session, now: datetime | None = None) -> dict[str, int]:
    """Автоматически прекращает просроченные исключения, переоткрывает нарушения и создаёт напоминания."""
    ref = now or datetime.now(timezone.utc)
    policy = get_or_create_sla_policy(db)
    reminder_window = timedelta(hours=policy.exception_reminder_hours)

    approved_excs = list(
        db.scalars(
            select(PolicyException).where(
                PolicyException.approval_status == "approved",
                PolicyException.status == "active",
            )
        ).all()
    )

    expired_count = 0
    reopened_cases = 0
    reminders_recorded = 0

    for exc in approved_excs:
        exp_ts = ensure_utc(exc.expires_at)
        if exp_ts <= ref:
            exc.status = "expired"
            exc.approval_status = "expired"
            db.add(
                ExceptionHistory(
                    exception_id=exc.id,
                    action="expired",
                    actor_id="system:expiration",
                    reason="Срок действия исключения истёк автоматически",
                    old_expires_at=exp_ts,
                    new_expires_at=exp_ts,
                    created_at=ref,
                )
            )
            reopened_cases += _reopen_cases_for_exception(
                db,
                exc,
                reason_comment=f"Истёк срок исключения #{exc.id}; нарушение возвращено в работу",
                actor_id="system:expiration",
                now=ref,
            )
            db.add(
                NotificationEvent(
                    event_type="exception_expired",
                    recipient=exc.resource_owner or exc.requested_by or "security-team",
                    subject=f"Истекло исключение #{exc.id} ({exc.check_id})",
                    message=f"Срок действия исключения #{exc.id} по проверке {exc.check_id} истёк. Сохраняющиеся нарушения переоткрыты.",
                    object_type="exception",
                    object_id=str(exc.id),
                    status="recorded",
                    created_at=ref,
                )
            )
            record_audit_event(
                db,
                actor_id="system:expiration",
                actor_role="system",
                action="exception.expire",
                object_type="exception",
                object_id=str(exc.id),
                result="success",
                details={"check_id": exc.check_id, "server_id": exc.server_id},
                commit=False,
            )
            expired_count += 1
        elif exp_ts - ref <= reminder_window and exc.reminder_sent_at is None:
            owner_recipient = exc.resource_owner or exc.requested_by or "resource-owner"
            approver_recipient = exc.approver_username or exc.approved_by or "security-approver"
            db.add(
                NotificationEvent(
                    event_type="exception_expiring_owner",
                    recipient=owner_recipient,
                    subject=f"Скоро истекает исключение #{exc.id} ({exc.check_id})",
                    message=f"Исключение #{exc.id} по проверке {exc.check_id} истекает {exp_ts.isoformat()}. Запланируйте устранение или продление.",
                    object_type="exception",
                    object_id=str(exc.id),
                    status="recorded",
                    created_at=ref,
                )
            )
            db.add(
                NotificationEvent(
                    event_type="exception_expiring_approver",
                    recipient=approver_recipient,
                    subject=f"Напоминание согласующему: исключение #{exc.id} ({exc.check_id})",
                    message=f"Согласованное исключение #{exc.id} ({exc.check_id}) истекает {exp_ts.isoformat()}.",
                    object_type="exception",
                    object_id=str(exc.id),
                    status="recorded",
                    created_at=ref,
                )
            )
            exc.reminder_sent_at = ref
            reminders_recorded += 2

    if expired_count or reminders_recorded:
        db.commit()

    return {
        "expired_count": expired_count,
        "reopened_cases": reopened_cases,
        "reminders_recorded": reminders_recorded,
    }


def get_active_exception_lookup(
    db: Session, now: datetime | None = None
) -> dict[tuple[int | None, str], int]:
    """Карта действующих (approved и не истёкших) исключений: (server_id | None, check_id) -> exception.id."""
    ref = now or datetime.now(timezone.utc)
    sync_exception_expirations(db, now=ref)
    rows = db.scalars(
        select(PolicyException).where(
            PolicyException.status == "active",
            PolicyException.approval_status == "approved",
        )
    ).all()
    lookup: dict[tuple[int | None, str], int] = {}
    best_exp: dict[tuple[int | None, str], datetime] = {}
    for exc in rows:
        exp_ts = ensure_utc(exc.expires_at)
        if exp_ts > ref:
            key = (exc.server_id, exc.check_id.upper())
            prev_ts = best_exp.get(key)
            if prev_ts is None or exp_ts > prev_ts:
                lookup[key] = exc.id
                best_exp[key] = exp_ts
    return lookup


def match_exception(
    lookup: dict[tuple[int | None, str], int],
    server_id: int,
    check_id: str,
) -> int | None:
    cid = check_id.upper()
    return lookup.get((server_id, cid)) or lookup.get((None, cid))


def serialize_exception(
    exc: PolicyException,
    servers: dict[int, str],
    now: datetime | None = None,
) -> PolicyExceptionOut:
    state = compute_effective_state(exc, now)
    hist = [
        ExceptionHistoryOut(
            id=h.id,
            exception_id=h.exception_id,
            action=h.action,
            actor_id=h.actor_id,
            reason=h.reason,
            old_expires_at=ensure_utc(h.old_expires_at) if h.old_expires_at else None,
            new_expires_at=ensure_utc(h.new_expires_at) if h.new_expires_at else None,
            created_at=ensure_utc(h.created_at),
        )
        for h in getattr(exc, "history", [])
    ]
    return PolicyExceptionOut(
        id=exc.id,
        server_id=exc.server_id,
        hostname=servers.get(exc.server_id) if exc.server_id is not None else None,
        check_id=exc.check_id,
        reason=exc.reason,
        approved_by=exc.approved_by,
        ticket_ref=exc.ticket_ref,
        resource_owner=exc.resource_owner,
        requested_by=exc.requested_by,
        requested_by_user_id=exc.requested_by_user_id,
        approver_username=exc.approver_username,
        approver_user_id=exc.approver_user_id,
        compensating_controls=exc.compensating_controls,
        jira_url=exc.jira_url,
        approval_status=exc.approval_status,
        approved_at=ensure_utc(exc.approved_at) if exc.approved_at else None,
        rejected_by=exc.rejected_by,
        rejected_at=ensure_utc(exc.rejected_at) if exc.rejected_at else None,
        rejection_reason=exc.rejection_reason,
        revoked_by=exc.revoked_by,
        revocation_reason=exc.revocation_reason,
        created_at=ensure_utc(exc.created_at),
        expires_at=ensure_utc(exc.expires_at),
        status=exc.status,
        effective_state=state,  # type: ignore[arg-type]
        revoked_at=ensure_utc(exc.revoked_at) if exc.revoked_at else None,
        history=hist,
    )


def list_exceptions(
    db: Session,
    state: str | None = None,
    server_id: int | None = None,
    scoped_server_ids: frozenset[int] | None = None,
) -> list[PolicyExceptionOut]:
    now = datetime.now(timezone.utc)
    sync_exception_expirations(db, now=now)
    servers = {s.id: s.hostname for s in db.scalars(select(Server)).all()}
    stmt = (
        select(PolicyException)
        .options(selectinload(PolicyException.history))
        .order_by(PolicyException.created_at.desc(), PolicyException.id.desc())
    )
    if server_id is not None:
        stmt = stmt.where((PolicyException.server_id == server_id) | (PolicyException.server_id.is_(None)))
    elif scoped_server_ids is not None:
        if not scoped_server_ids:
            return []
        stmt = stmt.where(PolicyException.server_id.in_(scoped_server_ids))
    rows = db.scalars(stmt).all()
    items = [serialize_exception(r, servers, now) for r in rows]
    if state:
        items = [i for i in items if i.effective_state == state]
    return items


def create_exception(
    db: Session,
    payload: PolicyExceptionCreate,
    *,
    principal: Principal | None = None,
    request: Request | None = None,
    auto_approve: bool | None = None,
) -> PolicyExceptionOut:
    server_id = payload.server_id
    if server_id is None and payload.hostname:
        srv = db.scalar(select(Server).where(Server.hostname == payload.hostname))
        if not srv:
            raise ValueError(f"Сервер '{payload.hostname}' не найден")
        server_id = srv.id
    elif server_id is not None:
        srv = db.get(Server, server_id)
        if not srv:
            raise ValueError(f"Сервер id={server_id} не найден")

    # Проверяем права на сервер для ограниченных ролей
    if principal is not None and principal.is_server_scoped:
        if server_id is None or not principal.can_access_server(server_id):
            raise PermissionError("Доступ к указанному серверу запрещён (или глобальное исключение недоступно)")

    approver_user_id = payload.approver_user_id
    approver_username = payload.approver_username.strip() if payload.approver_username else None
    if approver_user_id is not None and not approver_username:
        u = db.get(User, approver_user_id)
        if not u:
            raise ValueError(f"Согласующий id={approver_user_id} не найден")
        approver_username = u.username
    elif approver_username and approver_user_id is None:
        u = db.scalar(select(User).where(User.username == approver_username))
        if u:
            approver_user_id = u.id

    actor_id = principal.actor_id if principal else "local-demo"
    actor_role = principal.role if principal else "administrator"
    requested_by = principal.username if principal else "local-demo"
    requested_by_user_id = principal.user_id if principal else None
    resource_owner = (payload.resource_owner or requested_by).strip()

    # Пользовательские сессии и OIDC всегда создают заявку в статусе pending (без самосогласования).
    # В режиме local_demo / bootstrap_token (совместимость с v1.0) прямое создание с approved_by
    # без approver_username активирует исключение сразу, если не передано auto_approve=False.
    is_user_workflow = (
        principal is not None
        and principal.user_id is not None
    ) or bool(approver_username or approver_user_id) or not payload.approved_by.strip()

    should_auto_approve = (not is_user_workflow) if auto_approve is None else auto_approve
    now = datetime.now(timezone.utc)
    exp_ts = ensure_utc(payload.expires_at)

    exc = PolicyException(
        server_id=server_id,
        check_id=payload.check_id.strip().upper(),
        reason=payload.reason.strip(),
        approved_by=payload.approved_by.strip() if should_auto_approve else "",
        ticket_ref=payload.ticket_ref.strip() if payload.ticket_ref else None,
        resource_owner=resource_owner,
        requested_by=requested_by,
        requested_by_user_id=requested_by_user_id,
        approver_username=approver_username,
        approver_user_id=approver_user_id,
        compensating_controls=payload.compensating_controls.strip(),
        jira_url=payload.jira_url.strip() if payload.jira_url else None,
        approval_status="approved" if should_auto_approve else "pending",
        approved_at=now if should_auto_approve else None,
        expires_at=exp_ts,
        status="active" if should_auto_approve else "pending",
    )
    db.add(exc)
    db.flush()

    db.add(
        ExceptionHistory(
            exception_id=exc.id,
            action="requested",
            actor_id=actor_id,
            reason=exc.reason,
            new_expires_at=exp_ts,
            created_at=now,
        )
    )
    if should_auto_approve:
        db.add(
            ExceptionHistory(
                exception_id=exc.id,
                action="approved",
                actor_id=exc.approved_by or actor_id,
                reason="Прямая регистрация исключения",
                new_expires_at=exp_ts,
                created_at=now,
            )
        )
        if exp_ts > now:
            _accept_cases_for_exception(db, exc, actor_id=actor_id, now=now)

    db.commit()
    db.refresh(exc)

    record_audit_event(
        db,
        actor_id=actor_id,
        actor_role=actor_role,
        action="exception.request",
        object_type="exception",
        object_id=str(exc.id),
        result="success",
        request=request,
        details={
            "check_id": exc.check_id,
            "server_id": exc.server_id,
            "ticket_ref": exc.ticket_ref,
            "jira_url": exc.jira_url,
            "approval_status": exc.approval_status,
            "approver_username": exc.approver_username,
        },
    )

    servers = {s.id: s.hostname for s in db.scalars(select(Server)).all()}
    return serialize_exception(exc, servers)


def _is_self_approval(exc: PolicyException, principal: Principal) -> bool:
    if principal.user_id is not None and exc.requested_by_user_id is not None:
        if principal.user_id == exc.requested_by_user_id:
            return True
    if exc.requested_by and principal.username.lower() == exc.requested_by.lower():
        if principal.auth_method not in {"local_demo", "bootstrap_token"}:
            return True
    if exc.resource_owner and principal.username.lower() == exc.resource_owner.lower():
        if principal.auth_method not in {"local_demo", "bootstrap_token"}:
            return True
    return False


def approve_exception(
    db: Session,
    exception_id: int,
    *,
    reason: str = "",
    principal: Principal,
    request: Request | None = None,
) -> PolicyExceptionOut:
    exc = db.scalar(
        select(PolicyException)
        .options(selectinload(PolicyException.history))
        .where(PolicyException.id == exception_id)
    )
    if not exc:
        raise LookupError("Исключение не найдено")
    if exc.approval_status != "pending":
        raise ValueError(f"Заявка #{exc.id} не находится в статусе ожидания согласования ({exc.approval_status})")

    if _is_self_approval(exc, principal):
        record_audit_event(
            db,
            actor_id=principal.actor_id,
            actor_role=principal.role,
            action="exception.approve",
            object_type="exception",
            object_id=str(exc.id),
            result="denied",
            request=request,
            details={"reason": "self_approval_forbidden", "ticket_ref": exc.ticket_ref},
        )
        raise PermissionError("Запрещено самостоятельно согласовывать собственную заявку на исключение")

    # Если назначен конкретный согласующий, одобрять может он либо Administrator (не автор)
    if exc.approver_user_id is not None and principal.user_id != exc.approver_user_id:
        if principal.role != ROLE_ADMINISTRATOR:
            raise PermissionError("Заявка назначена другому согласующему")
    elif exc.approver_username and principal.username.lower() != exc.approver_username.lower():
        if principal.role != ROLE_ADMINISTRATOR:
            raise PermissionError("Заявка назначена другому согласующему")

    now = datetime.now(timezone.utc)
    exc.approval_status = "approved"
    exc.status = "active"
    exc.approved_by = principal.display_name or principal.username
    exc.approved_at = now

    db.add(
        ExceptionHistory(
            exception_id=exc.id,
            action="approved",
            actor_id=principal.actor_id,
            reason=reason.strip() or "Исключение согласовано",
            new_expires_at=ensure_utc(exc.expires_at),
            created_at=now,
        )
    )
    if ensure_utc(exc.expires_at) > now:
        _accept_cases_for_exception(db, exc, actor_id=principal.actor_id, now=now)

    db.commit()
    db.refresh(exc)

    record_audit_event(
        db,
        actor_id=principal.actor_id,
        actor_role=principal.role,
        action="exception.approve",
        object_type="exception",
        object_id=str(exc.id),
        result="success",
        request=request,
        details={"check_id": exc.check_id, "ticket_ref": exc.ticket_ref, "reason": reason.strip()},
    )

    servers = {s.id: s.hostname for s in db.scalars(select(Server)).all()}
    return serialize_exception(exc, servers)


def reject_exception(
    db: Session,
    exception_id: int,
    *,
    reason: str,
    principal: Principal,
    request: Request | None = None,
) -> PolicyExceptionOut:
    exc = db.scalar(
        select(PolicyException)
        .options(selectinload(PolicyException.history))
        .where(PolicyException.id == exception_id)
    )
    if not exc:
        raise LookupError("Исключение не найдено")
    if exc.approval_status != "pending":
        raise ValueError(f"Заявка #{exc.id} не находится в статусе ожидания согласования ({exc.approval_status})")
    if not reason.strip():
        raise ValueError("При отказе необходимо указать причину")

    now = datetime.now(timezone.utc)
    exc.approval_status = "rejected"
    exc.status = "rejected"
    exc.rejected_by = principal.actor_id
    exc.rejected_at = now
    exc.rejection_reason = reason.strip()

    db.add(
        ExceptionHistory(
            exception_id=exc.id,
            action="rejected",
            actor_id=principal.actor_id,
            reason=reason.strip(),
            created_at=now,
        )
    )
    db.commit()
    db.refresh(exc)

    record_audit_event(
        db,
        actor_id=principal.actor_id,
        actor_role=principal.role,
        action="exception.reject",
        object_type="exception",
        object_id=str(exc.id),
        result="success",
        request=request,
        details={"check_id": exc.check_id, "ticket_ref": exc.ticket_ref, "reason": reason.strip()},
    )

    servers = {s.id: s.hostname for s in db.scalars(select(Server)).all()}
    return serialize_exception(exc, servers)


def update_exception(
    db: Session,
    exception_id: int,
    payload: PolicyExceptionUpdate,
    *,
    principal: Principal | None = None,
    request: Request | None = None,
) -> PolicyExceptionOut | None:
    exc = db.scalar(
        select(PolicyException)
        .options(selectinload(PolicyException.history))
        .where(PolicyException.id == exception_id)
    )
    if not exc:
        return None
    actor_id = principal.actor_id if principal else "local-demo"
    actor_role = principal.role if principal else "administrator"
    now = datetime.now(timezone.utc)

    if payload.reason is not None:
        exc.reason = payload.reason.strip()
    if payload.compensating_controls is not None:
        exc.compensating_controls = payload.compensating_controls.strip()
    if payload.jira_url is not None:
        exc.jira_url = payload.jira_url.strip() or None
    if payload.expires_at is not None:
        old_exp = ensure_utc(exc.expires_at)
        new_exp = ensure_utc(payload.expires_at)
        exc.expires_at = new_exp
        exc.reminder_sent_at = None
        db.add(
            ExceptionHistory(
                exception_id=exc.id,
                action="expiry_changed",
                actor_id=actor_id,
                reason=payload.change_reason.strip() or "Изменение срока действия исключения",
                old_expires_at=old_exp,
                new_expires_at=new_exp,
                created_at=now,
            )
        )
    if payload.status is not None:
        exc.status = payload.status
        if payload.status == "revoked":
            exc.approval_status = "revoked"
            exc.revoked_at = now
            exc.revoked_by = actor_id
            exc.revocation_reason = payload.change_reason.strip() or "Отзыв исключения"
            _reopen_cases_for_exception(
                db,
                exc,
                reason_comment=f"Исключение #{exc.id} отозвано ({exc.revocation_reason})",
                actor_id=actor_id,
                now=now,
            )
        else:
            exc.revoked_at = None

    db.commit()
    db.refresh(exc)

    record_audit_event(
        db,
        actor_id=actor_id,
        actor_role=actor_role,
        action="exception.update",
        object_type="exception",
        object_id=str(exc.id),
        result="success",
        request=request,
        details={"check_id": exc.check_id, "ticket_ref": exc.ticket_ref, "status": exc.status},
    )

    servers = {s.id: s.hostname for s in db.scalars(select(Server)).all()}
    return serialize_exception(exc, servers)


def revoke_exception(
    db: Session,
    exception_id: int,
    *,
    reason: str = "",
    principal: Principal | None = None,
    request: Request | None = None,
) -> PolicyExceptionOut | None:
    exc = db.scalar(
        select(PolicyException)
        .options(selectinload(PolicyException.history))
        .where(PolicyException.id == exception_id)
    )
    if not exc:
        return None
    actor_id = principal.actor_id if principal else "local-demo"
    actor_role = principal.role if principal else "administrator"
    now = datetime.now(timezone.utc)
    rev_reason = reason.strip() or "Отзыв исключения"

    exc.status = "revoked"
    exc.approval_status = "revoked"
    exc.revoked_at = now
    exc.revoked_by = actor_id
    exc.revocation_reason = rev_reason

    db.add(
        ExceptionHistory(
            exception_id=exc.id,
            action="revoked",
            actor_id=actor_id,
            reason=rev_reason,
            old_expires_at=ensure_utc(exc.expires_at),
            created_at=now,
        )
    )
    _reopen_cases_for_exception(
        db,
        exc,
        reason_comment=f"Исключение #{exc.id} отозвано ({rev_reason}); нарушение возвращено в работу",
        actor_id=actor_id,
        now=now,
    )
    db.commit()
    db.refresh(exc)

    record_audit_event(
        db,
        actor_id=actor_id,
        actor_role=actor_role,
        action="exception.revoke",
        object_type="exception",
        object_id=str(exc.id),
        result="success",
        request=request,
        details={"check_id": exc.check_id, "ticket_ref": exc.ticket_ref, "reason": rev_reason},
    )

    servers = {s.id: s.hostname for s in db.scalars(select(Server)).all()}
    return serialize_exception(exc, servers)


find_waiver = match_exception
