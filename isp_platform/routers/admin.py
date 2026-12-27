"""Администрирование: пользователи, роли, сервисные учётки, политика SLA и уведомления."""

from __future__ import annotations

import json
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from isp_platform.auth import (
    ALL_PERMISSIONS,
    ROLE_LABELS,
    Principal,
    generate_service_token,
    hash_password,
    require_permission,
    revoke_user_sessions,
)
from isp_platform.database import get_db
from isp_platform.models import (
    NotificationEvent,
    Server,
    ServiceAccount,
    User,
    UserServerAssignment,
)
from isp_platform.schemas import (
    NotificationEventOut,
    ServiceAccountCreatedOut,
    ServiceAccountCreateRequest,
    ServiceAccountOut,
    SlaPolicyOut,
    SlaPolicyUpdateRequest,
    UserCreateRequest,
    UserOut,
    UserUpdateRequest,
)
from isp_platform.services.audit_log_service import record_audit_event
from isp_platform.services.sla_service import (
    ensure_utc,
    get_or_create_sla_policy,
    serialize_sla_policy,
    update_sla_policy,
)

router = APIRouter(prefix="/api/v1", tags=["admin"])


def _serialize_user(user: User, server_map: dict[int, str]) -> UserOut:
    sids = sorted(a.server_id for a in user.server_assignments)
    return UserOut(
        id=user.id,
        username=user.username,
        email=user.email,
        display_name=user.display_name,
        role=user.role,
        role_label=ROLE_LABELS.get(user.role, user.role),
        is_active=user.is_active,
        assigned_server_ids=sids,
        assigned_hostnames=[server_map.get(sid, f"server-{sid}") for sid in sids],
        created_at=ensure_utc(user.created_at),
        updated_at=ensure_utc(user.updated_at),
    )


def _serialize_sa(sa: ServiceAccount) -> ServiceAccountOut:
    return ServiceAccountOut(
        id=sa.id,
        name=sa.name,
        description=sa.description,
        scopes=json.loads(sa.scopes_json or "[]"),
        allowed_server_ids=json.loads(sa.allowed_server_ids_json or "[]"),
        token_prefix=sa.token_prefix,
        is_active=sa.is_active,
        created_by=sa.created_by,
        created_at=ensure_utc(sa.created_at),
        expires_at=ensure_utc(sa.expires_at) if sa.expires_at else None,
        last_used_at=ensure_utc(sa.last_used_at) if sa.last_used_at else None,
        revoked_at=ensure_utc(sa.revoked_at) if sa.revoked_at else None,
    )


@router.get("/admin/users", response_model=list[UserOut])
def list_users(
    _principal: Principal = Depends(require_permission("admin:users")),
    db: Session = Depends(get_db),
) -> list[UserOut]:
    servers = {s.id: s.hostname for s in db.scalars(select(Server)).all()}
    users = db.scalars(
        select(User).options(selectinload(User.server_assignments)).order_by(User.username.asc())
    ).all()
    return [_serialize_user(u, servers) for u in users]


@router.post("/admin/users", response_model=UserOut, status_code=201)
def create_user(
    payload: UserCreateRequest,
    request: Request,
    principal: Principal = Depends(require_permission("admin:users", is_write=True)),
    db: Session = Depends(get_db),
) -> UserOut:
    username = payload.username.strip()
    if db.scalar(select(User).where(User.username == username)):
        raise HTTPException(status_code=409, detail=f"Пользователь '{username}' уже существует")

    user = User(
        username=username,
        email=payload.email.strip(),
        display_name=payload.display_name.strip() or username,
        role=payload.role,
        password_hash=hash_password(payload.password) if payload.password else None,
        is_active=True,
    )
    db.add(user)
    db.flush()

    if payload.assigned_server_ids:
        existing_sids = set(db.scalars(select(Server.id).where(Server.id.in_(payload.assigned_server_ids))).all())
        for sid in sorted(existing_sids):
            db.add(UserServerAssignment(user_id=user.id, server_id=sid))

    db.commit()
    user = db.scalar(select(User).options(selectinload(User.server_assignments)).where(User.id == user.id))  # type: ignore[assignment]

    record_audit_event(
        db,
        actor_id=principal.actor_id,
        actor_role=principal.role,
        action="user.create",
        object_type="user",
        object_id=str(user.id),
        result="success",
        request=request,
        details={"username": user.username, "role": user.role, "assigned_server_ids": payload.assigned_server_ids},
    )

    servers = {s.id: s.hostname for s in db.scalars(select(Server)).all()}
    return _serialize_user(user, servers)


@router.patch("/admin/users/{user_id}", response_model=UserOut)
def update_user(
    user_id: int,
    payload: UserUpdateRequest,
    request: Request,
    principal: Principal = Depends(require_permission("admin:users", is_write=True)),
    db: Session = Depends(get_db),
) -> UserOut:
    user = db.scalar(select(User).options(selectinload(User.server_assignments)).where(User.id == user_id))
    if not user:
        raise HTTPException(status_code=404, detail="Пользователь не найден")

    changes: dict[str, object] = {}
    old_role = user.role
    if payload.email is not None:
        user.email = payload.email.strip()
        changes["email"] = user.email
    if payload.display_name is not None:
        user.display_name = payload.display_name.strip()
        changes["display_name"] = user.display_name
    if payload.role is not None and payload.role != user.role:
        user.role = payload.role
        changes["role"] = {"old": old_role, "new": user.role}
    if payload.is_active is not None and payload.is_active != user.is_active:
        user.is_active = payload.is_active
        changes["is_active"] = user.is_active
        if not user.is_active:
            revoke_user_sessions(db, user)
    if payload.password is not None:
        user.password_hash = hash_password(payload.password)
        changes["password_changed"] = True
    if payload.assigned_server_ids is not None:
        existing_sids = set(db.scalars(select(Server.id).where(Server.id.in_(payload.assigned_server_ids))).all())
        for a in list(user.server_assignments):
            db.delete(a)
        db.flush()
        for sid in sorted(existing_sids):
            db.add(UserServerAssignment(user_id=user.id, server_id=sid))
        changes["assigned_server_ids"] = sorted(existing_sids)

    db.commit()
    reloaded = db.scalar(select(User).options(selectinload(User.server_assignments)).where(User.id == user_id))
    assert reloaded is not None
    user = reloaded

    action = "user.role_change" if "role" in changes else "user.update"
    record_audit_event(
        db,
        actor_id=principal.actor_id,
        actor_role=principal.role,
        action=action,
        object_type="user",
        object_id=str(user.id),
        result="success",
        request=request,
        details={"username": user.username, "changes": changes},
    )

    servers = {s.id: s.hostname for s in db.scalars(select(Server)).all()}
    return _serialize_user(user, servers)


@router.post("/admin/users/{user_id}/revoke-sessions")
def revoke_sessions_for_user(
    user_id: int,
    request: Request,
    principal: Principal = Depends(require_permission("admin:users", is_write=True)),
    db: Session = Depends(get_db),
) -> dict[str, int | str]:
    user = db.get(User, user_id)
    if not user:
        raise HTTPException(status_code=404, detail="Пользователь не найден")
    count = revoke_user_sessions(db, user)
    record_audit_event(
        db,
        actor_id=principal.actor_id,
        actor_role=principal.role,
        action="user.sessions_revoke",
        object_type="user",
        object_id=str(user.id),
        result="success",
        request=request,
        details={"username": user.username, "revoked_sessions": count},
    )
    return {"status": "ok", "revoked_sessions": count}


# --- Service Accounts ---

@router.get("/admin/service-accounts", response_model=list[ServiceAccountOut])
def list_service_accounts(
    _principal: Principal = Depends(require_permission("admin:service_accounts")),
    db: Session = Depends(get_db),
) -> list[ServiceAccountOut]:
    rows = db.scalars(select(ServiceAccount).order_by(ServiceAccount.name.asc())).all()
    return [_serialize_sa(r) for r in rows]


@router.post("/admin/service-accounts", response_model=ServiceAccountCreatedOut, status_code=201)
def create_service_account(
    payload: ServiceAccountCreateRequest,
    request: Request,
    principal: Principal = Depends(require_permission("admin:service_accounts", is_write=True)),
    db: Session = Depends(get_db),
) -> ServiceAccountCreatedOut:
    name = payload.name.strip()
    if db.scalar(select(ServiceAccount).where(ServiceAccount.name == name)):
        raise HTTPException(status_code=409, detail=f"Сервисная учётка '{name}' уже существует")

    if not payload.scopes:
        raise HTTPException(status_code=422, detail="Для сервисной учётной записи требуется хотя бы одно право (scope)")
    invalid_scopes = [s for s in payload.scopes if s not in ALL_PERMISSIONS]
    if invalid_scopes:
        raise HTTPException(status_code=422, detail=f"Неизвестные права (scopes): {invalid_scopes}")
    forbidden_sa_scopes = [s for s in payload.scopes if s in {"admin:users", "admin:service_accounts"}]
    if forbidden_sa_scopes:
        raise HTTPException(
            status_code=422,
            detail=f"Сервисным учётным записям запрещены административные права управления доступом: {forbidden_sa_scopes}",
        )

    raw_token, prefix, tok_hash = generate_service_token()
    sa = ServiceAccount(
        name=name,
        description=payload.description.strip(),
        scopes_json=json.dumps(sorted(set(payload.scopes))),
        allowed_server_ids_json=json.dumps(sorted(set(payload.allowed_server_ids))),
        token_prefix=prefix,
        token_hash=tok_hash,
        is_active=True,
        created_by=principal.actor_id,
        expires_at=ensure_utc(payload.expires_at) if payload.expires_at else None,
    )
    db.add(sa)
    db.commit()
    db.refresh(sa)

    record_audit_event(
        db,
        actor_id=principal.actor_id,
        actor_role=principal.role,
        action="service_account.create",
        object_type="service_account",
        object_id=str(sa.id),
        result="success",
        request=request,
        details={"name": sa.name, "scopes": payload.scopes, "token_prefix": prefix},
    )

    base = _serialize_sa(sa)
    return ServiceAccountCreatedOut(**base.model_dump(), token=raw_token)


@router.post("/admin/service-accounts/{sa_id}/revoke", response_model=ServiceAccountOut)
def revoke_service_account(
    sa_id: int,
    request: Request,
    principal: Principal = Depends(require_permission("admin:service_accounts", is_write=True)),
    db: Session = Depends(get_db),
) -> ServiceAccountOut:
    sa = db.get(ServiceAccount, sa_id)
    if not sa:
        raise HTTPException(status_code=404, detail="Сервисная учётка не найдена")
    sa.is_active = False
    sa.revoked_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(sa)

    record_audit_event(
        db,
        actor_id=principal.actor_id,
        actor_role=principal.role,
        action="service_account.revoke",
        object_type="service_account",
        object_id=str(sa.id),
        result="success",
        request=request,
        details={"name": sa.name},
    )
    return _serialize_sa(sa)


# --- SLA Policy & Notifications ---

@router.get("/policies/sla", response_model=SlaPolicyOut)
def read_sla_policy(
    _principal: Principal = Depends(require_permission("findings:read")),
    db: Session = Depends(get_db),
) -> SlaPolicyOut:
    return serialize_sla_policy(get_or_create_sla_policy(db))


@router.put("/policies/sla", response_model=SlaPolicyOut)
def write_sla_policy(
    payload: SlaPolicyUpdateRequest,
    request: Request,
    principal: Principal = Depends(require_permission("admin:policies", is_write=True)),
    db: Session = Depends(get_db),
) -> SlaPolicyOut:
    return update_sla_policy(db, payload, principal=principal, request=request)


@router.get("/notifications", response_model=list[NotificationEventOut])
def list_notifications(
    event_type: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    _principal: Principal = Depends(require_permission("audit_log:read")),
    db: Session = Depends(get_db),
) -> list[NotificationEventOut]:
    stmt = select(NotificationEvent).order_by(NotificationEvent.created_at.desc(), NotificationEvent.id.desc())
    if event_type:
        stmt = stmt.where(NotificationEvent.event_type == event_type.strip())
    rows = db.scalars(stmt.limit(limit)).all()
    return [
        NotificationEventOut(
            id=r.id,
            event_type=r.event_type,
            recipient=r.recipient,
            subject=r.subject,
            message=r.message,
            object_type=r.object_type,
            object_id=r.object_id,
            status=r.status,
            created_at=ensure_utc(r.created_at),
        )
        for r in rows
    ]
