"""Управление и согласование временных исключений из политик ИБ (с учётом RBAC)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy.orm import Session

from isp_platform.auth import Principal, assert_server_access, require_permission
from isp_platform.database import get_db
from isp_platform.models import PolicyException
from isp_platform.schemas import (
    PolicyExceptionCreate,
    PolicyExceptionDecisionRequest,
    PolicyExceptionOut,
    PolicyExceptionUpdate,
)
from isp_platform.services.exception_service import (
    approve_exception,
    create_exception,
    list_exceptions,
    reject_exception,
    revoke_exception,
    sync_exception_expirations,
    update_exception,
)

router = APIRouter(prefix="/api/v1/exceptions", tags=["exceptions"])


@router.get("", response_model=list[PolicyExceptionOut])
def get_exceptions(
    request: Request,
    state: str | None = Query(default=None, description="pending | active | expired | rejected | revoked"),
    server_id: int | None = Query(default=None),
    principal: Principal = Depends(require_permission("exceptions:read")),
    db: Session = Depends(get_db),
) -> list[PolicyExceptionOut]:
    if server_id is not None:
        assert_server_access(principal, server_id, db=db, request=request)
    return list_exceptions(
        db,
        state=state,
        server_id=server_id,
        scoped_server_ids=principal.scoped_server_ids,
    )


@router.post("", response_model=PolicyExceptionOut, status_code=201)
def post_exception(
    payload: PolicyExceptionCreate,
    request: Request,
    principal: Principal = Depends(require_permission("exceptions:request", is_write=True)),
    db: Session = Depends(get_db),
) -> PolicyExceptionOut:
    try:
        return create_exception(db, payload, principal=principal, request=request)
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post("/{exception_id}/approve", response_model=PolicyExceptionOut)
def post_approve_exception(
    exception_id: int,
    payload: PolicyExceptionDecisionRequest | None = None,
    request: Request = None,  # type: ignore[assignment]
    principal: Principal = Depends(require_permission("exceptions:approve", is_write=True)),
    db: Session = Depends(get_db),
) -> PolicyExceptionOut:
    try:
        return approve_exception(
            db,
            exception_id,
            reason=payload.reason if payload else "",
            principal=principal,
            request=request,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.post("/{exception_id}/reject", response_model=PolicyExceptionOut)
def post_reject_exception(
    exception_id: int,
    payload: PolicyExceptionDecisionRequest,
    request: Request,
    principal: Principal = Depends(require_permission("exceptions:approve", is_write=True)),
    db: Session = Depends(get_db),
) -> PolicyExceptionOut:
    try:
        return reject_exception(
            db,
            exception_id,
            reason=payload.reason,
            principal=principal,
            request=request,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.post("/{exception_id}/revoke", response_model=PolicyExceptionOut)
def post_revoke_exception(
    exception_id: int,
    payload: PolicyExceptionDecisionRequest | None = None,
    request: Request = None,  # type: ignore[assignment]
    principal: Principal = Depends(require_permission("exceptions:manage", is_write=True)),
    db: Session = Depends(get_db),
) -> PolicyExceptionOut:
    updated = revoke_exception(
        db,
        exception_id,
        reason=payload.reason if payload else "",
        principal=principal,
        request=request,
    )
    if not updated:
        raise HTTPException(status_code=404, detail="Исключение не найдено")
    return updated


@router.patch("/{exception_id}", response_model=PolicyExceptionOut)
def patch_exception(
    exception_id: int,
    payload: PolicyExceptionUpdate,
    request: Request,
    principal: Principal = Depends(require_permission("exceptions:manage", is_write=True)),
    db: Session = Depends(get_db),
) -> PolicyExceptionOut:
    existing = db.get(PolicyException, exception_id)
    if not existing:
        raise HTTPException(status_code=404, detail="Исключение не найдено")
    if existing.server_id is not None:
        assert_server_access(principal, existing.server_id, db=db, request=request)
    updated = update_exception(db, exception_id, payload, principal=principal, request=request)
    if not updated:
        raise HTTPException(status_code=404, detail="Исключение не найдено")
    return updated


@router.delete("/{exception_id}", response_model=PolicyExceptionOut)
def delete_exception(
    exception_id: int,
    request: Request,
    principal: Principal = Depends(require_permission("exceptions:manage", is_write=True)),
    db: Session = Depends(get_db),
) -> PolicyExceptionOut:
    updated = revoke_exception(db, exception_id, principal=principal, request=request)
    if not updated:
        raise HTTPException(status_code=404, detail="Исключение не найдено")
    return updated


@router.post("/check-expirations")
def run_exception_expiration_check(
    _principal: Principal = Depends(require_permission("exceptions:manage", is_write=True)),
    db: Session = Depends(get_db),
) -> dict[str, int]:
    return sync_exception_expirations(db)
