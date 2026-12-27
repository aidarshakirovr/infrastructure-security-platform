"""Управление временными исключениями из политик ИБ."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from isp_platform.auth import require_api_token
from isp_platform.database import get_db
from isp_platform.schemas import PolicyExceptionCreate, PolicyExceptionOut, PolicyExceptionUpdate
from isp_platform.services.exception_service import (
    create_exception,
    list_exceptions,
    revoke_exception,
    update_exception,
)

router = APIRouter(prefix="/api/v1/exceptions", tags=["exceptions"])


@router.get("", response_model=list[PolicyExceptionOut])
def api_list_exceptions(
    state: str | None = Query(default=None, pattern="^(active|expired|revoked)$"),
    server_id: int | None = Query(default=None),
    check_id: str | None = Query(default=None),
    db: Session = Depends(get_db),
) -> list[PolicyExceptionOut]:
    return list_exceptions(db, state=state, server_id=server_id, check_id=check_id)


@router.post("", response_model=PolicyExceptionOut, status_code=201, dependencies=[Depends(require_api_token)])
def api_create_exception(payload: PolicyExceptionCreate, db: Session = Depends(get_db)) -> PolicyExceptionOut:
    try:
        return create_exception(db, payload)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.patch("/{exception_id}", response_model=PolicyExceptionOut, dependencies=[Depends(require_api_token)])
def api_update_exception(
    exception_id: int, payload: PolicyExceptionUpdate, db: Session = Depends(get_db)
) -> PolicyExceptionOut:
    updated = update_exception(db, exception_id, payload)
    if not updated:
        raise HTTPException(status_code=404, detail="Исключение не найдено")
    return updated


@router.delete("/{exception_id}", response_model=PolicyExceptionOut, dependencies=[Depends(require_api_token)])
def api_revoke_exception(exception_id: int, db: Session = Depends(get_db)) -> PolicyExceptionOut:
    revoked = revoke_exception(db, exception_id)
    if not revoked:
        raise HTTPException(status_code=404, detail="Исключение не найдено")
    return revoked
