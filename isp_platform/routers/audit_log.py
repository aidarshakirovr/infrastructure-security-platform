"""Журнал действий (Audit Log) — только чтение через API (append-only)."""

from __future__ import annotations

import json
from datetime import datetime

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from isp_platform.auth import Principal, require_permission
from isp_platform.database import get_db
from isp_platform.schemas import AuditLogOut
from isp_platform.services.audit_log_service import query_audit_logs
from isp_platform.services.sla_service import ensure_utc

router = APIRouter(prefix="/api/v1/audit-log", tags=["audit-log"])


@router.get("", response_model=list[AuditLogOut])
def read_audit_log(
    date_from: datetime | None = Query(default=None),
    date_to: datetime | None = Query(default=None),
    actor_id: str | None = Query(default=None),
    action: str | None = Query(default=None),
    object_type: str | None = Query(default=None),
    object_id: str | None = Query(default=None),
    result: str | None = Query(default=None),
    request_id: str | None = Query(default=None),
    search: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    _principal: Principal = Depends(require_permission("audit_log:read")),
    db: Session = Depends(get_db),
) -> list[AuditLogOut]:
    rows = query_audit_logs(
        db,
        date_from=date_from,
        date_to=date_to,
        actor_id=actor_id,
        action=action,
        object_type=object_type,
        object_id=object_id,
        result=result,
        request_id=request_id,
        search=search,
        limit=limit,
        offset=offset,
    )
    return [
        AuditLogOut(
            id=r.id,
            timestamp=ensure_utc(r.timestamp),
            actor_id=r.actor_id,
            actor_role=r.actor_role,
            action=r.action,
            object_type=r.object_type,
            object_id=r.object_id,
            result=r.result,
            request_id=r.request_id,
            details=json.loads(r.details_json or "{}"),
        )
        for r in rows
    ]
