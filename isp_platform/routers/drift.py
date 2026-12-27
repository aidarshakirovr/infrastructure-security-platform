"""События дрейфа конфигураций между последовательными сканами (с учётом RBAC)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from isp_platform.auth import Principal, assert_server_access, require_permission
from isp_platform.database import get_db
from isp_platform.models import DriftEvent, Server
from isp_platform.schemas import DriftEventOut
from isp_platform.services.audit_service import serialize_drift

router = APIRouter(prefix="/api/v1/drift", tags=["drift"])


@router.get("", response_model=list[DriftEventOut])
def list_drift_events(
    request: Request,
    server_id: int | None = Query(default=None),
    change_type: str | None = Query(default=None, description="improved | regressed | config_changed | added | removed"),
    limit: int = Query(default=100, ge=1, le=500),
    principal: Principal = Depends(require_permission("drift:read")),
    db: Session = Depends(get_db),
) -> list[DriftEventOut]:
    if server_id is not None:
        assert_server_access(principal, server_id, db=db, request=request)

    stmt = select(DriftEvent).order_by(DriftEvent.detected_at.desc(), DriftEvent.id.desc())
    if server_id is not None:
        stmt = stmt.where(DriftEvent.server_id == server_id)
    elif principal.scoped_server_ids is not None:
        if not principal.scoped_server_ids:
            return []
        stmt = stmt.where(DriftEvent.server_id.in_(principal.scoped_server_ids))
    if change_type:
        stmt = stmt.where(DriftEvent.change_type == change_type)
    rows = db.scalars(stmt.limit(limit)).all()
    servers = {s.id: s.hostname for s in db.scalars(select(Server)).all()}
    return [serialize_drift(r, servers) for r in rows]
