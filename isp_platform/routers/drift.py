"""Контроль изменений конфигураций (Configuration Drift)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from isp_platform.database import get_db
from isp_platform.models import DriftEvent, Server
from isp_platform.schemas import DriftEventOut
from isp_platform.services.audit_service import serialize_drift

router = APIRouter(prefix="/api/v1/drift", tags=["drift"])


@router.get("", response_model=list[DriftEventOut])
def list_drift(
    server_id: int | None = Query(default=None),
    change_type: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
) -> list[DriftEventOut]:
    stmt = select(DriftEvent).order_by(DriftEvent.detected_at.desc(), DriftEvent.id.desc()).limit(limit)
    if server_id is not None:
        stmt = stmt.where(DriftEvent.server_id == server_id)
    if change_type:
        stmt = stmt.where(DriftEvent.change_type == change_type)
    if severity:
        stmt = stmt.where(DriftEvent.severity == severity.lower())
    rows = db.scalars(stmt).all()
    servers = {s.id: s.hostname for s in db.scalars(select(Server)).all()}
    return [serialize_drift(r, servers) for r in rows]
