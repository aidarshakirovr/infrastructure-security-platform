"""Журнал действий (Audit Log): append-only запись, очистка секретов, фильтрация и корреляция."""

from __future__ import annotations

import json
import re
import uuid
from datetime import datetime, timezone
from typing import Any

from fastapi import Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from isp_platform.models import AuditLog

_SENSITIVE_KEY_RE = re.compile(
    r"(?i)(password|passwd|secret|token|authorization|cookie|api_key|apikey|private_key|id_token|access_token|refresh_token)"
)
_SENSITIVE_VAL_RE = re.compile(
    r"(?i)(bearer\s+[a-z0-9._-]+|isp_sa_[a-z0-9_-]+|eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+)"
)


def sanitize_details(data: Any) -> Any:
    """Рекурсивно удаляет/маскирует секреты из деталей события аудита."""
    if isinstance(data, dict):
        cleaned: dict[str, Any] = {}
        for k, v in data.items():
            ks = str(k)
            if _SENSITIVE_KEY_RE.search(ks):
                cleaned[ks] = "[REDACTED]"
            else:
                cleaned[ks] = sanitize_details(v)
        return cleaned
    if isinstance(data, list):
        return [sanitize_details(item) for item in data]
    if isinstance(data, str):
        return _SENSITIVE_VAL_RE.sub("[REDACTED]", data)[:1000]
    if isinstance(data, datetime):
        return data.astimezone(timezone.utc).isoformat()
    return data


def get_request_id(request: Request | None) -> str:
    if request is not None:
        rid = getattr(request.state, "request_id", None)
        if isinstance(rid, str) and rid:
            return rid
    return uuid.uuid4().hex


def record_audit_event(
    db: Session,
    *,
    actor_id: str,
    actor_role: str = "",
    action: str,
    object_type: str,
    object_id: str = "",
    result: str = "success",
    request: Request | None = None,
    request_id: str | None = None,
    details: dict[str, Any] | None = None,
    commit: bool = True,
) -> AuditLog:
    """Записывает неизменяемое событие в журнал действий."""
    rid = request_id or get_request_id(request)
    safe_details = sanitize_details(details or {})
    entry = AuditLog(
        timestamp=datetime.now(timezone.utc),
        actor_id=actor_id[:160],
        actor_role=actor_role[:64],
        action=action[:96],
        object_type=object_type[:64],
        object_id=str(object_id)[:160],
        result=result[:32],
        request_id=rid[:64],
        details_json=json.dumps(safe_details, ensure_ascii=False),
    )
    db.add(entry)
    if commit:
        db.commit()
        db.refresh(entry)
    else:
        db.flush()
    return entry


def query_audit_logs(
    db: Session,
    *,
    date_from: datetime | None = None,
    date_to: datetime | None = None,
    actor_id: str | None = None,
    action: str | None = None,
    object_type: str | None = None,
    object_id: str | None = None,
    result: str | None = None,
    request_id: str | None = None,
    search: str | None = None,
    limit: int = 100,
    offset: int = 0,
) -> list[AuditLog]:
    stmt = select(AuditLog)
    if date_from is not None:
        df = date_from if date_from.tzinfo else date_from.replace(tzinfo=timezone.utc)
        stmt = stmt.where(AuditLog.timestamp >= df)
    if date_to is not None:
        dt = date_to if date_to.tzinfo else date_to.replace(tzinfo=timezone.utc)
        stmt = stmt.where(AuditLog.timestamp <= dt)
    if actor_id:
        stmt = stmt.where(AuditLog.actor_id.ilike(f"%{actor_id.strip()}%"))
    if action:
        stmt = stmt.where(AuditLog.action.ilike(f"%{action.strip()}%"))
    if object_type:
        stmt = stmt.where(AuditLog.object_type == object_type.strip().lower())
    if object_id:
        stmt = stmt.where(AuditLog.object_id.ilike(f"%{object_id.strip()}%"))
    if result:
        stmt = stmt.where(AuditLog.result == result.strip().lower())
    if request_id:
        stmt = stmt.where(AuditLog.request_id == request_id.strip())
    if search:
        q = f"%{search.strip()}%"
        stmt = stmt.where(
            AuditLog.actor_id.ilike(q)
            | AuditLog.action.ilike(q)
            | AuditLog.object_id.ilike(q)
            | AuditLog.details_json.ilike(q)
        )
    stmt = stmt.order_by(AuditLog.timestamp.desc(), AuditLog.id.desc()).offset(offset).limit(limit)
    return list(db.scalars(stmt).all())
