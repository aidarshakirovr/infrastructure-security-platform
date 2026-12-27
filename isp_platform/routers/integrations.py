"""REST API интеграций, журнала доставок, SIEM-схемы и метрик Prometheus."""

from __future__ import annotations

import json
import uuid

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import PlainTextResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from isp_platform.auth import Principal, require_permission
from isp_platform.database import get_db
from isp_platform.models import IntegrationDelivery
from isp_platform.schemas import (
    IntegrationChannelStatusOut,
    IntegrationDeliveryOut,
    IntegrationTestDispatchRequest,
)
from isp_platform.services.audit_log_service import record_audit_event
from isp_platform.services.integration_service import (
    ALLOWED_EVENT_FIELDS,
    SIEM_SCHEMA_VERSION,
    dispatch_security_event,
    get_integration_channel_statuses,
)
from isp_platform.services.metrics_service import render_prometheus_metrics
from isp_platform.services.sla_service import ensure_utc

router = APIRouter(tags=["integrations"])


def _serialize_delivery(row: IntegrationDelivery) -> IntegrationDeliveryOut:
    return IntegrationDeliveryOut(
        id=row.id,
        event_key=row.event_key,
        event_type=row.event_type,
        channel=row.channel,
        severity=row.severity,
        object_type=row.object_type,
        object_id=row.object_id,
        external_ref=row.external_ref,
        status=row.status,
        http_status=row.http_status,
        error_message=row.error_message,
        payload=json.loads(row.payload_json or "{}"),
        attempts=row.attempts,
        created_at=ensure_utc(row.created_at),
        delivered_at=ensure_utc(row.delivered_at) if row.delivered_at else None,
    )


@router.get("/api/v1/integrations/channels", response_model=list[IntegrationChannelStatusOut])
def list_integration_channels(
    _principal: Principal = Depends(require_permission("integrations:read")),
    db: Session = Depends(get_db),
) -> list[IntegrationChannelStatusOut]:
    return [IntegrationChannelStatusOut(**row) for row in get_integration_channel_statuses(db)]


@router.get("/api/v1/integrations/deliveries", response_model=list[IntegrationDeliveryOut])
def list_integration_deliveries(
    channel: str | None = Query(default=None),
    status_filter: str | None = Query(default=None, alias="status"),
    limit: int = Query(default=50, ge=1, le=200),
    _principal: Principal = Depends(require_permission("integrations:read")),
    db: Session = Depends(get_db),
) -> list[IntegrationDeliveryOut]:
    stmt = select(IntegrationDelivery).order_by(IntegrationDelivery.created_at.desc(), IntegrationDelivery.id.desc())
    if channel:
        stmt = stmt.where(IntegrationDelivery.channel == channel)
    if status_filter:
        stmt = stmt.where(IntegrationDelivery.status == status_filter)
    rows = db.scalars(stmt.limit(limit)).all()
    return [_serialize_delivery(r) for r in rows]


@router.get("/api/v1/integrations/siem-schema")
def get_siem_schema(
    _principal: Principal = Depends(require_permission("integrations:read")),
) -> dict[str, object]:
    return {
        "schema_version": SIEM_SCHEMA_VERSION,
        "formats": ["json_http", "syslog_rfc5424_udp", "syslog_rfc5424_tcp"],
        "required_fields": [
            "schema_version",
            "event_id",
            "event_key",
            "event_type",
            "timestamp_utc",
            "severity",
            "hostname",
            "environment",
            "summary",
            "finding_url",
        ],
        "allowed_fields": sorted(ALLOWED_EVENT_FIELDS),
        "excluded_data": ["passwords", "tokens", "cookies", "private_keys", "raw_host_configs"],
    }


@router.post("/api/v1/integrations/dispatch-test", response_model=list[IntegrationDeliveryOut])
def dispatch_test_event(
    payload: IntegrationTestDispatchRequest,
    request: Request,
    principal: Principal = Depends(require_permission("integrations:manage", is_write=True)),
    db: Session = Depends(get_db),
) -> list[IntegrationDeliveryOut]:
    event_key = (payload.event_key or "").strip() or f"test:{uuid.uuid4().hex[:12]}"
    rows = dispatch_security_event(
        db,
        event_key=event_key,
        event_type=payload.event_type,
        severity=payload.severity,
        object_type="finding_case" if payload.case_id else "test",
        object_id=str(payload.case_id or event_key),
        case_id=payload.case_id,
        raw_payload={
            "hostname": payload.hostname,
            "environment": payload.environment,
            "check_id": payload.check_id,
            "actor_id": principal.actor_id,
            "summary": payload.summary,
        },
    )
    record_audit_event(
        db,
        actor_id=principal.actor_id,
        actor_role=principal.role,
        action="integration.dispatch_test",
        object_type="integration",
        object_id=event_key,
        result="success",
        request=request,
        details={"channels": [r.channel for r in rows], "statuses": [r.status for r in rows]},
    )
    return [_serialize_delivery(r) for r in rows]


@router.get("/metrics")
def prometheus_metrics(
    _principal: Principal = Depends(require_permission("metrics:read")),
    db: Session = Depends(get_db),
) -> PlainTextResponse:
    return PlainTextResponse(
        content=render_prometheus_metrics(db),
        media_type="text/plain; version=0.0.4; charset=utf-8",
    )
