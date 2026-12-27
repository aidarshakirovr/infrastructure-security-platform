"""Экспорт отчётов (JSON/CSV) с проверкой RBAC (Read Only запрещён, Owner ограничен своими серверами)."""

from __future__ import annotations

import csv
import io
from typing import Literal

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import JSONResponse, PlainTextResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from isp_platform.auth import Principal, assert_server_access, require_permission
from isp_platform.database import get_db
from isp_platform.models import FindingCase, Server
from isp_platform.services.audit_log_service import record_audit_event
from isp_platform.services.dashboard_service import get_server_summaries
from isp_platform.services.sla_service import ensure_utc, is_case_overdue

router = APIRouter(prefix="/api/v1/exports", tags=["exports"])


@router.get("/servers")
def export_servers(
    request: Request,
    fmt: Literal["json", "csv"] = Query(default="json", alias="format"),
    principal: Principal = Depends(require_permission("exports:read")),
    db: Session = Depends(get_db),
):
    rows = get_server_summaries(db, scoped_server_ids=principal.scoped_server_ids)
    record_audit_event(
        db,
        actor_id=principal.actor_id,
        actor_role=principal.role,
        action="report.export",
        object_type="report",
        object_id=f"servers:{fmt}",
        result="success",
        request=request,
        details={"format": fmt, "rows": len(rows)},
    )
    if fmt == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["hostname", "environment", "role", "raw_score", "effective_score", "critical_open", "open_cases", "overdue_cases"])
        for r in rows:
            writer.writerow([
                r.hostname,
                r.environment,
                r.role,
                r.raw_score if r.raw_score is not None else "",
                r.effective_score if r.effective_score is not None else "",
                r.critical_open,
                r.open_cases_count,
                r.overdue_cases_count,
            ])
        return PlainTextResponse(
            content=buf.getvalue(),
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="isp-servers.csv"'},
        )
    return JSONResponse(content=[r.model_dump(mode="json") for r in rows])


@router.get("/findings")
def export_findings(
    request: Request,
    fmt: Literal["json", "csv"] = Query(default="json", alias="format"),
    server_id: int | None = Query(default=None),
    principal: Principal = Depends(require_permission("exports:read")),
    db: Session = Depends(get_db),
):
    if server_id is not None:
        assert_server_access(principal, server_id, db=db, request=request)

    stmt = select(FindingCase).order_by(FindingCase.due_at.asc(), FindingCase.id.asc())
    if server_id is not None:
        stmt = stmt.where(FindingCase.server_id == server_id)
    elif principal.scoped_server_ids is not None:
        if not principal.scoped_server_ids:
            cases: list[FindingCase] = []
        else:
            cases = list(db.scalars(stmt.where(FindingCase.server_id.in_(principal.scoped_server_ids))).all())
    else:
        cases = list(db.scalars(stmt).all())

    if server_id is not None:
        cases = list(db.scalars(stmt).all())

    servers = {s.id: s.hostname for s in db.scalars(select(Server)).all()}
    record_audit_event(
        db,
        actor_id=principal.actor_id,
        actor_role=principal.role,
        action="report.export",
        object_type="report",
        object_id=f"findings:{fmt}",
        result="success",
        request=request,
        details={"format": fmt, "server_id": server_id, "rows": len(cases)},
    )

    if fmt == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["case_id", "hostname", "check_id", "severity", "check_status", "task_status", "assignee", "due_at", "overdue"])
        for c in cases:
            writer.writerow([
                c.id,
                servers.get(c.server_id, f"server-{c.server_id}"),
                c.check_id,
                c.severity,
                c.latest_check_status,
                c.task_status,
                c.assignee or "",
                ensure_utc(c.due_at).isoformat(),
                "yes" if is_case_overdue(c) else "no",
            ])
        return PlainTextResponse(
            content=buf.getvalue(),
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="isp-findings.csv"'},
        )

    return JSONResponse(
        content=[
            {
                "case_id": c.id,
                "server_id": c.server_id,
                "hostname": servers.get(c.server_id, f"server-{c.server_id}"),
                "check_id": c.check_id,
                "title": c.title,
                "severity": c.severity,
                "latest_check_status": c.latest_check_status,
                "task_status": c.task_status,
                "assignee": c.assignee,
                "due_at": ensure_utc(c.due_at).isoformat(),
                "is_overdue": is_case_overdue(c),
            }
            for c in cases
        ]
    )
