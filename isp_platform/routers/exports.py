"""Экспорт отчётов (Executive / Technical в PDF, CSV, JSON + legacy /servers и /findings) с RBAC и защитой CSV."""

from __future__ import annotations

import csv
import io
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import JSONResponse, PlainTextResponse, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from isp_platform.auth import Principal, assert_server_access, require_permission
from isp_platform.database import get_db
from isp_platform.models import FindingCase, Server
from isp_platform.services.audit_log_service import record_audit_event
from isp_platform.services.dashboard_service import get_server_summaries
from isp_platform.services.report_service import (
    build_executive_report_data,
    build_technical_report_data,
    render_executive_csv,
    render_executive_pdf,
    render_technical_csv,
    render_technical_pdf,
    sanitize_csv_cell,
)
from isp_platform.services.sla_service import ensure_utc, is_case_overdue

router = APIRouter(prefix="/api/v1/exports", tags=["exports"])


@router.get("/reports/executive")
def export_executive_report(
    request: Request,
    fmt: Literal["pdf", "csv", "json"] = Query(default="json", alias="format"),
    period_days: int = Query(default=30),
    environment: str | None = Query(default=None),
    server_id: int | None = Query(default=None),
    data_source: Literal["all", "real", "demo"] = Query(default="all"),
    principal: Principal = Depends(require_permission("exports:read")),
    db: Session = Depends(get_db),
):
    if period_days not in (7, 30, 90):
        raise HTTPException(status_code=422, detail="period_days должен быть равен 7, 30 или 90")
    if server_id is not None:
        assert_server_access(principal, server_id, db=db, request=request)

    data = build_executive_report_data(
        db,
        scoped_server_ids=principal.scoped_server_ids,
        period_days=period_days,
        environment=environment,
        server_id=server_id,
        data_source=data_source,
    )
    record_audit_event(
        db,
        actor_id=principal.actor_id,
        actor_role=principal.role,
        action="report.export",
        object_type="report",
        object_id=f"executive:{fmt}",
        result="success",
        request=request,
        details={"format": fmt, "period_days": period_days, "environment": environment, "server_id": server_id},
    )
    if fmt == "pdf":
        pdf_bytes = render_executive_pdf(data)
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={"Content-Disposition": 'attachment; filename="isp-executive-report.pdf"'},
        )
    if fmt == "csv":
        return PlainTextResponse(
            content=render_executive_csv(data),
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="isp-executive-report.csv"'},
        )
    return JSONResponse(content=data)


@router.get("/reports/technical")
def export_technical_report(
    request: Request,
    fmt: Literal["pdf", "csv", "json"] = Query(default="json", alias="format"),
    period_days: int = Query(default=30),
    environment: str | None = Query(default=None),
    server_id: int | None = Query(default=None),
    severity: str | None = Query(default=None),
    data_source: Literal["all", "real", "demo"] = Query(default="all"),
    principal: Principal = Depends(require_permission("exports:read")),
    db: Session = Depends(get_db),
):
    if period_days not in (7, 30, 90):
        raise HTTPException(status_code=422, detail="period_days должен быть равен 7, 30 или 90")
    if server_id is not None:
        assert_server_access(principal, server_id, db=db, request=request)

    data = build_technical_report_data(
        db,
        scoped_server_ids=principal.scoped_server_ids,
        period_days=period_days,
        environment=environment,
        server_id=server_id,
        severity=severity,
        data_source=data_source,
    )
    record_audit_event(
        db,
        actor_id=principal.actor_id,
        actor_role=principal.role,
        action="report.export",
        object_type="report",
        object_id=f"technical:{fmt}",
        result="success",
        request=request,
        details={"format": fmt, "rows": data["total_items"], "server_id": server_id, "severity": severity},
    )
    if fmt == "pdf":
        pdf_bytes = render_technical_pdf(data)
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={"Content-Disposition": 'attachment; filename="isp-technical-report.pdf"'},
        )
    if fmt == "csv":
        return PlainTextResponse(
            content=render_technical_csv(data),
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="isp-technical-report.csv"'},
        )
    return JSONResponse(content=data)


@router.get("/servers")
def export_servers(
    request: Request,
    fmt: Literal["json", "csv"] = Query(default="json", alias="format"),
    principal: Principal = Depends(require_permission("exports:read")),
    db: Session = Depends(get_db),
):
    rows = get_server_summaries(db, scoped_server_ids=principal.scoped_server_ids, viewer=principal)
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
                sanitize_csv_cell(r.hostname),
                sanitize_csv_cell(r.environment),
                sanitize_csv_cell(r.role),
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
        cases = list(db.scalars(stmt.where(FindingCase.server_id == server_id)).all())
    elif principal.scoped_server_ids is not None:
        if not principal.scoped_server_ids:
            cases = []
        else:
            cases = list(db.scalars(stmt.where(FindingCase.server_id.in_(principal.scoped_server_ids))).all())
    else:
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
                sanitize_csv_cell(servers.get(c.server_id, f"server-{c.server_id}")),
                sanitize_csv_cell(c.check_id),
                sanitize_csv_cell(c.severity),
                sanitize_csv_cell(c.latest_check_status),
                sanitize_csv_cell(c.task_status),
                sanitize_csv_cell(c.assignee or ""),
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
