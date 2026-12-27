"""Агрегация реальных данных для веб-панели и аналитики (с учётом RBAC и SLA)."""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timezone

from linux_audit.checks.registry import load_checks
from linux_audit.models import Status
from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload

from isp_platform.models import DriftEvent, FindingCase, PolicyException, Scan, Server
from isp_platform.schemas import DashboardStatsOut, ServerSummaryOut
from isp_platform.services.audit_service import (
    compute_effective_score_for_findings,
    serialize_drift,
)
from isp_platform.services.exception_service import (
    compute_effective_state,
    ensure_utc,
    find_waiver,
    get_active_exception_lookup,
)
from isp_platform.services.sla_service import ACTIVE_TASK_STATUSES, is_case_overdue


def _latest_scans_by_server(
    db: Session, scoped_server_ids: frozenset[int] | None = None
) -> dict[int, Scan]:
    """Возвращает последний скан (с предзагруженными findings) для каждого разрешённого сервера."""
    stmt = (
        select(Scan)
        .options(selectinload(Scan.findings))
        .order_by(Scan.scanned_at.desc(), Scan.id.desc())
    )
    if scoped_server_ids is not None:
        if not scoped_server_ids:
            return {}
        stmt = stmt.where(Scan.server_id.in_(scoped_server_ids))
    all_scans = db.scalars(stmt).all()
    latest: dict[int, Scan] = {}
    for sc in all_scans:
        if sc.server_id not in latest:
            latest[sc.server_id] = sc
    return latest


def get_server_summaries(
    db: Session, scoped_server_ids: frozenset[int] | None = None
) -> list[ServerSummaryOut]:
    now = datetime.now(timezone.utc)
    stmt = select(Server).order_by(Server.hostname.asc())
    if scoped_server_ids is not None:
        if not scoped_server_ids:
            return []
        stmt = stmt.where(Server.id.in_(scoped_server_ids))
    servers = db.scalars(stmt).all()
    if not servers:
        return []

    server_ids = {s.id for s in servers}
    waiver_lookup = get_active_exception_lookup(db, now)
    all_scans = db.scalars(
        select(Scan)
        .options(selectinload(Scan.findings))
        .where(Scan.server_id.in_(server_ids))
        .order_by(Scan.scanned_at.desc(), Scan.id.desc())
    ).all()

    scans_by_server: dict[int, list[Scan]] = defaultdict(list)
    for sc in all_scans:
        scans_by_server[sc.server_id].append(sc)

    cases_by_server: dict[int, list[FindingCase]] = defaultdict(list)
    for c in db.scalars(select(FindingCase).where(FindingCase.server_id.in_(server_ids))).all():
        cases_by_server[c.server_id].append(c)

    out: list[ServerSummaryOut] = []
    for srv in servers:
        s_scans = scans_by_server.get(srv.id, [])
        latest = s_scans[0] if s_scans else None
        prev = s_scans[1] if len(s_scans) > 1 else None

        eff_score = None
        waived_count = 0
        sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        score_delta = None

        if latest is not None:
            eff_score, waived_count = compute_effective_score_for_findings(latest.findings, waiver_lookup)
            for f in latest.findings:
                if f.status in (Status.FAIL.value, Status.WARN.value):
                    if find_waiver(waiver_lookup, f.server_id, f.check_id) is None:
                        if f.severity in sev_counts:
                            sev_counts[f.severity] += 1
            if prev is not None:
                prev_eff, _ = compute_effective_score_for_findings(prev.findings, waiver_lookup)
                score_delta = eff_score - prev_eff

        s_cases = cases_by_server.get(srv.id, [])
        open_cases = sum(1 for c in s_cases if c.task_status in ACTIVE_TASK_STATUSES)
        overdue_cases = sum(1 for c in s_cases if is_case_overdue(c, now))

        out.append(
            ServerSummaryOut(
                id=srv.id,
                hostname=srv.hostname,
                environment=srv.environment,
                role=srv.role,
                os_name=srv.os_name,
                ip_address=srv.ip_address,
                tags=srv.tags,
                scans_count=len(s_scans),
                latest_scan_id=latest.id if latest else None,
                latest_scanned_at=ensure_utc(latest.scanned_at) if latest else None,
                raw_score=latest.raw_score if latest else None,
                effective_score=eff_score,
                critical_open=sev_counts["critical"],
                high_open=sev_counts["high"],
                medium_open=sev_counts["medium"],
                low_open=sev_counts["low"],
                waived_count=waived_count,
                score_delta=score_delta,
                open_cases_count=open_cases,
                overdue_cases_count=overdue_cases,
            )
        )
    return out


def get_dashboard_stats(
    db: Session, scoped_server_ids: frozenset[int] | None = None
) -> DashboardStatsOut:
    now = datetime.now(timezone.utc)
    checks_count = len(load_checks())

    srv_stmt = select(Server)
    if scoped_server_ids is not None:
        if not scoped_server_ids:
            return DashboardStatsOut(
                servers_count=0,
                checks_count=checks_count,
                compliance_pct=0,
                raw_compliance_pct=0,
                critical_findings=0,
                remediated_findings=0,
                expired_exceptions=0,
                active_exceptions=0,
                pending_exceptions=0,
                overdue_cases_count=0,
                open_cases_count=0,
                total_scans=0,
                open_findings_by_severity={"critical": 0, "high": 0, "medium": 0, "low": 0},
                category_compliance=[],
                recent_drift=[],
                top_failing_checks=[],
                has_demo_data=False,
            )
        srv_stmt = srv_stmt.where(Server.id.in_(scoped_server_ids))
    servers = db.scalars(srv_stmt).all()
    server_ids = {s.id for s in servers}
    server_map = {s.id: s.hostname for s in servers}

    scan_count_stmt = select(func.count(Scan.id))
    demo_count_stmt = select(func.count(Scan.id)).where(Scan.is_demo.is_(True))
    if scoped_server_ids is not None:
        scan_count_stmt = scan_count_stmt.where(Scan.server_id.in_(server_ids))
        demo_count_stmt = demo_count_stmt.where(Scan.server_id.in_(server_ids))
    total_scans = db.scalar(scan_count_stmt) or 0
    has_demo_data = bool(db.scalar(demo_count_stmt) or 0)

    waiver_lookup = get_active_exception_lookup(db, now)
    latest_by_server = _latest_scans_by_server(db, scoped_server_ids)

    scores: list[int] = []
    raw_scores: list[int] = []
    open_by_sev = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    critical_fail_count = 0

    cat_pass: Counter[str] = Counter()
    cat_total: Counter[str] = Counter()
    failing_counter: Counter[tuple[str, str, str, str]] = Counter()

    for srv_id, scan in latest_by_server.items():
        eff_score, _waived = compute_effective_score_for_findings(scan.findings, waiver_lookup)
        scores.append(eff_score)
        raw_scores.append(scan.raw_score)
        for f in scan.findings:
            if f.status == Status.SKIP.value:
                continue
            waived = f.status in (Status.FAIL.value, Status.WARN.value) and (
                find_waiver(waiver_lookup, srv_id, f.check_id) is not None
            )
            cat_total[f.category] += 1
            if f.status == Status.PASS.value or waived:
                cat_pass[f.category] += 1
            else:
                if f.severity in open_by_sev:
                    open_by_sev[f.severity] += 1
                if f.status == Status.FAIL.value and f.severity == "critical":
                    critical_fail_count += 1
                if f.status == Status.FAIL.value:
                    failing_counter[(f.check_id, f.title, f.severity, f.cis)] += 1

    compliance_pct = int(round(sum(scores) / len(scores))) if scores else 0
    raw_compliance_pct = int(round(sum(raw_scores) / len(raw_scores))) if raw_scores else 0

    rem_stmt = select(func.count(DriftEvent.id)).where(
        DriftEvent.change_type == "improved",
        DriftEvent.new_status == Status.PASS.value,
    )
    if scoped_server_ids is not None:
        rem_stmt = rem_stmt.where(DriftEvent.server_id.in_(server_ids))
    remediated_findings = db.scalar(rem_stmt) or 0

    exc_stmt = select(PolicyException)
    if scoped_server_ids is not None:
        exc_stmt = exc_stmt.where(PolicyException.server_id.in_(server_ids))
    all_exceptions = db.scalars(exc_stmt).all()
    expired_exceptions = 0
    active_exceptions = 0
    pending_exceptions = 0
    for exc in all_exceptions:
        st = compute_effective_state(exc, now)
        if st == "expired":
            expired_exceptions += 1
        elif st == "active":
            active_exceptions += 1
        elif st == "pending":
            pending_exceptions += 1

    case_stmt = select(FindingCase)
    if scoped_server_ids is not None:
        case_stmt = case_stmt.where(FindingCase.server_id.in_(server_ids))
    all_cases = db.scalars(case_stmt).all()
    open_cases_count = sum(1 for c in all_cases if c.task_status in ACTIVE_TASK_STATUSES)
    overdue_cases_count = sum(1 for c in all_cases if is_case_overdue(c, now))

    category_compliance = []
    for cat in sorted(cat_total.keys()):
        tot = cat_total[cat]
        passed = cat_pass[cat]
        pct = int(round(100.0 * passed / tot)) if tot else 0
        category_compliance.append({"category": cat, "passed": passed, "total": tot, "compliance_pct": pct})
    category_compliance.sort(key=lambda x: (x["compliance_pct"], x["category"]))

    drift_stmt = select(DriftEvent).order_by(DriftEvent.detected_at.desc(), DriftEvent.id.desc()).limit(15)
    if scoped_server_ids is not None:
        drift_stmt = (
            select(DriftEvent)
            .where(DriftEvent.server_id.in_(server_ids))
            .order_by(DriftEvent.detected_at.desc(), DriftEvent.id.desc())
            .limit(15)
        )
    recent_drift_rows = db.scalars(drift_stmt).all()
    recent_drift = [serialize_drift(d, server_map) for d in recent_drift_rows]

    top_failing_checks = [
        {"check_id": cid, "title": title, "severity": sev, "cis": cis, "affected_servers": cnt}
        for (cid, title, sev, cis), cnt in failing_counter.most_common(10)
    ]

    return DashboardStatsOut(
        servers_count=len(servers),
        checks_count=checks_count,
        compliance_pct=compliance_pct,
        raw_compliance_pct=raw_compliance_pct,
        critical_findings=critical_fail_count,
        remediated_findings=int(remediated_findings),
        expired_exceptions=expired_exceptions,
        active_exceptions=active_exceptions,
        pending_exceptions=pending_exceptions,
        overdue_cases_count=overdue_cases_count,
        open_cases_count=open_cases_count,
        total_scans=int(total_scans),
        open_findings_by_severity=open_by_sev,
        category_compliance=category_compliance,
        recent_drift=recent_drift,
        top_failing_checks=top_failing_checks,
        has_demo_data=has_demo_data,
    )
