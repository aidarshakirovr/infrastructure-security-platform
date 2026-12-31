"""Агрегация метрик дашборда (v1.2): периоды 7/30/90, среды, демо/рабочие, MTTR, тренды и списки серверов."""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any

from linux_audit.checks.registry import load_checks
from linux_audit.models import Status
from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload

from isp_platform.auth import (
    ROLE_ADMINISTRATOR,
    ROLE_INFRASTRUCTURE_OWNER,
    ROLE_SECURITY_ANALYST,
    ROLE_SECURITY_AUDITOR,
    Principal,
)
from isp_platform.config import settings
from isp_platform.models import (
    BackgroundJob,
    DriftEvent,
    FindingCase,
    PolicyException,
    Scan,
    Server,
    User,
    UserServerAssignment,
)
from isp_platform.schemas import DashboardStatsOut, ServerSummaryOut
from isp_platform.services.audit_service import compute_effective_score_for_findings, serialize_drift
from isp_platform.services.exception_service import compute_effective_state, find_waiver, get_active_exception_lookup
from isp_platform.services.sla_service import ACTIVE_TASK_STATUSES, ensure_utc, is_case_overdue

# Кто отвечает за сервер, видят сотрудники ИБ (администратор, аналитик, аудитор) и локальный демо-режим.
# Infrastructure Owner видит только себя и только на своих серверах; Read Only, анонимные читатели
# и сервисные учётные записи не получают имена пользователей.
_OWNER_VISIBLE_ROLES = frozenset({ROLE_ADMINISTRATOR, ROLE_SECURITY_ANALYST, ROLE_SECURITY_AUDITOR})


def server_owners_for_viewer(
    db: Session,
    server_ids: list[int],
    viewer: Principal | None,
) -> dict[int, list[str]] | None:
    """Возвращает {server_id: [ответственные]} либо None, если зрителю нельзя видеть ответственных."""
    if viewer is None or viewer.auth_method in {"anonymous_read", "service_account"}:
        return None
    own_only = viewer.role == ROLE_INFRASTRUCTURE_OWNER
    if not own_only and viewer.role not in _OWNER_VISIBLE_ROLES:
        return None
    if own_only and viewer.user_id is None:
        return None
    if not server_ids:
        return {}

    stmt = (
        select(UserServerAssignment.server_id, User.display_name, User.username)
        .join(User, User.id == UserServerAssignment.user_id)
        .where(
            UserServerAssignment.server_id.in_(server_ids),
            User.role == ROLE_INFRASTRUCTURE_OWNER,
            User.is_active.is_(True),
        )
    )
    if own_only:
        stmt = stmt.where(User.id == viewer.user_id)
    owners: dict[int, list[str]] = {sid: [] for sid in server_ids}
    for sid, display_name, username in db.execute(stmt).all():
        label = (display_name or "").strip() or username
        if label not in owners[sid]:
            owners[sid].append(label)
    for names in owners.values():
        names.sort()
    return owners


MTTR_EXPLANATION = (
    "MTTR — среднее время в часах от первого обнаружения нарушения до подтверждённого устранения при повторной проверке."
)

_ENV_ALIASES: dict[str, str] = {
    "production": "production",
    "prod": "production",
    "stage": "stage",
    "staging": "stage",
    "development": "development",
    "dev": "development",
    "dmz": "dmz",
    "management": "management",
    "mgmt": "management",
}

_ENV_LABELS: dict[str, str] = {
    "production": "Production",
    "stage": "Stage",
    "development": "Development",
    "dmz": "DMZ",
    "management": "Management",
}


def normalize_env_group(env: str | None) -> str:
    raw = (env or "production").strip().lower()
    return _ENV_ALIASES.get(raw, raw or "production")


def environment_filter_values(env: str) -> set[str]:
    norm = normalize_env_group(env)
    vals = {env.strip().lower(), norm}
    for alias, target in _ENV_ALIASES.items():
        if target == norm:
            vals.add(alias)
    return vals


def _rules_catalog_count() -> int:
    return len(load_checks())


def _latest_scan_per_server(
    db: Session,
    server_ids: list[int] | None = None,
    *,
    data_source: str = "all",
) -> dict[int, Scan]:
    """Возвращает последний скан для каждого сервера (с учётом фильтра data_source: all|real|demo)."""
    if server_ids is not None and not server_ids:
        return {}
    ranked = select(
        Scan.id.label("scan_id"),
        func.row_number().over(
            partition_by=Scan.server_id,
            order_by=(Scan.scanned_at.desc(), Scan.id.desc()),
        ).label("position"),
    )
    if server_ids is not None:
        ranked = ranked.where(Scan.server_id.in_(server_ids))
    if data_source in {"real", "demo"}:
        ranked = ranked.where(Scan.is_demo.is_(data_source == "demo"))
    rows = ranked.subquery()
    stmt = (
        select(Scan)
        .join(rows, rows.c.scan_id == Scan.id)
        .where(rows.c.position == 1)
        .options(selectinload(Scan.findings))
        .order_by(Scan.scanned_at.desc(), Scan.id.desc())
    )
    return {scan.server_id: scan for scan in db.scalars(stmt)}



def get_server_summaries(
    db: Session,
    environment: str | None = None,
    search: str | None = None,
    scoped_server_ids: frozenset[int] | None = None,
    data_source: str = "all",
    viewer: Principal | None = None,
) -> list[ServerSummaryOut]:
    stmt = select(Server).order_by(Server.hostname.asc())
    if scoped_server_ids is not None:
        if not scoped_server_ids:
            return []
        stmt = stmt.where(Server.id.in_(scoped_server_ids))
    if environment:
        stmt = stmt.where(func.lower(Server.environment).in_(environment_filter_values(environment)))
    servers = db.scalars(stmt).all()

    if search:
        q = search.strip().lower()
        servers = [
            s for s in servers
            if q in s.hostname.lower() or q in s.role.lower() or q in s.tags.lower() or q in s.environment.lower()
        ]

    if not servers:
        return []

    server_ids = [s.id for s in servers]
    latest_map = _latest_scan_per_server(db, server_ids, data_source=data_source)
    scan_count_stmt = select(Scan.server_id, func.count(Scan.id)).where(Scan.server_id.in_(server_ids))
    if data_source == "real":
        scan_count_stmt = scan_count_stmt.where(Scan.is_demo.is_(False))
    elif data_source == "demo":
        scan_count_stmt = scan_count_stmt.where(Scan.is_demo.is_(True))
    scan_counts_rows = db.execute(scan_count_stmt.group_by(Scan.server_id)).all()
    scan_counts = {sid: int(cnt) for sid, cnt in scan_counts_rows}

    waiver_lookup = get_active_exception_lookup(db)
    now = datetime.now(timezone.utc)
    cases = db.scalars(select(FindingCase).where(FindingCase.server_id.in_(server_ids))).all()
    open_cases_by_srv: Counter[int] = Counter()
    overdue_cases_by_srv: Counter[int] = Counter()
    for c in cases:
        if c.task_status in ACTIVE_TASK_STATUSES:
            open_cases_by_srv[c.server_id] += 1
        if is_case_overdue(c, now):
            overdue_cases_by_srv[c.server_id] += 1

    owners_by_srv = server_owners_for_viewer(db, server_ids, viewer)

    result: list[ServerSummaryOut] = []
    for srv in servers:
        last = latest_map.get(srv.id)
        if data_source in {"real", "demo"} and last is None:
            continue
        if last is not None:
            eff_score, waived_count = compute_effective_score_for_findings(last.findings, waiver_lookup)
            open_by_sev = Counter(
                f.severity
                for f in last.findings
                if f.status == Status.FAIL.value and find_waiver(waiver_lookup, srv.id, f.check_id) is None
            )
            crit_open = open_by_sev.get("critical", 0)
            high_open = open_by_sev.get("high", 0)
            med_open = open_by_sev.get("medium", 0)
            low_open = open_by_sev.get("low", 0)
            prev_stmt = (
                select(Scan.raw_score)
                .where(Scan.server_id == srv.id, Scan.id != last.id)
                .order_by(Scan.scanned_at.desc(), Scan.id.desc())
                .limit(1)
            )
            if data_source == "real":
                prev_stmt = prev_stmt.where(Scan.is_demo.is_(False))
            elif data_source == "demo":
                prev_stmt = prev_stmt.where(Scan.is_demo.is_(True))
            prev_raw = db.scalar(prev_stmt)
            srv_score_delta = (last.raw_score - prev_raw) if prev_raw is not None else None
        else:
            eff_score = None
            waived_count = 0
            crit_open = 0
            high_open = 0
            med_open = 0
            low_open = 0
            srv_score_delta = None

        result.append(
            ServerSummaryOut(
                id=srv.id,
                hostname=srv.hostname,
                environment=srv.environment,
                role=srv.role,
                os_name=srv.os_name,
                ip_address=srv.ip_address,
                tags=srv.tags,
                scans_count=scan_counts.get(srv.id, 0),
                latest_scan_id=last.id if last else None,
                latest_scanned_at=ensure_utc(last.scanned_at) if last else None,
                raw_score=last.raw_score if last else None,
                effective_score=eff_score,
                fail_count=last.fail_count if last else 0,
                warn_count=last.warn_count if last else 0,
                pass_count=last.pass_count if last else 0,
                waived_count=waived_count,
                critical_open=crit_open,
                high_open=high_open,
                medium_open=med_open,
                low_open=low_open,
                score_delta=srv_score_delta,
                open_cases_count=open_cases_by_srv.get(srv.id, 0),
                overdue_cases_count=overdue_cases_by_srv.get(srv.id, 0),
                is_demo=last.is_demo if last else False,
                owners=owners_by_srv.get(srv.id, []) if owners_by_srv is not None else None,
            )
        )
    return result


def get_dashboard_stats(
    db: Session,
    scoped_server_ids: frozenset[int] | None = None,
    *,
    period_days: int = 30,
    environment: str | None = None,
    data_source: str = "all",
    search: str | None = None,
    server_id: int | None = None,
    stale_hours: int | None = None,
    viewer: Principal | None = None,
) -> DashboardStatsOut:
    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(days=period_days)
    stale_threshold = stale_hours if stale_hours is not None else settings.stale_server_hours
    stale_cutoff = now - timedelta(hours=stale_threshold)
    rules_count = _rules_catalog_count()

    srv_stmt = select(Server).order_by(Server.hostname.asc())
    if scoped_server_ids is not None:
        if not scoped_server_ids:
            return _empty_dashboard(rules_count=rules_count, period_days=period_days, data_source=data_source)
        srv_stmt = srv_stmt.where(Server.id.in_(scoped_server_ids))
    if server_id is not None:
        srv_stmt = srv_stmt.where(Server.id == server_id)
    if environment:
        srv_stmt = srv_stmt.where(func.lower(Server.environment).in_(environment_filter_values(environment)))

    all_servers = list(db.scalars(srv_stmt).all())
    q = (search or "").strip().lower()
    if q:
        # Поиск по серверу (если совпало имя/роль/тег) ИЛИ по коду проверки (тогда фильтруем findings)
        matched_servers = [
            s for s in all_servers if q in s.hostname.lower() or q in s.role.lower() or q in s.tags.lower()
        ]
        if matched_servers:
            all_servers = matched_servers

    server_map = {s.id: s.hostname for s in all_servers}
    server_ids = [s.id for s in all_servers]
    if not server_ids:
        return _empty_dashboard(rules_count=rules_count, period_days=period_days, data_source=data_source)

    # Считаем реальные и демо-сканы отдельно для прозрачной маркировки
    real_scans_count = int(
        db.scalar(select(func.count(Scan.id)).where(Scan.server_id.in_(server_ids), Scan.is_demo.is_(False))) or 0
    )
    demo_scans_count = int(
        db.scalar(select(func.count(Scan.id)).where(Scan.server_id.in_(server_ids), Scan.is_demo.is_(True))) or 0
    )

    scans_stmt = select(Scan).where(Scan.server_id.in_(server_ids))
    if data_source == "real":
        scans_stmt = scans_stmt.where(Scan.is_demo.is_(False))
    elif data_source == "demo":
        scans_stmt = scans_stmt.where(Scan.is_demo.is_(True))
    all_filtered_scans = list(db.scalars(scans_stmt.order_by(Scan.scanned_at.asc(), Scan.id.asc())).all())
    scans_count = len(all_filtered_scans)

    latest_map = _latest_scan_per_server(db, server_ids, data_source=data_source)
    if data_source in {"real", "demo"}:
        active_servers = [s for s in all_servers if s.id in latest_map]
    else:
        active_servers = all_servers

    waiver_lookup = get_active_exception_lookup(db)

    raw_scores: list[int] = []
    eff_scores: list[int] = []
    sev_counts: Counter[str] = Counter()
    cat_total: Counter[str] = Counter()
    cat_pass: Counter[str] = Counter()
    failing_checks: Counter[tuple[str, str, str, str]] = Counter()
    env_scores_raw: dict[str, list[int]] = defaultdict(list)
    env_scores_eff: dict[str, list[int]] = defaultdict(list)
    env_crit: Counter[str] = Counter()
    env_servers: Counter[str] = Counter()
    srv_crit: Counter[int] = Counter()
    srv_eff: dict[int, int] = {}

    check_search = q if (q and not any(q in s.hostname.lower() for s in active_servers)) else ""

    for srv in active_servers:
        env_key = normalize_env_group(srv.environment)
        env_servers[env_key] += 1
        scan = latest_map.get(srv.id)
        if scan is None:
            continue
        raw_scores.append(scan.raw_score)
        env_scores_raw[env_key].append(scan.raw_score)
        eff, _waived = compute_effective_score_for_findings(scan.findings, waiver_lookup)
        eff_scores.append(eff)
        env_scores_eff[env_key].append(eff)
        srv_eff[srv.id] = eff

        for f in scan.findings:
            if check_search and check_search not in f.check_id.lower() and check_search not in f.title.lower():
                continue
            if f.status != Status.SKIP.value:
                cat_total[f.category] += 1
                is_waived = find_waiver(waiver_lookup, srv.id, f.check_id) is not None
                if f.status == Status.PASS.value or is_waived:
                    cat_pass[f.category] += 1
            if f.status == Status.FAIL.value and find_waiver(waiver_lookup, srv.id, f.check_id) is None:
                sev_counts[f.severity] += 1
                failing_checks[(f.check_id, f.title, f.severity, f.cis)] += 1
                if f.severity == "critical":
                    env_crit[env_key] += 1
                    srv_crit[srv.id] += 1

    # Динамика (тренд) по периоду 7 / 30 / 90 дней
    period_scans = [s for s in all_filtered_scans if ensure_utc(s.scanned_at) >= cutoff]
    by_day: dict[str, list[Scan]] = defaultdict(list)
    for sc in period_scans:
        day_key = ensure_utc(sc.scanned_at).strftime("%Y-%m-%d")
        by_day[day_key].append(sc)

    # Точка дня строится по последнему известному скану каждого сервера на конец этого дня
    # (состояние на момент времени), а не только по серверам, просканированным в этот день.
    # Иначе при разнесённых по дням сканах среднее скачет вслед за составом просканированных серверов.
    # Сканы до начала периода тоже учитываются как последнее известное состояние сервера.
    scans_by_server: dict[int, list[Scan]] = defaultdict(list)
    for sc in all_filtered_scans:
        scans_by_server[sc.server_id].append(sc)

    trend_series: list[dict[str, Any]] = []
    for day_key in sorted(by_day.keys()):
        day_scans = by_day[day_key]
        latest_as_of: list[Scan] = []
        for srv_scans in scans_by_server.values():
            known = [s for s in srv_scans if ensure_utc(s.scanned_at).strftime("%Y-%m-%d") <= day_key]
            if known:
                latest_as_of.append(known[-1])
        if not latest_as_of:
            continue
        day_avg = int(round(sum(s.raw_score for s in latest_as_of) / len(latest_as_of)))
        day_fails = sum(s.fail_count for s in latest_as_of)
        trend_series.append({
            "date": day_key,
            "avg_raw_score": day_avg,
            "scans_count": len(day_scans),
            "servers_count": len(latest_as_of),
            "fail_count": day_fails,
        })

    score_delta: int | None = None
    if len(trend_series) >= 2:
        score_delta = int(trend_series[-1]["avg_raw_score"]) - int(trend_series[0]["avg_raw_score"])

    # Устранённые нарушения за период
    rem_stmt = select(func.count(DriftEvent.id)).where(
        DriftEvent.server_id.in_(server_ids),
        DriftEvent.change_type == "improved",
        DriftEvent.new_status == Status.PASS.value,
        DriftEvent.detected_at >= cutoff,
    )
    remediated_findings = int(db.scalar(rem_stmt) or 0)

    # Исключения
    all_exceptions = db.scalars(select(PolicyException).where(PolicyException.server_id.in_(server_ids))).all()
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

    # Задачи нарушений, SLA, MTTR
    case_stmt = select(FindingCase).where(FindingCase.server_id.in_(server_ids))
    all_cases = list(db.scalars(case_stmt).all())
    if check_search:
        all_cases = [c for c in all_cases if check_search in c.check_id.lower() or check_search in c.title.lower()]

    open_cases_count = 0
    overdue_cases_count = 0
    resolved_cases_count = 0
    mttr_samples: list[float] = []
    env_overdue: Counter[str] = Counter()
    srv_overdue: Counter[int] = Counter()
    srv_owners: dict[int, set[str]] = defaultdict(set)
    srv_env_map = {s.id: normalize_env_group(s.environment) for s in all_servers}

    for c in all_cases:
        if c.assignee:
            srv_owners[c.server_id].add(c.assignee)
        if c.task_status in ACTIVE_TASK_STATUSES:
            open_cases_count += 1
        if is_case_overdue(c, now):
            overdue_cases_count += 1
            env_overdue[srv_env_map.get(c.server_id, "production")] += 1
            srv_overdue[c.server_id] += 1
        if c.task_status == "resolved" and c.resolved_at is not None:
            resolved_cases_count += 1
            delta_h = (ensure_utc(c.resolved_at) - ensure_utc(c.opened_at)).total_seconds() / 3600.0
            if delta_h >= 0:
                mttr_samples.append(delta_h)

    mttr_hours = round(sum(mttr_samples) / len(mttr_samples), 1) if mttr_samples else None

    # Давность данных и сбои фоновых задач
    failed_jobs_rows = db.execute(
        select(BackgroundJob.server_id, func.count(BackgroundJob.id))
        .where(BackgroundJob.server_id.in_(server_ids), BackgroundJob.status == "failed")
        .group_by(BackgroundJob.server_id)
    ).all()
    failed_jobs_by_srv = {int(sid): int(cnt) for sid, cnt in failed_jobs_rows if sid is not None}

    stale_servers_count = 0
    problem_servers: list[dict[str, Any]] = []
    for srv in active_servers:
        srv_scan = latest_map.get(srv.id)
        last_ts = ensure_utc(srv_scan.scanned_at) if srv_scan else None
        is_stale = last_ts is None or last_ts < stale_cutoff
        if is_stale:
            stale_servers_count += 1
        problem_servers.append({
            "server_id": srv.id,
            "hostname": srv.hostname,
            "environment": srv.environment,
            "role": srv.role,
            "raw_score": srv_scan.raw_score if srv_scan else None,
            "effective_score": srv_eff.get(srv.id),
            "critical_open": srv_crit.get(srv.id, 0),
            "overdue_cases": srv_overdue.get(srv.id, 0),
            # Исполнители задач по нарушениям (как раньше) и закреплённые ответственные за сервер.
            "owners": sorted(srv_owners.get(srv.id, set()))[:3],
            "is_stale": is_stale,
            "last_success_at": last_ts.isoformat() if last_ts else None,
            "failure_count": failed_jobs_by_srv.get(srv.id, 0),
            "is_demo": srv_scan.is_demo if srv_scan else False,
        })
    assigned_owners = server_owners_for_viewer(db, [s.id for s in active_servers], viewer)
    for item in problem_servers:
        item["server_owners"] = (
            assigned_owners.get(item["server_id"], []) if assigned_owners is not None else None
        )

    problem_servers.sort(
        key=lambda x: (
            -(x["critical_open"] * 10 + x["overdue_cases"] * 5 + (3 if x["is_stale"] else 0)),
            x["effective_score"] if x["effective_score"] is not None else -1,
            x["hostname"],
        )
    )

    # Разбивка по средам (Production / Stage / Development + активные дополнительные сегменты вроде DMZ / Management)
    ordered_envs = ["production", "stage", "development"]
    for extra in ("dmz", "management"):
        if env_servers.get(extra, 0) > 0:
            ordered_envs.append(extra)
    for other in sorted(env_servers.keys()):
        if other not in ordered_envs and env_servers.get(other, 0) > 0:
            ordered_envs.append(other)

    environment_breakdown: list[dict[str, Any]] = []
    for env_key in ordered_envs:
        label = _ENV_LABELS.get(env_key, env_key.upper() if len(env_key) <= 4 else env_key.title())
        r_list = env_scores_raw.get(env_key, [])
        e_list = env_scores_eff.get(env_key, [])
        environment_breakdown.append({
            "environment": env_key,
            "label": label,
            "servers_count": env_servers.get(env_key, 0),
            "avg_raw_score": int(round(sum(r_list) / len(r_list))) if r_list else None,
            "avg_effective_score": int(round(sum(e_list) / len(e_list))) if e_list else None,
            "critical_open": env_crit.get(env_key, 0),
            "overdue_cases": env_overdue.get(env_key, 0),
        })

    category_compliance = []
    for cat in sorted(cat_total.keys()):
        tot = cat_total[cat]
        passed = cat_pass[cat]
        pct = int(round(100.0 * passed / tot)) if tot else 0
        category_compliance.append({"category": cat, "passed": passed, "total": tot, "compliance_pct": pct})
    category_compliance.sort(key=lambda x: (x["compliance_pct"], x["category"]))

    drift_stmt = (
        select(DriftEvent)
        .where(DriftEvent.server_id.in_(server_ids), DriftEvent.detected_at >= cutoff)
        .order_by(DriftEvent.detected_at.desc(), DriftEvent.id.desc())
        .limit(15)
    )
    recent_drift_rows = db.scalars(drift_stmt).all()
    recent_drift = [serialize_drift(d, server_map) for d in recent_drift_rows]

    top_failing_checks = [
        {"check_id": cid, "title": title, "severity": sev, "cis": cis, "affected_servers": cnt}
        for (cid, title, sev, cis), cnt in failing_checks.most_common(10)
    ]

    sev_dist = {
        "critical": sev_counts.get("critical", 0),
        "high": sev_counts.get("high", 0),
        "medium": sev_counts.get("medium", 0),
        "low": sev_counts.get("low", 0),
    }

    avg_raw = int(round(sum(raw_scores) / len(raw_scores))) if raw_scores else None
    avg_eff = int(round(sum(eff_scores) / len(eff_scores))) if eff_scores else None

    return DashboardStatsOut(
        servers_count=len(active_servers),
        scans_count=scans_count,
        total_scans=scans_count,
        rules_count=rules_count,
        checks_count=rules_count,
        real_scans_count=real_scans_count,
        demo_scans_count=demo_scans_count,
        has_demo_data=demo_scans_count > 0,
        has_real_data=real_scans_count > 0,
        data_source=data_source,
        period_days=period_days,
        compliance_pct=avg_eff if avg_eff is not None else 0,
        raw_compliance_pct=avg_raw if avg_raw is not None else 0,
        critical_findings=sev_dist["critical"],
        open_findings_by_severity=sev_dist,
        avg_raw_score=avg_raw,
        avg_effective_score=avg_eff,
        score_delta=score_delta,
        critical_open=sev_dist["critical"],
        high_open=sev_dist["high"],
        medium_open=sev_dist["medium"],
        low_open=sev_dist["low"],
        remediated_findings=remediated_findings,
        resolved_cases_count=resolved_cases_count,
        active_exceptions=active_exceptions,
        pending_exceptions=pending_exceptions,
        expired_exceptions=expired_exceptions,
        open_cases_count=open_cases_count,
        overdue_cases_count=overdue_cases_count,
        stale_servers_count=stale_servers_count,
        mttr_hours=mttr_hours,
        mttr_resolved_sample_size=len(mttr_samples),
        mttr_explanation=MTTR_EXPLANATION,
        severity_distribution=sev_dist,
        trend_series=trend_series,
        environment_breakdown=environment_breakdown,
        problem_servers=problem_servers[:10],
        category_compliance=category_compliance,
        recent_drift=recent_drift,
        top_failing_checks=top_failing_checks,
    )


def _empty_dashboard(*, rules_count: int, period_days: int, data_source: str) -> DashboardStatsOut:
    return DashboardStatsOut(
        servers_count=0,
        scans_count=0,
        total_scans=0,
        rules_count=rules_count,
        checks_count=rules_count,
        real_scans_count=0,
        demo_scans_count=0,
        has_demo_data=False,
        has_real_data=False,
        data_source=data_source,
        period_days=period_days,
        compliance_pct=0,
        raw_compliance_pct=0,
        critical_findings=0,
        open_findings_by_severity={"critical": 0, "high": 0, "medium": 0, "low": 0},
        avg_raw_score=None,
        avg_effective_score=None,
        score_delta=None,
        critical_open=0,
        high_open=0,
        medium_open=0,
        low_open=0,
        remediated_findings=0,
        resolved_cases_count=0,
        active_exceptions=0,
        pending_exceptions=0,
        expired_exceptions=0,
        open_cases_count=0,
        overdue_cases_count=0,
        stale_servers_count=0,
        mttr_hours=None,
        mttr_resolved_sample_size=0,
        mttr_explanation=MTTR_EXPLANATION,
        severity_distribution={"critical": 0, "high": 0, "medium": 0, "low": 0},
        trend_series=[],
        environment_breakdown=[
            {"environment": e, "label": lbl, "servers_count": 0, "avg_raw_score": None, "avg_effective_score": None, "critical_open": 0, "overdue_cases": 0}
            for e, lbl in (("production", "Production"), ("stage", "Stage"), ("development", "Development"))
        ],
        problem_servers=[],
        category_compliance=[],
        recent_drift=[],
        top_failing_checks=[],
    )
