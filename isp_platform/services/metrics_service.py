"""Экспорт агрегированных метрик Prometheus (/metrics) без персональных и секретных данных."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from isp_platform.config import settings
from isp_platform.models import (
    BackgroundJob,
    FindingCase,
    IntegrationDelivery,
    PolicyException,
    Scan,
    Server,
)
from isp_platform.services.exception_service import compute_effective_state
from isp_platform.services.sla_service import ACTIVE_TASK_STATUSES, ensure_utc, is_case_overdue


def render_prometheus_metrics(db: Session) -> str:
    now = datetime.now(timezone.utc)
    lines: list[str] = []

    servers = db.scalars(select(Server)).all()
    scans_count = db.scalar(select(func.count(Scan.id))) or 0

    lines.append("# HELP isp_servers_total Total number of monitored servers")
    lines.append("# TYPE isp_servers_total gauge")
    lines.append(f"isp_servers_total {len(servers)}")

    lines.append("# HELP isp_scans_total Total number of ingested security scans")
    lines.append("# TYPE isp_scans_total counter")
    lines.append(f"isp_scans_total {scans_count}")

    # Свежесть данных и средняя длительность сканирования
    stale_cutoff = now - timedelta(hours=settings.stale_server_hours)
    stale_count = 0
    for srv in servers:
        latest_ts = db.scalar(
            select(func.max(Scan.scanned_at)).where(Scan.server_id == srv.id)
        )
        if latest_ts is None or ensure_utc(latest_ts) < stale_cutoff:
            stale_count += 1
    lines.append("# HELP isp_stale_servers_total Servers without a fresh scan within threshold")
    lines.append("# TYPE isp_stale_servers_total gauge")
    lines.append(f"isp_stale_servers_total {stale_count}")

    durations = [
        int(d) for d in db.scalars(select(Scan.duration_ms).where(Scan.duration_ms.is_not(None))).all() if d is not None
    ]
    avg_dur_sec = (sum(durations) / len(durations) / 1000.0) if durations else 0.0
    lines.append("# HELP isp_scan_duration_seconds_avg Average scan execution duration in seconds")
    lines.append("# TYPE isp_scan_duration_seconds_avg gauge")
    lines.append(f"isp_scan_duration_seconds_avg {avg_dur_sec:.4f}")

    # Открытые и просроченные нарушения по критичности
    all_cases = db.scalars(select(FindingCase)).all()
    open_by_sev = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    overdue_total = 0
    for c in all_cases:
        if c.task_status in ACTIVE_TASK_STATUSES:
            open_by_sev[c.severity] = open_by_sev.get(c.severity, 0) + 1
        if is_case_overdue(c, now):
            overdue_total += 1

    lines.append("# HELP isp_findings_open_total Open finding cases by severity")
    lines.append("# TYPE isp_findings_open_total gauge")
    for sev, cnt in open_by_sev.items():
        lines.append(f'isp_findings_open_total{{severity="{sev}"}} {cnt}')

    lines.append("# HELP isp_cases_overdue_total Overdue SLA finding cases")
    lines.append("# TYPE isp_cases_overdue_total gauge")
    lines.append(f"isp_cases_overdue_total {overdue_total}")

    # Исключения
    all_excs = db.scalars(select(PolicyException)).all()
    exc_states = {"active": 0, "pending": 0, "expired": 0}
    for e in all_excs:
        st = compute_effective_state(e, now)
        if st in exc_states:
            exc_states[st] += 1
    lines.append("# HELP isp_exceptions_total Policy exceptions by effective state")
    lines.append("# TYPE isp_exceptions_total gauge")
    for st, cnt in exc_states.items():
        lines.append(f'isp_exceptions_total{{state="{st}"}} {cnt}')

    # Состояние очереди фоновых задач
    job_rows = db.execute(
        select(BackgroundJob.status, func.count(BackgroundJob.id)).group_by(BackgroundJob.status)
    ).all()
    job_counts = {"pending": 0, "running": 0, "done": 0, "failed": 0}
    for st, cnt in job_rows:
        job_counts[st] = int(cnt)
    lines.append("# HELP isp_jobs_total Background jobs by queue state")
    lines.append("# TYPE isp_jobs_total gauge")
    for st, cnt in job_counts.items():
        lines.append(f'isp_jobs_total{{status="{st}"}} {cnt}')

    # Доставки интеграций
    deliv_rows = db.execute(
        select(IntegrationDelivery.channel, IntegrationDelivery.status, func.count(IntegrationDelivery.id))
        .group_by(IntegrationDelivery.channel, IntegrationDelivery.status)
    ).all()
    lines.append("# HELP isp_integration_deliveries_total Integration notification deliveries by channel and status")
    lines.append("# TYPE isp_integration_deliveries_total counter")
    if deliv_rows:
        for ch, st, cnt in deliv_rows:
            lines.append(f'isp_integration_deliveries_total{{channel="{ch}",status="{st}"}} {int(cnt)}')
    else:
        lines.append('isp_integration_deliveries_total{channel="none",status="delivered"} 0')

    return "\n".join(lines) + "\n"
