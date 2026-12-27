"""Интеграция с linux_audit: приём отчётов, запуск проверок, детекция дрейфа и расчёт соответствия."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Any

from linux_audit.engine import run_scan
from linux_audit.host import Host
from linux_audit.models import CheckResult, Report, Severity, Status, compute_score, count_statuses
from linux_audit.reports.diff import diff_reports
from linux_audit.reports.json_report import report_from_dict
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from isp_platform.config import settings
from isp_platform.models import DriftEvent, Finding, Scan, Server
from isp_platform.schemas import (
    DriftEventOut,
    FindingOut,
    LocalScanRunRequest,
    ScanDetailOut,
    ScanSummaryOut,
    ServerMetadata,
)
from isp_platform.services.exception_service import ensure_utc, find_waiver, get_active_exception_lookup
from isp_platform.services.sla_service import sync_cases_from_scan

_VALID_STATUSES = {s.value for s in Status}
_VALID_SEVERITIES = {s.value for s in Severity}


def _validate_report_dict(report_data: dict[str, Any]) -> None:
    if not isinstance(report_data, dict):
        raise ValueError("Отчёт linux-audit должен быть JSON-объектом")
    results = report_data.get("results")
    if not isinstance(results, list) or not results:
        raise ValueError("Отчёт linux-audit не содержит результатов проверок (results пуст)")
    max_results = settings.max_report_results
    if max_results > 0 and len(results) > max_results:
        raise ValueError(f"Отчёт содержит слишком много проверок ({len(results)} > {max_results})")
    for idx, item in enumerate(results):
        if not isinstance(item, dict):
            raise ValueError(f"Элемент results[{idx}] должен быть JSON-объектом")
        check_id = item.get("id")
        if not isinstance(check_id, str) or not check_id.strip():
            raise ValueError(f"Элемент results[{idx}] не содержит корректного идентификатора id")
        status_val = item.get("status")
        if not isinstance(status_val, str) or status_val not in _VALID_STATUSES:
            raise ValueError(f"Элемент results[{idx}] содержит недопустимый status: {status_val!r}")
        sev_val = item.get("severity", "medium")
        if not isinstance(sev_val, str) or sev_val not in _VALID_SEVERITIES:
            raise ValueError(f"Элемент results[{idx}] содержит недопустимую severity: {sev_val!r}")


def _finding_to_check_result(f: Finding) -> CheckResult:
    return CheckResult(
        id=f.check_id,
        title=f.title,
        category=f.category,
        cis=f.cis,
        cis_title=f.cis_title,
        severity=f.severity,
        status=f.status,
        found=f.found,
        remediation=f.remediation,
        mitre=json.loads(f.mitre_json or "[]"),
        mitre_names=json.loads(f.mitre_names_json or "[]"),
        rationale=f.rationale,
    )


def _scan_to_report(scan: Scan, hostname: str) -> Report:
    results = [_finding_to_check_result(f) for f in scan.findings]
    score, weights = compute_score(results)
    return Report(
        tool=scan.tool,
        version=scan.version,
        hostname=hostname,
        generated_at=scan.generated_at,
        root=scan.root,
        score=score,
        counts=count_statuses(results),
        weights=weights,
        results=results,
        notes=json.loads(scan.notes_json or "[]"),
        privileged=scan.privileged,
    )


def compute_effective_score_for_findings(
    findings: list[Finding],
    waiver_lookup: dict[tuple[int | None, str], int],
) -> tuple[int, int]:
    """Считает оценку 0–100 с учётом действующих исключений. Возвращает (effective_score, waived_count)."""
    earned = 0.0
    total = 0
    waived_count = 0
    for item in findings:
        if item.status == Status.SKIP.value:
            continue
        try:
            weight = Severity(item.severity).weight
        except ValueError:
            weight = 3
        total += weight
        waiver_id = find_waiver(waiver_lookup, item.server_id, item.check_id)
        if item.status == Status.PASS.value:
            earned += weight
        elif waiver_id is not None and item.status in (Status.FAIL.value, Status.WARN.value):
            waived_count += 1
            earned += weight
        elif item.status == Status.WARN.value:
            earned += weight * 0.5
    if total == 0:
        return 0, waived_count
    return max(0, min(100, int(round(100.0 * earned / total)))), waived_count


def serialize_finding(
    f: Finding,
    hostname: str,
    waiver_lookup: dict[tuple[int | None, str], int],
) -> FindingOut:
    waiver_id = None
    eff_status = f.status
    if f.status in (Status.FAIL.value, Status.WARN.value):
        waiver_id = find_waiver(waiver_lookup, f.server_id, f.check_id)
        if waiver_id is not None:
            eff_status = "WAIVED"
    return FindingOut(
        id=f.id,
        scan_id=f.scan_id,
        server_id=f.server_id,
        hostname=hostname,
        check_id=f.check_id,
        title=f.title,
        category=f.category,
        cis=f.cis,
        cis_title=f.cis_title,
        severity=f.severity,
        status=f.status,
        effective_status=eff_status,
        waived_by_exception_id=waiver_id,
        found=f.found,
        remediation=f.remediation,
        rationale=f.rationale,
        mitre=json.loads(f.mitre_json or "[]"),
        mitre_names=json.loads(f.mitre_names_json or "[]"),
    )


def serialize_drift(d: DriftEvent, server_map: dict[int, str]) -> DriftEventOut:
    return DriftEventOut(
        id=d.id,
        server_id=d.server_id,
        hostname=server_map.get(d.server_id, f"server-{d.server_id}"),
        prev_scan_id=d.prev_scan_id,
        curr_scan_id=d.curr_scan_id,
        check_id=d.check_id,
        title=d.title,
        category=d.category,
        severity=d.severity,
        old_status=d.old_status,
        new_status=d.new_status,
        old_found=d.old_found,
        new_found=d.new_found,
        change_type=d.change_type,
        detected_at=ensure_utc(d.detected_at),
    )


def _apply_server_meta(srv: Server, meta: ServerMetadata) -> None:
    if meta.environment:
        srv.environment = meta.environment
    if meta.role:
        srv.role = meta.role
    if meta.os_name:
        srv.os_name = meta.os_name
    if meta.ip_address is not None:
        srv.ip_address = meta.ip_address
    if meta.tags:
        srv.tags = meta.tags


def _get_or_create_server(db: Session, hostname: str, meta: ServerMetadata | None) -> Server:
    srv = db.scalar(select(Server).where(Server.hostname == hostname))
    if srv is None:
        candidate = Server(
            hostname=hostname,
            environment=meta.environment if meta else "production",
            role=meta.role if meta else "linux-server",
            os_name=meta.os_name if meta else "Ubuntu Linux",
            ip_address=meta.ip_address if meta else None,
            tags=meta.tags if meta else "",
        )
        try:
            with db.begin_nested():
                db.add(candidate)
                db.flush()
            return candidate
        except IntegrityError:
            srv = db.scalar(select(Server).where(Server.hostname == hostname))
            if srv is None:
                raise
    if meta is not None:
        _apply_server_meta(srv, meta)
    return srv


def ingest_report(
    db: Session,
    report_data: dict[str, Any] | Report,
    server_meta: ServerMetadata | None = None,
    scanned_at: datetime | None = None,
    is_demo: bool = False,
    actor_id: str = "system:scan",
) -> ScanSummaryOut:
    """Сохраняет отчёт linux-audit в БД и вычисляет дрейф относительно предыдущего скана."""
    if isinstance(report_data, Report):
        report = report_data
        if not report.results:
            raise ValueError("Отчёт linux-audit не содержит результатов проверок (results пуст)")
    else:
        _validate_report_dict(report_data)
        try:
            report = report_from_dict(report_data)
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError(f"Некорректный формат отчёта linux-audit: {exc}") from exc

    hostname = (server_meta.hostname if server_meta and server_meta.hostname else report.hostname) or "unknown-host"
    scan_ts = ensure_utc(scanned_at) if scanned_at else datetime.now(timezone.utc)
    # Небольшой допуск на расхождение часов. Более далёкое будущее блокировало бы следующие сканы.
    if scanned_at is not None and scan_ts > datetime.now(timezone.utc) + timedelta(minutes=5):
        raise ValueError("scanned_at не может быть в будущем.")

    # Проверяем хронологию до создания или обновления сервера.
    existing = db.scalar(select(Server).where(Server.hostname == hostname))
    prev_scan = None
    if existing is not None:
        prev_scan = db.scalar(
            select(Scan)
            .where(Scan.server_id == existing.id)
            .order_by(Scan.scanned_at.desc(), Scan.id.desc())
            .limit(1)
        )
        if prev_scan is not None and scan_ts < ensure_utc(prev_scan.scanned_at):
            raise ValueError(
                "Отчёт старше последнего скана этого сервера. Загружайте отчёты по возрастанию scanned_at."
            )

    srv = _get_or_create_server(db, hostname, server_meta)

    score, _weights = compute_score(report.results)
    counts = count_statuses(report.results)

    scan = Scan(
        server_id=srv.id,
        tool=report.tool or "linux-audit",
        version=report.version or "1.0.0",
        root=report.root or "/",
        generated_at=report.generated_at or scan_ts.strftime("%Y-%m-%d %H:%M:%S UTC"),
        scanned_at=scan_ts,
        raw_score=score,
        total_checks=counts.get("total", len(report.results)),
        pass_count=counts.get("PASS", 0),
        fail_count=counts.get("FAIL", 0),
        warn_count=counts.get("WARN", 0),
        skip_count=counts.get("SKIP", 0),
        privileged=bool(report.privileged),
        notes_json=json.dumps(report.notes or [], ensure_ascii=False),
        is_demo=is_demo,
    )
    db.add(scan)
    db.flush()

    findings: list[Finding] = []
    for item in report.results:
        f = Finding(
            scan_id=scan.id,
            server_id=srv.id,
            check_id=item.id,
            title=item.title,
            category=item.category,
            cis=item.cis,
            cis_title=item.cis_title,
            severity=item.severity,
            status=item.status,
            found=item.found,
            remediation=item.remediation,
            rationale=item.rationale,
            mitre_json=json.dumps(item.mitre or [], ensure_ascii=False),
            mitre_names_json=json.dumps(item.mitre_names or [], ensure_ascii=False),
        )
        findings.append(f)
    db.add_all(findings)
    db.flush()

    drift_summary: dict[str, int] = {"improved": 0, "regressed": 0, "config_changed": 0, "added": 0, "removed": 0}
    if prev_scan is not None:
        prev_report = _scan_to_report(prev_scan, srv.hostname)
        diff_items = diff_reports(prev_report, report)
        curr_meta_map = {r.id: (r.category, r.severity) for r in report.results}
        prev_meta_map = {r.id: (r.category, r.severity) for r in prev_report.results}

        drift_rows: list[DriftEvent] = []
        for d in diff_items:
            change_type = d.change
            if change_type == "unchanged":
                if (d.old_found or "").strip() != (d.new_found or "").strip():
                    change_type = "config_changed"
                else:
                    continue
            if change_type == "not_applicable":
                continue

            cat, sev = curr_meta_map.get(d.id) or prev_meta_map.get(d.id) or ("", "medium")
            drift_rows.append(
                DriftEvent(
                    server_id=srv.id,
                    prev_scan_id=prev_scan.id,
                    curr_scan_id=scan.id,
                    check_id=d.id,
                    title=d.title,
                    category=cat,
                    severity=sev,
                    old_status=d.old_status,
                    new_status=d.new_status,
                    old_found=d.old_found,
                    new_found=d.new_found,
                    change_type=change_type,
                    detected_at=scan_ts,
                )
            )
            if change_type in drift_summary:
                drift_summary[change_type] += 1
        if drift_rows:
            db.add_all(drift_rows)

    waiver_lookup = get_active_exception_lookup(db)
    waived_ids = {
        f.check_id.upper()
        for f in findings
        if f.status in (Status.FAIL.value, Status.WARN.value)
        and find_waiver(waiver_lookup, srv.id, f.check_id) is not None
    }
    sync_cases_from_scan(
        db,
        server_id=srv.id,
        scan_id=scan.id,
        scan_ts=scan_ts,
        findings=findings,
        waived_check_ids=waived_ids,
        actor_id=actor_id,
    )
    db.commit()
    db.refresh(scan)
    eff_score, waived_count = compute_effective_score_for_findings(findings, waiver_lookup)
    return ScanSummaryOut(
        id=scan.id,
        server_id=srv.id,
        hostname=srv.hostname,
        tool=scan.tool,
        version=scan.version,
        root=scan.root,
        generated_at=scan.generated_at,
        scanned_at=ensure_utc(scan.scanned_at),
        raw_score=scan.raw_score,
        effective_score=eff_score,
        total_checks=scan.total_checks,
        pass_count=scan.pass_count,
        fail_count=scan.fail_count,
        warn_count=scan.warn_count,
        skip_count=scan.skip_count,
        waived_count=waived_count,
        privileged=scan.privileged,
        is_demo=scan.is_demo,
        drift_summary=drift_summary,
    )


def run_local_audit_and_ingest(db: Session, req: LocalScanRunRequest, actor_id: str = "system:local_scan") -> ScanSummaryOut:
    """Запускает существующий linux_audit.engine.run_scan и сохраняет результат в платформе."""
    host = Host(root=req.root)
    report = run_scan(host, only=req.only, skip=req.skip, min_severity=req.min_severity)
    meta = ServerMetadata(
        hostname=req.hostname_override or report.hostname,
        environment=req.environment,
        role=req.role,
        os_name=req.os_name,
        ip_address=req.ip_address,
    )
    return ingest_report(db, report, server_meta=meta, is_demo=False, actor_id=actor_id)


def get_scan_detail(db: Session, scan_id: int) -> ScanDetailOut | None:
    scan = db.get(Scan, scan_id)
    if not scan:
        return None
    srv = db.get(Server, scan.server_id)
    hostname = srv.hostname if srv else f"server-{scan.server_id}"
    waiver_lookup = get_active_exception_lookup(db)
    eff_score, waived_count = compute_effective_score_for_findings(scan.findings, waiver_lookup)
    drifts = db.scalars(select(DriftEvent).where(DriftEvent.curr_scan_id == scan.id)).all()
    drift_summary: dict[str, int] = {"improved": 0, "regressed": 0, "config_changed": 0, "added": 0, "removed": 0}
    for d in drifts:
        if d.change_type in drift_summary:
            drift_summary[d.change_type] += 1

    return ScanDetailOut(
        id=scan.id,
        server_id=scan.server_id,
        hostname=hostname,
        tool=scan.tool,
        version=scan.version,
        root=scan.root,
        generated_at=scan.generated_at,
        scanned_at=ensure_utc(scan.scanned_at),
        raw_score=scan.raw_score,
        effective_score=eff_score,
        total_checks=scan.total_checks,
        pass_count=scan.pass_count,
        fail_count=scan.fail_count,
        warn_count=scan.warn_count,
        skip_count=scan.skip_count,
        waived_count=waived_count,
        privileged=scan.privileged,
        is_demo=scan.is_demo,
        drift_summary=drift_summary,
        notes=json.loads(scan.notes_json or "[]"),
        findings=[serialize_finding(f, hostname, waiver_lookup) for f in scan.findings],
    )
