"""Генерация управленческих и технических отчётов в форматах PDF (с кириллицей), CSV (с защитой от formula injection) и JSON."""

from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

from fpdf import FPDF
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from isp_platform.config import settings
from isp_platform.models import Finding, FindingCase, PolicyException, Server
from isp_platform.services.dashboard_service import get_dashboard_stats
from isp_platform.services.exception_service import compute_effective_state
from isp_platform.services.sla_service import ensure_utc, is_case_overdue

_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")

_CANDIDATE_FONT_DIRS = (
    Path("/usr/share/fonts/truetype/dejavu"),
    Path("/usr/share/fonts/dejavu"),
    Path("/usr/local/share/fonts"),
)


def sanitize_csv_cell(value: Any) -> str:
    """Защищает CSV-ячейки от Excel/LibreOffice CSV Formula Injection."""
    if value is None:
        return ""
    text = str(value)
    stripped = text.lstrip(" ")
    if stripped and stripped[0] in _FORMULA_PREFIXES:
        return "'" + text
    return text


def _find_cyrillic_fonts() -> tuple[Path, Path]:
    if settings.isp_pdf_font_path:
        custom = Path(settings.isp_pdf_font_path)
        if custom.exists():
            bold = custom.with_name(custom.stem + "-Bold" + custom.suffix)
            return custom, (bold if bold.exists() else custom)
    for d in _CANDIDATE_FONT_DIRS:
        reg = d / "DejaVuSans.ttf"
        if reg.exists():
            bold = d / "DejaVuSans-Bold.ttf"
            return reg, (bold if bold.exists() else reg)
    raise RuntimeError(
        "Не найден TTF-шрифт с поддержкой кириллицы (DejaVuSans.ttf). "
        "Установите пакет fonts-dejavu-core или задайте ISP_PDF_FONT_PATH."
    )


def _format_msk(dt: datetime) -> str:
    try:
        tz = ZoneInfo(settings.default_schedule_timezone)
        return ensure_utc(dt).astimezone(tz).strftime("%Y-%m-%d %H:%M %Z")
    except Exception:
        return ensure_utc(dt).strftime("%Y-%m-%d %H:%M UTC")


def build_executive_report_data(
    db: Session,
    *,
    scoped_server_ids: frozenset[int] | None = None,
    period_days: int = 30,
    environment: str | None = None,
    server_id: int | None = None,
    data_source: str = "all",
) -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    period_start = now - timedelta(days=period_days)

    stats = get_dashboard_stats(
        db,
        scoped_server_ids=scoped_server_ids,
        period_days=period_days,
        environment=environment,
        data_source=data_source,
        server_id=server_id,
    )

    # Одобренные / активные исключения с датами окончания
    exc_stmt = select(PolicyException).order_by(PolicyException.expires_at.asc())
    if server_id is not None:
        exc_stmt = exc_stmt.where(PolicyException.server_id == server_id)
    elif scoped_server_ids is not None:
        if not scoped_server_ids:
            exc_rows: list[PolicyException] = []
        else:
            exc_rows = list(db.scalars(exc_stmt.where(PolicyException.server_id.in_(scoped_server_ids))).all())
    else:
        exc_rows = list(db.scalars(exc_stmt).all())
    if server_id is not None:
        exc_rows = list(db.scalars(exc_stmt).all())

    servers_map = {s.id: s.hostname for s in db.scalars(select(Server)).all()}
    approved_exceptions: list[dict[str, Any]] = []
    for e in exc_rows:
        st = compute_effective_state(e, now)
        if st in {"active", "expired"}:
            approved_exceptions.append({
                "id": e.id,
                "hostname": servers_map.get(e.server_id, "Все серверы") if e.server_id else "Все серверы",
                "check_id": e.check_id,
                "state": st,
                "resource_owner": e.resource_owner or e.requested_by or "-",
                "approved_by": e.approved_by or "-",
                "expires_at": ensure_utc(e.expires_at).isoformat(),
                "reason": e.reason,
            })

    total_tracked = stats.open_cases_count + stats.resolved_cases_count
    sla_on_time_pct = (
        int(round(100.0 * max(0, total_tracked - stats.overdue_cases_count) / total_tracked))
        if total_tracked > 0
        else None
    )

    recommendations: list[str] = []
    if stats.critical_open > 0:
        recommendations.append(
            f"Приоритет 1: устранить {stats.critical_open} критических отклонений (срок SLA по умолчанию — 24 часа)."
        )
    if stats.overdue_cases_count > 0:
        recommendations.append(
            f"Приоритет 2: разобрать {stats.overdue_cases_count} просроченных SLA-задач и провести эскалацию владельцам."
        )
    if stats.stale_servers_count > 0:
        recommendations.append(
            f"Приоритет 3: восстановить регулярный сбор отчётов с {stats.stale_servers_count} устаревших серверов."
        )
    if stats.expired_exceptions > 0:
        recommendations.append(
            f"Приоритет 4: пересмотреть {stats.expired_exceptions} истёкших исключений из политик безопасности."
        )
    if not recommendations:
        recommendations.append("Критических отклонений и просрочек SLA не обнаружено; поддерживайте регулярный аудит.")

    return {
        "report_type": "executive",
        "title": "Управленческий отчёт по защищённости Linux-инфраструктуры",
        "generated_at_utc": now.isoformat(),
        "generated_at_local": _format_msk(now),
        "period_days": period_days,
        "period_start_utc": period_start.isoformat(),
        "period_end_utc": now.isoformat(),
        "filters": {
            "environment": environment or "all",
            "server_id": server_id,
            "data_source": data_source,
        },
        "contains_demo_data": stats.has_demo_data and data_source != "real",
        "summary": {
            "servers_count": stats.servers_count,
            "rules_count": stats.rules_count,
            "scans_count": stats.scans_count,
            "avg_raw_score": stats.avg_raw_score,
            "avg_effective_score": stats.avg_effective_score,
            "score_delta": stats.score_delta,
            "critical_open": stats.critical_open,
            "high_open": stats.high_open,
            "medium_open": stats.medium_open,
            "low_open": stats.low_open,
            "remediated_findings": stats.remediated_findings,
            "resolved_cases_count": stats.resolved_cases_count,
            "open_cases_count": stats.open_cases_count,
            "overdue_cases_count": stats.overdue_cases_count,
            "sla_on_time_pct": sla_on_time_pct,
            "mttr_hours": stats.mttr_hours,
            "mttr_explanation": stats.mttr_explanation,
            "active_exceptions": stats.active_exceptions,
            "expired_exceptions": stats.expired_exceptions,
            "stale_servers_count": stats.stale_servers_count,
        },
        "key_risks": stats.top_failing_checks[:10],
        "environment_breakdown": stats.environment_breakdown,
        "remediation_trend": stats.trend_series,
        "approved_exceptions": approved_exceptions,
        "priority_recommendations": recommendations,
    }


def build_technical_report_data(
    db: Session,
    *,
    scoped_server_ids: frozenset[int] | None = None,
    period_days: int = 30,
    environment: str | None = None,
    server_id: int | None = None,
    severity: str | None = None,
    data_source: str = "all",
) -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    period_start = now - timedelta(days=period_days)

    srv_stmt = select(Server).order_by(Server.hostname.asc())
    if server_id is not None:
        srv_stmt = srv_stmt.where(Server.id == server_id)
    elif scoped_server_ids is not None:
        if not scoped_server_ids:
            allowed_servers: list[Server] = []
        else:
            allowed_servers = list(db.scalars(srv_stmt.where(Server.id.in_(scoped_server_ids))).all())
    else:
        allowed_servers = list(db.scalars(srv_stmt).all())
    if server_id is not None:
        allowed_servers = list(db.scalars(srv_stmt).all())

    if environment:
        env_l = environment.strip().lower()
        allowed_servers = [s for s in allowed_servers if s.environment.lower() == env_l]

    srv_map = {s.id: s for s in allowed_servers}
    srv_ids = list(srv_map.keys())

    items: list[dict[str, Any]] = []
    if srv_ids:
        case_stmt = (
            select(FindingCase)
            .where(FindingCase.server_id.in_(srv_ids))
            .order_by(FindingCase.due_at.asc(), FindingCase.id.asc())
        )
        if severity:
            case_stmt = case_stmt.where(func.lower(FindingCase.severity) == severity.strip().lower())
        cases = list(db.scalars(case_stmt).all())

        finding_ids = [c.latest_finding_id for c in cases if c.latest_finding_id is not None]
        findings_map: dict[int, Finding] = {}
        if finding_ids:
            for f in db.scalars(select(Finding).where(Finding.id.in_(finding_ids))).all():
                findings_map[f.id] = f

        for c in cases:
            srv = srv_map.get(c.server_id)
            if srv is None:
                continue
            lf = findings_map.get(c.latest_finding_id) if c.latest_finding_id else None
            # Фильтр demo/real по последнему скану, если задан
            if data_source in {"real", "demo"} and lf is not None:
                scan_is_demo = bool(lf.scan.is_demo) if lf.scan is not None else False
                if data_source == "real" and scan_is_demo:
                    continue
                if data_source == "demo" and not scan_is_demo:
                    continue

            mitre_list = json.loads(lf.mitre_json or "[]") if lf else []
            cis_ref = f"CIS {lf.cis}" if (lf and lf.cis) else "CIS Linux Benchmark"
            mitre_ref = f"MITRE ATT&CK: {', '.join(mitre_list)}" if mitre_list else ""
            standard_link = f"{cis_ref}" + (f" | {mitre_ref}" if mitre_ref else "")
            expected_state = (lf.cis_title if lf and lf.cis_title else f"Соответствие требованию {c.check_id} (PASS)")
            actual_state = (lf.found if lf and lf.found else f"Статус проверки: {c.latest_check_status}")
            remediation = (lf.remediation if lf and lf.remediation else "Приведите конфигурацию в соответствие с базовым профилем CIS.")

            items.append({
                "case_id": c.id,
                "server_id": c.server_id,
                "hostname": srv.hostname,
                "environment": srv.environment,
                "check_id": c.check_id,
                "title": c.title,
                "category": c.category,
                "severity": c.severity,
                "check_status": c.latest_check_status,
                "task_status": c.task_status,
                "discovered_at_utc": ensure_utc(c.opened_at).isoformat(),
                "due_at_utc": ensure_utc(c.due_at).isoformat(),
                "is_overdue": is_case_overdue(c, now),
                "owner": c.assignee or "Не назначен",
                "actual_state": actual_state,
                "expected_state": expected_state,
                "recommendation": remediation,
                "standard_link": standard_link,
                "how_to_recheck": f"linux-audit scan --only {c.check_id} --json /tmp/{c.check_id}.json",
                "external_ticket_ref": getattr(c, "external_ticket_ref", None),
            })

    return {
        "report_type": "technical",
        "title": "Технический отчёт по нарушениям и плану исправлений",
        "generated_at_utc": now.isoformat(),
        "generated_at_local": _format_msk(now),
        "period_days": period_days,
        "period_start_utc": period_start.isoformat(),
        "period_end_utc": now.isoformat(),
        "filters": {
            "environment": environment or "all",
            "server_id": server_id,
            "severity": severity or "all",
            "data_source": data_source,
        },
        "total_items": len(items),
        "items": items,
    }


def render_executive_csv(data: dict[str, Any]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["section", "metric_or_item", "value", "details"])
    writer.writerow(["meta", "generated_at", sanitize_csv_cell(data["generated_at_local"]), sanitize_csv_cell(data["generated_at_utc"])])
    writer.writerow(["meta", "period_days", str(data["period_days"]), f"{data['period_start_utc']} .. {data['period_end_utc']}"])
    summary = data["summary"]
    for k, v in summary.items():
        if k == "mttr_explanation":
            continue
        writer.writerow(["summary", k, sanitize_csv_cell("Нет данных" if v is None else v), ""])
    for risk in data["key_risks"]:
        writer.writerow([
            "key_risk",
            sanitize_csv_cell(risk["check_id"]),
            sanitize_csv_cell(risk["severity"]),
            sanitize_csv_cell(f"{risk['title']} (серверов: {risk['affected_servers']})"),
        ])
    for exc in data["approved_exceptions"]:
        writer.writerow([
            "exception",
            sanitize_csv_cell(f"{exc['hostname']} / {exc['check_id']}"),
            sanitize_csv_cell(exc["state"]),
            sanitize_csv_cell(f"до {exc['expires_at']}; одобрил: {exc['approved_by']}; {exc['reason']}"),
        ])
    for idx, rec in enumerate(data["priority_recommendations"], start=1):
        writer.writerow(["recommendation", f"P{idx}", sanitize_csv_cell(rec), ""])
    return buf.getvalue()


def render_technical_csv(data: dict[str, Any]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "case_id",
        "hostname",
        "environment",
        "check_id",
        "category",
        "severity",
        "check_status",
        "task_status",
        "discovered_at_utc",
        "due_at_utc",
        "overdue",
        "owner",
        "actual_state",
        "expected_state",
        "recommendation",
        "standard_link",
        "how_to_recheck",
    ])
    for item in data["items"]:
        writer.writerow([
            sanitize_csv_cell(item["case_id"]),
            sanitize_csv_cell(item["hostname"]),
            sanitize_csv_cell(item["environment"]),
            sanitize_csv_cell(item["check_id"]),
            sanitize_csv_cell(item["category"]),
            sanitize_csv_cell(item["severity"]),
            sanitize_csv_cell(item["check_status"]),
            sanitize_csv_cell(item["task_status"]),
            sanitize_csv_cell(item["discovered_at_utc"]),
            sanitize_csv_cell(item["due_at_utc"]),
            "yes" if item["is_overdue"] else "no",
            sanitize_csv_cell(item["owner"]),
            sanitize_csv_cell(item["actual_state"]),
            sanitize_csv_cell(item["expected_state"]),
            sanitize_csv_cell(item["recommendation"]),
            sanitize_csv_cell(item["standard_link"]),
            sanitize_csv_cell(item["how_to_recheck"]),
        ])
    return buf.getvalue()


class _IspPdf(FPDF):
    def __init__(self, title: str, subtitle: str) -> None:
        super().__init__(orientation="P", unit="mm", format="A4")
        self._doc_title = title
        self._doc_subtitle = subtitle
        reg, bold = _find_cyrillic_fonts()
        self.add_font("DejaVu", "", str(reg))
        self.add_font("DejaVu", "B", str(bold))
        self.set_auto_page_break(auto=True, margin=16)

    def header(self) -> None:
        self.set_font("DejaVu", "B", 11)
        self.cell(0, 6, self._doc_title, new_x="LMARGIN", new_y="NEXT")
        self.set_font("DejaVu", "", 8)
        self.set_text_color(90, 96, 110)
        self.cell(0, 5, self._doc_subtitle, new_x="LMARGIN", new_y="NEXT")
        self.set_text_color(20, 24, 31)
        self.ln(2)

    def footer(self) -> None:
        self.set_y(-12)
        self.set_font("DejaVu", "", 8)
        self.set_text_color(100, 108, 120)
        self.cell(0, 6, f"Infrastructure Security Platform — стр. {self.page_no()}", align="R")
        self.set_text_color(20, 24, 31)

    def write_wrapped(self, text: str, *, bold: bool = False, size: int | float = 9, line_h: float = 5.0) -> None:
        self.set_font("DejaVu", "B" if bold else "", size)
        # Безопасный перенос сверхдлинных слов без пробелов
        safe = _break_long_tokens(text, max_token=70)
        self.multi_cell(0, line_h, safe, new_x="LMARGIN", new_y="NEXT")


def _break_long_tokens(text: str, max_token: int = 70) -> str:
    words: list[str] = []
    for token in str(text).split(" "):
        if len(token) > max_token:
            chunks = [token[i : i + max_token] for i in range(0, len(token), max_token)]
            words.append(" ".join(chunks))
        else:
            words.append(token)
    return " ".join(words)


def render_executive_pdf(data: dict[str, Any]) -> bytes:
    subtitle = (
        f"Сформирован: {data['generated_at_local']} | Период: {data['period_days']} дн. "
        f"({data['period_start_utc'][:10]} — {data['period_end_utc'][:10]})"
    )
    pdf = _IspPdf(data["title"], subtitle)
    pdf.add_page()

    s = data["summary"]
    raw_str = f"{s['avg_raw_score']}%" if s["avg_raw_score"] is not None else "Нет данных"
    eff_str = f"{s['avg_effective_score']}%" if s["avg_effective_score"] is not None else "Нет данных"
    sla_str = f"{s['sla_on_time_pct']}%" if s["sla_on_time_pct"] is not None else "Нет данных"
    mttr_str = f"{s['mttr_hours']} ч." if s["mttr_hours"] is not None else "Нет данных"

    if data.get("contains_demo_data"):
        pdf.write_wrapped("Внимание: выборка содержит демонстрационные данные (отделяются фильтром data_source=real).", bold=True, size=9)
        pdf.ln(2)

    pdf.write_wrapped("1. Сводные показатели", bold=True, size=11, line_h=6.5)
    pdf.write_wrapped(
        f"Серверов: {s['servers_count']} | Правил аудита: {s['rules_count']} | Запусков: {s['scans_count']}\n"
        f"Фактическое соответствие: {raw_str} | С учётом исключений: {eff_str}\n"
        f"Критические отклонения: {s['critical_open']} | Высокие: {s['high_open']} | Средние: {s['medium_open']} | Низкие: {s['low_open']}\n"
        f"Устранено за период: {s['remediated_findings']} | Закрыто задач: {s['resolved_cases_count']} | Просрочено SLA: {s['overdue_cases_count']}\n"
        f"Выполнение SLA в срок: {sla_str} | MTTR: {mttr_str}\n"
        f"Активные исключения: {s['active_exceptions']} | Истёкшие исключения: {s['expired_exceptions']} | Устаревшие серверы: {s['stale_servers_count']}"
    )
    pdf.ln(2)

    pdf.write_wrapped("2. Ключевые риски (частые нарушения)", bold=True, size=11, line_h=6.5)
    if data["key_risks"]:
        for r in data["key_risks"]:
            pdf.write_wrapped(
                f"• [{r['severity'].upper()}] {r['check_id']} — {r['title']} (CIS {r['cis']}, серверов: {r['affected_servers']})"
            )
    else:
        pdf.write_wrapped("Активных нарушений в выбранном периоде нет.")
    pdf.ln(2)

    pdf.write_wrapped("3. Согласованные исключения и сроки окончания", bold=True, size=11, line_h=6.5)
    if data["approved_exceptions"]:
        for exc in data["approved_exceptions"][:20]:
            pdf.write_wrapped(
                f"• {exc['hostname']} / {exc['check_id']} [{exc['state']}] до {exc['expires_at'][:10]} "
                f"(владелец: {exc['resource_owner']}, одобрил: {exc['approved_by']}): {exc['reason']}"
            )
    else:
        pdf.write_wrapped("Согласованных исключений нет.")
    pdf.ln(2)

    pdf.write_wrapped("4. Приоритетные рекомендации", bold=True, size=11, line_h=6.5)
    for rec in data["priority_recommendations"]:
        pdf.write_wrapped(f"• {rec}")

    return bytes(pdf.output())


def render_technical_pdf(data: dict[str, Any]) -> bytes:
    subtitle = (
        f"Сформирован: {data['generated_at_local']} | Период: {data['period_days']} дн. | "
        f"Записей: {data['total_items']}"
    )
    pdf = _IspPdf(data["title"], subtitle)
    pdf.add_page()

    if not data["items"]:
        pdf.write_wrapped("По выбранным фильтрам нарушений не найдено.")
        return bytes(pdf.output())

    for idx, item in enumerate(data["items"], start=1):
        overdue_tag = " [ПРОСРОЧЕНО SLA]" if item["is_overdue"] else ""
        pdf.write_wrapped(
            f"{idx}. [{item['severity'].upper()}] {item['hostname']} ({item['environment']}) — {item['check_id']}: {item['title']}{overdue_tag}",
            bold=True,
            size=9.5,
            line_h=5.5,
        )
        pdf.write_wrapped(
            f"Категория: {item['category']} | Статус проверки: {item['check_status']} | Задача: {item['task_status']} | Ответственный: {item['owner']}\n"
            f"Обнаружено: {item['discovered_at_utc'][:19]}Z | Срок SLA: {item['due_at_utc'][:19]}Z\n"
            f"Фактическое состояние: {item['actual_state']}\n"
            f"Ожидаемое состояние: {item['expected_state']}\n"
            f"Рекомендация: {item['recommendation']}\n"
            f"Стандарт: {item['standard_link']}\n"
            f"Повторная проверка: {item['how_to_recheck']}",
            size=8.5,
            line_h=4.6,
        )
        pdf.ln(2)

    return bytes(pdf.output())
