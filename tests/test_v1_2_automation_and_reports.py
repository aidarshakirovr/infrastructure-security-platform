"""Тесты функциональности v1.2: дашборд, планировщик, run_id dedup, интеграции, метрики и отчёты."""

from __future__ import annotations

import csv
import io
import json
import threading
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from fastapi.testclient import TestClient
from linux_audit.engine import run_scan
from linux_audit.host import Host
from sqlalchemy import func, select

from isp_platform.config import settings
from isp_platform.database import get_db


def _get_test_db(client: TestClient):
    gen = client.app.dependency_overrides[get_db]()
    return next(gen)
from isp_platform.models import BackgroundJob, Scan
from isp_platform.services.integration_service import dispatch_security_event, validate_outbound_url
from isp_platform.services.report_service import sanitize_csv_cell
from isp_platform.services.scheduler_service import execute_job


def _scan_payload(fixture_root: Path, hostname: str, *, env: str = "production", hardened: bool = False, is_demo: bool = False, scanned_at: datetime | None = None, run_id: str | None = None):
    report = run_scan(Host(root=str(fixture_root / ("hardened" if hardened else "vulnerable")))).to_dict()
    body = {
        "report": report,
        "server": {"hostname": hostname, "environment": env, "role": "web-server"},
        "is_demo": is_demo,
    }
    if scanned_at is not None:
        body["scanned_at"] = scanned_at.isoformat()
    if run_id is not None:
        body["run_id"] = run_id
    return body


def test_v1_2_dashboard_filters_mttr_and_no_data_vs_zero(client: TestClient, fixture_root: Path):
    # Пустая БД: avg_effective_score = None (нет данных), не 0
    empty = client.get("/api/v1/dashboard/stats?period_days=30").json()
    assert empty["servers_count"] == 0
    assert empty["avg_effective_score"] is None
    assert empty["avg_raw_score"] is None
    assert empty["mttr_hours"] is None
    assert "MTTR" in empty["mttr_explanation"]
    assert empty["rules_count"] == 138

    now = datetime.now(timezone.utc)
    t_old = now - timedelta(days=40)
    t_mid = now - timedelta(days=3)
    t_now = now - timedelta(hours=1)

    # Реальный production сервер: сначала vulnerable, потом hardened -> MTTR должен рассчитаться
    assert client.post("/api/v1/scans/ingest", json=_scan_payload(fixture_root, "prod-real-01", env="production", hardened=False, is_demo=False, scanned_at=t_mid)).status_code == 201
    assert client.post("/api/v1/scans/ingest", json=_scan_payload(fixture_root, "prod-real-01", env="production", hardened=True, is_demo=False, scanned_at=t_now)).status_code == 201

    # Демо stage сервер (40 дней назад)
    assert client.post("/api/v1/scans/ingest", json=_scan_payload(fixture_root, "stage-demo-01", env="stage", hardened=False, is_demo=True, scanned_at=t_old)).status_code == 201

    # Фильтр data_source=real vs demo
    real_stats = client.get("/api/v1/dashboard/stats?period_days=90&data_source=real").json()
    demo_stats = client.get("/api/v1/dashboard/stats?period_days=90&data_source=demo").json()
    assert real_stats["servers_count"] == 1
    assert real_stats["scans_count"] == 2
    assert real_stats["real_scans_count"] == 2
    assert real_stats["mttr_hours"] is not None and real_stats["mttr_hours"] > 0
    assert real_stats["mttr_resolved_sample_size"] > 0

    assert demo_stats["servers_count"] == 1
    assert demo_stats["demo_scans_count"] == 1

    # Фильтр периода 7 vs 90 дней для stage-demo-01 (скан 40 дней назад)
    s7 = client.get("/api/v1/dashboard/stats?period_days=7&environment=stage").json()
    s90 = client.get("/api/v1/dashboard/stats?period_days=90&environment=stage").json()
    assert len(s7["trend_series"]) == 0
    assert len(s90["trend_series"]) == 1

    # Поиск по имени сервера
    searched = client.get("/api/v1/dashboard/stats?search=prod-real").json()
    assert searched["servers_count"] == 1


def test_run_id_deduplication_on_ingest(client: TestClient, fixture_root: Path):
    payload = _scan_payload(fixture_root, "dedup-node-01", hardened=True, run_id="ansible-run-2026-001")
    first = client.post("/api/v1/scans/ingest", json=payload)
    assert first.status_code == 201, first.text
    assert first.json()["deduplicated"] is False

    second = client.post("/api/v1/scans/ingest", json=payload)
    assert second.status_code == 201, second.text
    assert second.json()["id"] == first.json()["id"]
    assert second.json()["deduplicated"] is True
    assert second.headers.get("X-ISP-Deduplicated") == "true"

    db = _get_test_db(client)
    try:
        total = db.scalar(select(func.count(Scan.id)))
        assert total == 1
    finally:
        db.close()


def test_scheduler_jobs_retries_failure_and_freshness(client: TestClient, fixture_root: Path):
    old_time = datetime.now(timezone.utc) - timedelta(hours=72)
    ing = client.post("/api/v1/scans/ingest", json=_scan_payload(fixture_root, "stale-node-01", hardened=True, scanned_at=old_time))
    assert ing.status_code == 201
    srv_id = ing.json()["server_id"]

    # Создаём расписание с часовым поясом Europe/Moscow
    sched = client.post(
        "/api/v1/scheduler/schedules",
        json={
            "name": "daily-sla-check",
            "target_type": "sla_check",
            "interval_minutes": 60,
            "timezone": "Europe/Moscow",
            "max_retries": 2,
            "backoff_seconds": 10,
        },
    )
    assert sched.status_code == 201, sched.text
    assert sched.json()["timezone"] == "Europe/Moscow"
    assert sched.json()["next_run_at"] is not None

    # Ставим задачи в очередь: sla_check, exception_expiry, stale_check и заведомо ошибочную audit_scan
    j_sla = client.post("/api/v1/scheduler/jobs", json={"job_type": "sla_check"})
    j_exp = client.post("/api/v1/scheduler/jobs", json={"job_type": "exception_expiry"})
    j_stale = client.post("/api/v1/scheduler/jobs", json={"job_type": "stale_check"})
    j_fail = client.post(
        "/api/v1/scheduler/jobs",
        json={
            "job_type": "audit_scan",
            "server_id": srv_id,
            "payload": {"root": "/nonexistent-isp-test-root-xyz", "hostname": "stale-node-01"},
            "max_retries": 2,
            "backoff_seconds": 1,
        },
    )
    assert all(r.status_code == 201 for r in (j_sla, j_exp, j_stale, j_fail))

    # Выполняем цикл воркера
    tick = client.post("/api/v1/scheduler/worker/tick")
    assert tick.status_code == 200
    by_type = {j["job_type"]: j for j in tick.json()}
    assert by_type["sla_check"]["status"] == "done"
    assert by_type["exception_expiry"]["status"] == "done"
    assert by_type["stale_check"]["status"] == "done"
    assert len(by_type["stale_check"]["result"]["stale_servers"]) >= 1

    # Повторный прогон ошибочной задачи до окончательного статуса failed
    db = _get_test_db(client)
    try:
        fail_job = db.get(BackgroundJob, j_fail.json()["id"])
        assert fail_job is not None
        # Первая попытка могла вернуть queued (ожидание повтора) или failed
        for step in range(4):
            if fail_job.status == "failed":
                break
            execute_job(db, fail_job, now=datetime.now(timezone.utc) + timedelta(minutes=5 * (step + 1)))
            db.refresh(fail_job)
        db.refresh(fail_job)
        assert fail_job.status == "failed"
        assert fail_job.error_message
    finally:
        db.close()

    # Проверка свежести данных
    fresh = client.get("/api/v1/scheduler/freshness?stale_hours=48").json()
    assert len(fresh) == 1
    assert fresh[0]["hostname"] == "stale-node-01"
    assert fresh[0]["is_stale"] is True
    assert fresh[0]["failure_count"] >= 1


def test_integrations_local_receiver_dedup_allowlist_and_failure(client: TestClient, monkeypatch):
    received: list[tuple[str, dict, dict]] = []
    fail_mode = {"fail": False}

    class _Receiver(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8") if length else "{}"
            try:
                body = json.loads(raw)
            except Exception:
                body = {"raw": raw}
            received.append((self.path, dict(self.headers), body))
            if fail_mode["fail"] or self.path.startswith("/fail"):
                self.send_response(500)
                self.end_headers()
                self.wfile.write(b'{"error":"downstream down"}')
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            if self.path.startswith("/jira"):
                self.wfile.write(b'{"key":"SEC-777"}')
            else:
                self.wfile.write(b'{"ok":true}')

        def log_message(self, format, *args):
            return

    server = HTTPServer(("127.0.0.1", 0), _Receiver)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        # Проверка SSRF: при integrations_allow_local_urls=False локальный адрес и метаданные заблокированы
        monkeypatch.setattr(settings, "integrations_allow_local_urls", False)
        for bad_url in ("http://169.254.169.254/latest/meta-data/", f"http://127.0.0.1:{port}/webhook"):
            try:
                validate_outbound_url(bad_url)
                raise AssertionError(f"SSRF URL should be blocked: {bad_url}")
            except ValueError:
                pass

        # Включаем локальный приёмник для Telegram, Webhook, Jira, SIEM
        base = f"http://127.0.0.1:{port}"
        monkeypatch.setattr(settings, "integrations_allow_local_urls", True)
        monkeypatch.setattr(settings, "telegram_enabled", True)
        monkeypatch.setattr(settings, "telegram_bot_token", "12345:test-bot-token")
        monkeypatch.setattr(settings, "telegram_chat_id", "-100123456")
        monkeypatch.setattr(settings, "telegram_api_base_url", f"{base}/tg")
        monkeypatch.setattr(settings, "webhook_enabled", True)
        monkeypatch.setattr(settings, "webhook_url", f"{base}/webhook")
        monkeypatch.setattr(settings, "webhook_secret", "whsec-test-secret")
        monkeypatch.setattr(settings, "jira_enabled", True)
        monkeypatch.setattr(settings, "jira_base_url", f"{base}/jira")
        monkeypatch.setattr(settings, "jira_user_email", "sec@example.local")
        monkeypatch.setattr(settings, "jira_api_token", "jira-secret-token")
        monkeypatch.setattr(settings, "siem_enabled", True)
        monkeypatch.setattr(settings, "siem_mode", "json_http")
        monkeypatch.setattr(settings, "siem_endpoint", f"{base}/siem")

        db = _get_test_db(client)
        try:
            # Отправляем событие с запрещёнными секретными полями — allowlist должен их вырезать
            rows1 = dispatch_security_event(
                db,
                event_key="crit:srv1:SSH-01",
                event_type="critical_finding",
                severity="critical",
                object_type="finding_case",
                object_id="1",
                raw_payload={
                    "hostname": "prod-db-01",
                    "environment": "production",
                    "check_id": "SSH-01",
                    "summary": "Обнаружен PermitRootLogin yes",
                    "password": "SUPER_SECRET_PASSWORD",
                    "token": "SUPER_SECRET_TOKEN",
                    "raw_config": "/etc/shadow contents",
                },
            )
            assert len(rows1) == 4
            assert all(r.status == "delivered" for r in rows1)
            jira_row = next(r for r in rows1 if r.channel == "jira")
            assert jira_row.external_ref == "SEC-777"

            # Проверяем, что ни один приёмник не получил запрещённые поля
            for _path, _hdrs, body in received:
                dumped = json.dumps(body)
                assert "SUPER_SECRET_PASSWORD" not in dumped
                assert "SUPER_SECRET_TOKEN" not in dumped
                assert "/etc/shadow" not in dumped

            # Проверяем HMAC-подпись на webhook
            wh_req = next(r for r in received if r[0] == "/webhook")
            assert any("signature" in k.lower() for k in wh_req[1])

            # Повторная отправка того же event_key не создаёт дубль и не шлёт повторные HTTP-запросы
            count_before = len(received)
            rows2 = dispatch_security_event(
                db,
                event_key="crit:srv1:SSH-01",
                event_type="critical_finding",
                severity="critical",
                object_type="finding_case",
                object_id="1",
                raw_payload={"hostname": "prod-db-01", "summary": "dup"},
            )
            assert len(received) == count_before
            assert len(rows2) == 4

            # Имитируем сбой канала — в журнале остаётся запись status=failed
            fail_mode["fail"] = True
            failed_rows = dispatch_security_event(
                db,
                event_key="crit:srv1:FWL-01",
                event_type="critical_finding",
                severity="critical",
                object_type="finding_case",
                object_id="2",
                raw_payload={"hostname": "prod-db-01", "summary": "Firewall disabled"},
            )
            assert all(r.status == "failed" and r.error_message for r in failed_rows)
        finally:
            db.close()

        # Проверяем REST API каналов, доставок и /metrics
        ch = client.get("/api/v1/integrations/channels")
        assert ch.status_code == 200
        delivs = client.get("/api/v1/integrations/deliveries?status=failed")
        assert delivs.status_code == 200 and len(delivs.json()) == 4

        metrics = client.get("/metrics")
        assert metrics.status_code == 200
        assert "isp_jobs_total" in metrics.text
        assert "isp_integration_deliveries_total" in metrics.text
        assert "isp_stale_servers_total" in metrics.text
    finally:
        server.shutdown()
        server.server_close()


def test_reports_cyrillic_pdf_csv_formula_injection_and_matching_counts(client: TestClient, fixture_root: Path):
    # Проверка защиты от CSV formula injection
    assert sanitize_csv_cell("=CMD|' /C calc'!A0").startswith("'")
    assert sanitize_csv_cell("+1+1").startswith("'")
    assert sanitize_csv_cell("-2+3").startswith("'")
    assert sanitize_csv_cell("@SUM(A1:A2)").startswith("'")
    assert sanitize_csv_cell("normal-host") == "normal-host"

    # Загружаем скан с опасным символом в hostname и кириллицей в описании
    ing = client.post("/api/v1/scans/ingest", json=_scan_payload(fixture_root, "=prod-srv-01", env="production", hardened=False))
    assert ing.status_code == 201
    srv_id = ing.json()["server_id"]

    # Сравниваем счётчики панели и трёх форматов отчётов с одним фильтром
    stats = client.get(f"/api/v1/dashboard/stats?period_days=30&server_id={srv_id}").json()
    exec_json = client.get(f"/api/v1/exports/reports/executive?format=json&period_days=30&server_id={srv_id}")
    exec_csv = client.get(f"/api/v1/exports/reports/executive?format=csv&period_days=30&server_id={srv_id}")
    exec_pdf = client.get(f"/api/v1/exports/reports/executive?format=pdf&period_days=30&server_id={srv_id}")

    tech_json = client.get(f"/api/v1/exports/reports/technical?format=json&period_days=30&server_id={srv_id}")
    tech_csv = client.get(f"/api/v1/exports/reports/technical?format=csv&period_days=30&server_id={srv_id}")
    tech_pdf = client.get(f"/api/v1/exports/reports/technical?format=pdf&period_days=30&server_id={srv_id}")

    for resp in (exec_json, exec_csv, exec_pdf, tech_json, tech_csv, tech_pdf):
        assert resp.status_code == 200, resp.text

    # Совпадение чисел между панелью, Executive JSON и Technical JSON/CSV
    ej = exec_json.json()
    tj = tech_json.json()
    assert ej["summary"]["servers_count"] == stats["servers_count"] == 1
    assert ej["summary"]["critical_open"] == stats["critical_open"]
    assert ej["summary"]["avg_effective_score"] == stats["avg_effective_score"]

    csv_rows = list(csv.DictReader(io.StringIO(tech_csv.text)))
    assert len(csv_rows) == tj["total_items"]
    assert len(csv_rows) > 0
    # Проверка экранирования формулы в CSV
    assert csv_rows[0]["hostname"].startswith("'=prod-srv-01")

    # Проверка кириллических PDF
    assert exec_pdf.content.startswith(b"%PDF-") and len(exec_pdf.content) > 2000
    assert tech_pdf.content.startswith(b"%PDF-") and len(tech_pdf.content) > 2000


def test_v1_2_environment_aliases_and_plain_mttr_explanation(client: TestClient, fixture_root: Path):
    now = datetime.now(timezone.utc)
    for host, env in (
        ("ci-runner-01.stage", "staging"),
        ("api-gw-01.dmz", "dmz"),
        ("bastion-01.mgmt", "management"),
        ("dev-box-01.dev", "dev"),
    ):
        resp = client.post(
            "/api/v1/scans/ingest",
            json=_scan_payload(fixture_root, host, env=env, hardened=True, is_demo=True, scanned_at=now - timedelta(hours=1)),
        )
        assert resp.status_code == 201

    stats = client.get("/api/v1/dashboard/stats?period_days=30").json()
    assert "opened_at" not in stats["mttr_explanation"]
    assert "resolved_at" not in stats["mttr_explanation"]
    by_env = {e["environment"]: e for e in stats["environment_breakdown"]}
    assert by_env["stage"]["servers_count"] == 1
    assert by_env["development"]["servers_count"] == 1
    assert by_env["dmz"]["servers_count"] == 1
    assert by_env["management"]["servers_count"] == 1

    stage_only = client.get("/api/v1/dashboard/stats?period_days=30&environment=stage").json()
    assert stage_only["servers_count"] == 1
    stage_servers = client.get("/api/v1/servers?environment=stage").json()
    assert [s["hostname"] for s in stage_servers] == ["ci-runner-01.stage"]



def test_trend_uses_latest_known_scan_of_every_server_as_of_day(client: TestClient, fixture_root: Path):
    # Серверы сканируются в разные дни: точка дня не должна зависеть только от того,
    # какие серверы просканированы именно в этот день.
    now = datetime.now(timezone.utc)
    day_a = (now - timedelta(days=5)).replace(hour=10, minute=0, second=0, microsecond=0)
    day_b = (now - timedelta(days=3)).replace(hour=10, minute=0, second=0, microsecond=0)
    day_c = (now - timedelta(days=1)).replace(hour=10, minute=0, second=0, microsecond=0)

    assert client.post("/api/v1/scans/ingest", json=_scan_payload(fixture_root, "trend-a", hardened=False, scanned_at=day_a)).status_code == 201
    assert client.post("/api/v1/scans/ingest", json=_scan_payload(fixture_root, "trend-b", hardened=True, scanned_at=day_b)).status_code == 201
    assert client.post("/api/v1/scans/ingest", json=_scan_payload(fixture_root, "trend-a", hardened=True, scanned_at=day_c)).status_code == 201

    db = _get_test_db(client)
    try:
        vuln_scores = [s.raw_score for s in db.scalars(select(Scan)).all() if s.server.hostname == "trend-a" and s.raw_score < 100]
    finally:
        db.close()
    assert len(vuln_scores) == 1
    vuln = vuln_scores[0]

    series = client.get("/api/v1/dashboard/stats?period_days=30").json()["trend_series"]
    by_date = {pt["date"]: pt for pt in series}
    a, b, c = (d.strftime("%Y-%m-%d") for d in (day_a, day_b, day_c))
    assert [pt["date"] for pt in series] == [a, b, c]

    # День A: известен только trend-a (vulnerable).
    assert by_date[a]["servers_count"] == 1
    assert by_date[a]["avg_raw_score"] == vuln
    # День B: просканирован только trend-b, но последнее состояние trend-a (vulnerable) тоже учитывается.
    assert by_date[b]["servers_count"] == 2
    assert by_date[b]["scans_count"] == 1
    assert by_date[b]["avg_raw_score"] == int(round((vuln + 100) / 2))
    # День C: оба сервера в состоянии hardened.
    assert by_date[c]["servers_count"] == 2
    assert by_date[c]["avg_raw_score"] == 100
