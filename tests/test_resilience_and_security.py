"""Тесты безопасности API, валидации ввода, времени, расчётов, конкурентности и миграций (Разделы 13 и 15)."""

from __future__ import annotations

import copy
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path

from alembic.config import Config as AlembicConfig
from fastapi.testclient import TestClient
from linux_audit.engine import run_scan
from linux_audit.host import Host
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.exc import OperationalError

from alembic import command as alembic_command
from isp_platform import models  # noqa: F401
from isp_platform.config import settings
from isp_platform.database import Base, get_db
from isp_platform.main import create_app


def _make_minimal_report(hostname: str = "node-01", status: str = "FAIL", severity: str = "critical") -> dict:
    return {
        "tool": "linux-audit",
        "version": "1.0.0",
        "hostname": hostname,
        "generated_at": "2026-12-27 12:00:00 UTC",
        "root": "/",
        "results": [
            {
                "id": "SSH-01",
                "title": "PermitRootLogin",
                "category": "ssh",
                "cis": "5.2.10",
                "cis_title": "Ensure SSH root login is disabled",
                "severity": severity,
                "status": status,
                "found": "PermitRootLogin yes" if status != "PASS" else "PermitRootLogin no",
                "remediation": "Set PermitRootLogin no",
                "rationale": "Disable direct root SSH login",
                "mitre": ["T1078"],
                "mitre_names": ["Valid Accounts"],
            }
        ],
    }


def test_malformed_json_and_empty_results_return_clean_errors(client: TestClient):
    # Ошибочный JSON
    bad_json = client.post(
        "/api/v1/scans/ingest",
        content=b"{not-valid-json",
        headers={"Content-Type": "application/json"},
    )
    assert bad_json.status_code == 422
    assert "Traceback" not in bad_json.text
    assert "detail" in bad_json.json()

    # Пустой список results
    empty = client.post("/api/v1/scans/ingest", json={"report": {"hostname": "srv-empty", "results": []}})
    assert empty.status_code == 422
    assert "results пуст" in empty.json()["detail"]

    # Недопустимый status в элементе results
    bad_status = _make_minimal_report(status="UNKNOWN_STATE")
    r_bad = client.post("/api/v1/scans/ingest", json={"report": bad_status})
    assert r_bad.status_code == 422
    assert "недопустимый status" in r_bad.json()["detail"]


def test_request_body_and_report_results_size_limits(client: TestClient, monkeypatch):
    monkeypatch.setattr(settings, "max_request_body_bytes", 1024)
    big_payload = {"report": _make_minimal_report(), "server": {"hostname": "x" * 2000}}
    r_big = client.post("/api/v1/scans/ingest", json=big_payload)
    assert r_big.status_code == 413
    assert "превышает допустимый лимит" in r_big.json()["detail"]

    monkeypatch.setattr(settings, "max_request_body_bytes", 2_097_152)
    monkeypatch.setattr(settings, "max_report_results", 2)
    rep = _make_minimal_report()
    rep["results"] = [copy.deepcopy(rep["results"][0]) for _ in range(3)]
    r_many = client.post("/api/v1/scans/ingest", json={"report": rep})
    assert r_many.status_code == 422
    assert "слишком много проверок" in r_many.json()["detail"]


def test_security_headers_cors_and_rate_limiting(client: TestClient, monkeypatch):
    # Заголовки безопасности на ответах API и панели
    r = client.get("/health")
    assert r.status_code == 200
    assert r.headers.get("x-content-type-options") == "nosniff"
    assert r.headers.get("x-frame-options") == "DENY"
    assert r.headers.get("referrer-policy") == "strict-origin-when-cross-origin"
    assert "default-src 'self'" in r.headers.get("content-security-policy", "")

    # CORS allowlist: разрешённый источник получает заголовок, чужой — нет
    allowed = client.options(
        "/api/v1/dashboard/stats",
        headers={"Origin": "http://127.0.0.1:8000", "Access-Control-Request-Method": "GET"},
    )
    assert allowed.headers.get("access-control-allow-origin") == "http://127.0.0.1:8000"

    denied = client.options(
        "/api/v1/dashboard/stats",
        headers={"Origin": "https://evil.example.com", "Access-Control-Request-Method": "GET"},
    )
    assert "access-control-allow-origin" not in denied.headers

    # Rate limiting: после превышения лимита возвращается 429 с Retry-After
    monkeypatch.setattr(settings, "rate_limit_enabled", True)
    monkeypatch.setattr(settings, "rate_limit_read_per_minute", 2)
    assert client.get("/api/v1/dashboard/stats").status_code == 200
    assert client.get("/api/v1/dashboard/stats").status_code == 200
    limited = client.get("/api/v1/dashboard/stats")
    assert limited.status_code == 429
    assert int(limited.headers.get("retry-after", "0")) >= 1


def test_timezones_equal_timestamps_and_future_boundary(client: TestClient):
    base = datetime.now(timezone.utc) - timedelta(hours=2)
    # 1. Отчёт с часовым поясом +03:00 (Москва)
    tz_msk = timezone(timedelta(hours=3))
    tz_ny = timezone(timedelta(hours=-5))

    t1_msk = base.astimezone(tz_msk).isoformat()
    r1 = client.post("/api/v1/scans/ingest", json={"report": _make_minimal_report("tz-node"), "scanned_at": t1_msk})
    assert r1.status_code == 201, r1.text

    # 2. Тот же самый момент времени в другом часовом поясе (-05:00) — равная метка допускается
    t1_ny = base.astimezone(tz_ny).isoformat()
    r2 = client.post("/api/v1/scans/ingest", json={"report": _make_minimal_report("tz-node"), "scanned_at": t1_ny})
    assert r2.status_code == 201, r2.text

    # 3. Более ранний момент в другом поясе — отклоняется с 422
    t_earlier = (base - timedelta(seconds=1)).astimezone(tz_ny).isoformat()
    r3 = client.post("/api/v1/scans/ingest", json={"report": _make_minimal_report("tz-node"), "scanned_at": t_earlier})
    assert r3.status_code == 422

    # 4. В будущем на 3 минуты (в пределах допуска 5 минут) — принимается
    t_near_future = (datetime.now(timezone.utc) + timedelta(minutes=3)).isoformat()
    r4 = client.post(
        "/api/v1/scans/ingest", json={"report": _make_minimal_report("tz-node"), "scanned_at": t_near_future}
    )
    assert r4.status_code == 201

    # 5. В будущем более чем на 5 минут — отклоняется с 422
    t_far_future = (datetime.now(timezone.utc) + timedelta(minutes=6)).isoformat()
    r5 = client.post(
        "/api/v1/scans/ingest", json={"report": _make_minimal_report("tz-node"), "scanned_at": t_far_future}
    )
    assert r5.status_code == 422


def test_identical_reports_and_concurrent_delivery(client: TestClient, fixture_root: Path, tmp_path: Path):
    from sqlalchemy.orm import sessionmaker

    report = run_scan(Host(root=str(fixture_root / "hardened"))).to_dict()
    ts = (datetime.now(timezone.utc) - timedelta(minutes=10)).isoformat()

    # Повторная доставка одинакового отчёта не вызывает ошибок и не создаёт ложного дрейфа
    r1 = client.post(
        "/api/v1/scans/ingest",
        json={"report": report, "server": {"hostname": "dup-node"}, "scanned_at": ts},
    )
    r2 = client.post(
        "/api/v1/scans/ingest",
        json={"report": report, "server": {"hostname": "dup-node"}, "scanned_at": ts},
    )
    assert r1.status_code == 201 and r2.status_code == 201
    assert r2.json()["drift_summary"] == {"improved": 0, "regressed": 0, "config_changed": 0, "added": 0, "removed": 0}

    # Одновременная доставка отчётов с нескольких потоков (на отдельной многоподключаемой файловой БД SQLite WAL)
    conc_url = f"sqlite:///{tmp_path / 'concurrent.db'}"
    conc_engine = create_engine(conc_url, connect_args={"check_same_thread": False, "timeout": 15})
    with conc_engine.begin() as conn:
        conn.execute(text("PRAGMA journal_mode=WAL"))
    Base.metadata.create_all(bind=conc_engine)
    ConcSession = sessionmaker(bind=conc_engine, autoflush=False, autocommit=False, expire_on_commit=False)

    conc_app = create_app()

    def _override_db():
        db = ConcSession()
        try:
            yield db
        finally:
            db.close()

    conc_app.dependency_overrides[get_db] = _override_db

    try:
        with TestClient(conc_app) as conc_client:
            def _post(idx: int) -> int:
                resp = conc_client.post(
                    "/api/v1/scans/ingest",
                    json={"report": _make_minimal_report(f"concurrent-{idx}"), "scanned_at": ts},
                )
                return resp.status_code

            with ThreadPoolExecutor(max_workers=4) as pool:
                codes = list(pool.map(_post, range(6)))
            assert all(code == 201 for code in codes)
            servers = conc_client.get("/api/v1/servers").json()
            assert len(servers) == 6
    finally:
        conc_engine.dispose()


def test_fail_to_warn_to_pass_reopen_and_exception_expiration_stats(client: TestClient):
    t1 = (datetime.now(timezone.utc) - timedelta(hours=4)).isoformat()
    t2 = (datetime.now(timezone.utc) - timedelta(hours=3)).isoformat()
    t3 = (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat()
    t4 = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()

    # FAIL -> WARN (не считается полностью устранённым)
    assert client.post("/api/v1/scans/ingest", json={"report": _make_minimal_report("calc-node", "FAIL"), "scanned_at": t1}).status_code == 201
    assert client.post("/api/v1/scans/ingest", json={"report": _make_minimal_report("calc-node", "WARN"), "scanned_at": t2}).status_code == 201
    assert client.get("/api/v1/dashboard/stats").json()["remediated_findings"] == 0

    # WARN -> PASS (теперь нарушение устранено)
    assert client.post("/api/v1/scans/ingest", json={"report": _make_minimal_report("calc-node", "PASS"), "scanned_at": t3}).status_code == 201
    stats_pass = client.get("/api/v1/dashboard/stats").json()
    assert stats_pass["remediated_findings"] == 1
    assert stats_pass["compliance_pct"] == 100

    # Повторное открытие: PASS -> FAIL (должен зафиксироваться регресс)
    r_reopen = client.post("/api/v1/scans/ingest", json={"report": _make_minimal_report("calc-node", "FAIL"), "scanned_at": t4})
    assert r_reopen.status_code == 201
    assert r_reopen.json()["drift_summary"]["regressed"] == 1
    stats_fail = client.get("/api/v1/dashboard/stats").json()
    assert stats_fail["critical_findings"] == 1
    assert stats_fail["compliance_pct"] == 0

    # Активное исключение временно закрывает нарушение, просроченное — возвращает его в открытые
    exc = client.post(
        "/api/v1/exceptions",
        json={
            "hostname": "calc-node",
            "check_id": "SSH-01",
            "reason": "Временное исключение для проверки расчётов",
            "approved_by": "Security Lead",
            "expires_at": (datetime.now(timezone.utc) + timedelta(days=5)).isoformat(),
        },
    )
    assert exc.status_code == 201
    exc_id = exc.json()["id"]
    stats_waived = client.get("/api/v1/dashboard/stats").json()
    assert stats_waived["critical_findings"] == 0
    assert stats_waived["active_exceptions"] == 1

    # Истечение исключения
    upd = client.patch(
        f"/api/v1/exceptions/{exc_id}",
        json={"expires_at": (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat()},
    )
    assert upd.status_code == 200
    assert upd.json()["effective_state"] == "expired"
    stats_exp = client.get("/api/v1/dashboard/stats").json()
    assert stats_exp["critical_findings"] == 1
    assert stats_exp["expired_exceptions"] == 1
    assert stats_exp["active_exceptions"] == 0


def test_health_returns_503_when_db_unavailable():
    app = create_app()

    class _BrokenSession:
        def execute(self, _stmt):
            raise OperationalError("SELECT 1", {}, Exception("connection refused"))

    def _broken_db():
        yield _BrokenSession()

    app.dependency_overrides[get_db] = _broken_db
    with TestClient(app) as tc:
        r = tc.get("/health")
    assert r.status_code == 503
    assert r.json()["status"] == "error"
    assert "Traceback" not in r.text


def test_alembic_upgrade_on_fresh_and_legacy_create_all_db(tmp_path: Path, monkeypatch):
    repo_root = Path(__file__).resolve().parents[1]
    alembic_ini = str(repo_root / "alembic.ini")

    # 1. Пустая БД -> alembic upgrade head создаёт все 5 таблиц
    fresh_url = f"sqlite:///{tmp_path / 'fresh.db'}"
    monkeypatch.setenv("DATABASE_URL", fresh_url)
    cfg = AlembicConfig(alembic_ini)
    cfg.set_main_option("script_location", str(repo_root / "alembic"))
    cfg.set_main_option("sqlalchemy.url", fresh_url)
    alembic_command.upgrade(cfg, "head")

    eng_fresh = create_engine(fresh_url)
    try:
        tables = set(inspect(eng_fresh).get_table_names())
        assert {"servers", "scans", "findings", "drift_events", "policy_exceptions", "alembic_version"} <= tables
    finally:
        eng_fresh.dispose()

    # 2. Существующая БД, созданная через Base.metadata.create_all() с данными -> alembic upgrade head сохраняет данные
    legacy_url = f"sqlite:///{tmp_path / 'legacy.db'}"
    eng_legacy = create_engine(legacy_url)
    try:
        Base.metadata.create_all(bind=eng_legacy)
        with eng_legacy.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO servers (hostname, environment, role, os_name, tags, created_at, updated_at) "
                    "VALUES ('legacy-srv', 'production', 'app', 'Ubuntu 24.04', '', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)"
                )
            )
    finally:
        eng_legacy.dispose()

    monkeypatch.setenv("DATABASE_URL", legacy_url)
    cfg2 = AlembicConfig(alembic_ini)
    cfg2.set_main_option("script_location", str(repo_root / "alembic"))
    cfg2.set_main_option("sqlalchemy.url", legacy_url)
    alembic_command.upgrade(cfg2, "head")

    eng_check = create_engine(legacy_url)
    try:
        with eng_check.connect() as conn:
            assert conn.execute(text("SELECT hostname FROM servers")).scalar() == "legacy-srv"
            assert conn.execute(text("SELECT version_num FROM alembic_version")).scalar() == "0003_v1_2_scheduler_integrations"
    finally:
        eng_check.dispose()
