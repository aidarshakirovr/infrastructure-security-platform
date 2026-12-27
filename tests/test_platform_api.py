"""Интеграционные тесты Infrastructure Security Platform (FastAPI + SQLAlchemy + linux_audit)."""

from __future__ import annotations

import copy
import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from linux_audit.engine import run_scan
from linux_audit.host import Host

from isp_platform import models  # noqa: F401  (регистрация таблиц в Base.metadata)
from isp_platform.database import Base, get_db
from isp_platform.main import create_app



def make_test_engine():
    """SQLite in-memory по умолчанию; PostgreSQL, если задан ISP_TEST_DATABASE_URL (CI)."""
    url = os.environ.get("ISP_TEST_DATABASE_URL", "").strip()
    if url and not url.startswith("sqlite"):
        engine = create_engine(url, pool_pre_ping=True)
        Base.metadata.drop_all(bind=engine)
        return engine
    return create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )


@pytest.fixture()
def client():
    engine = make_test_engine()
    Base.metadata.create_all(bind=engine)
    TestingSessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)

    app = create_app()

    def override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as tc:
        yield tc
    Base.metadata.drop_all(bind=engine)


def test_health_and_dashboard_html(client: TestClient):
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"

    ui = client.get("/")
    assert ui.status_code == 200
    assert "Infrastructure Security Platform" in ui.text

    stats = client.get("/api/v1/dashboard/stats").json()
    assert stats["servers_count"] == 0
    assert stats["checks_count"] == 138
    assert stats["compliance_pct"] == 0


def test_cis_catalog_endpoint(client: TestClient):
    r = client.get("/api/v1/catalog")
    assert r.status_code == 200
    items = r.json()
    assert len(items) == 138
    assert all("id" in x and "cis" in x and "severity" in x for x in items)

    ssh_items = client.get("/api/v1/catalog", params={"category": "ssh"}).json()
    assert len(ssh_items) >= 20
    assert all(x["category"] == "ssh" for x in ssh_items)


def test_ingest_drift_remediation_and_history(client: TestClient, fixture_root: Path):
    vuln_report = run_scan(Host(root=str(fixture_root / "vulnerable"))).to_dict()
    hard_report = run_scan(Host(root=str(fixture_root / "hardened"))).to_dict()

    t1 = (datetime.now(timezone.utc) - timedelta(days=2)).isoformat()
    t2 = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()

    # 1. Первый скан — уязвимый сервер
    r1 = client.post(
        "/api/v1/scans/ingest",
        json={
            "report": vuln_report,
            "server": {"hostname": "app-01.prod", "environment": "production", "role": "app"},
            "scanned_at": t1,
        },
    )
    assert r1.status_code == 201, r1.text
    scan1 = r1.json()
    assert scan1["hostname"] == "app-01.prod"
    assert scan1["raw_score"] < 30
    assert scan1["fail_count"] > 50

    # Проверяем рекомендации по устранению для первого скана
    rem = client.get(f"/api/v1/scans/{scan1['id']}/remediation")
    assert rem.status_code == 200
    rem_data = rem.json()
    assert rem_data["open_items_count"] > 0
    assert rem_data["recommendations"][0]["severity"] == "critical"
    assert all(x["remediation"] for x in rem_data["recommendations"][:5])

    # 2. Второй скан — тот же сервер после hardening (должен зафиксироваться drift=improved)
    r2 = client.post(
        "/api/v1/scans/ingest",
        json={
            "report": hard_report,
            "server": {"hostname": "app-01.prod", "environment": "production", "role": "app"},
            "scanned_at": t2,
        },
    )
    assert r2.status_code == 201, r2.text
    scan2 = r2.json()
    assert scan2["raw_score"] >= 95
    assert scan2["drift_summary"]["improved"] > 50
    assert scan2["drift_summary"]["regressed"] == 0

    # Проверяем diff эндпоинт и общий журнал дрейфа
    diff_rows = client.get(f"/api/v1/scans/{scan2['id']}/diff").json()
    assert len(diff_rows) == sum(scan2["drift_summary"].values())
    assert sum(1 for d in diff_rows if d["change_type"] == "improved") == scan2["drift_summary"]["improved"]

    drift_all = client.get("/api/v1/drift", params={"change_type": "improved"}).json()
    assert len(drift_all) >= 50

    # Проверяем историю сервера
    servers = client.get("/api/v1/servers").json()
    assert len(servers) == 1
    assert servers[0]["scans_count"] == 2
    assert servers[0]["score_delta"] > 60

    hist = client.get(f"/api/v1/servers/{servers[0]['id']}/history").json()
    assert len(hist) == 2
    assert hist[0]["id"] == scan2["id"]
    assert hist[1]["id"] == scan1["id"]

    # Проверяем статистику дашборда
    stats = client.get("/api/v1/dashboard/stats").json()
    assert stats["servers_count"] == 1
    assert stats["remediated_findings"] == sum(
        d["new_status"] == "PASS" for d in diff_rows if d["change_type"] == "improved"
    )
    assert stats["compliance_pct"] >= 95


def test_config_value_drift_and_regression(client: TestClient, fixture_root: Path):
    hard_report = run_scan(Host(root=str(fixture_root / "hardened"))).to_dict()
    t1 = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
    t2 = datetime.now(timezone.utc).isoformat()

    client.post(
        "/api/v1/scans/ingest",
        json={"report": hard_report, "server": {"hostname": "db-01.prod"}, "scanned_at": t1},
    )

    # Имитируем регресс одной проверки (PASS -> FAIL) и изменение значения found при том же статусе PASS
    mutated = copy.deepcopy(hard_report)
    mutated["results"][0]["status"] = "FAIL"
    mutated["results"][0]["found"] = "режим 0644 вместо 0600"
    mutated["results"][1]["found"] = mutated["results"][1]["found"] + " (updated)"

    r2 = client.post(
        "/api/v1/scans/ingest",
        json={"report": mutated, "server": {"hostname": "db-01.prod"}, "scanned_at": t2},
    )
    assert r2.status_code == 201
    summary = r2.json()["drift_summary"]
    assert summary["regressed"] == 1
    assert summary["config_changed"] == 1


def test_policy_exceptions_active_expired_and_revoked(client: TestClient, fixture_root: Path):
    vuln_report = run_scan(Host(root=str(fixture_root / "vulnerable"))).to_dict()
    r = client.post(
        "/api/v1/scans/ingest",
        json={"report": vuln_report, "server": {"hostname": "legacy-01.prod"}},
    )
    assert r.status_code == 201
    server_id = r.json()["server_id"]

    # Находим критическую FAIL-проверку на сервере
    crit_findings = client.get(
        "/api/v1/findings",
        params={"server_id": server_id, "severity": "critical", "only_open": "true"},
    ).json()
    assert len(crit_findings) >= 2
    chk_active = crit_findings[0]["check_id"]
    chk_expired = crit_findings[1]["check_id"]

    stats_before = client.get("/api/v1/dashboard/stats").json()
    crit_before = stats_before["critical_findings"]
    assert crit_before >= 2

    # 1. Создаём ДЕЙСТВУЮЩЕЕ исключение — должно снизить critical_findings на 1 и перевести finding в WAIVED
    exc1 = client.post(
        "/api/v1/exceptions",
        json={
            "server_id": server_id,
            "check_id": chk_active,
            "reason": "Согласовано ИБ на 30 дней",
            "approved_by": "Security Lead",
            "ticket_ref": "SEC-101",
            "expires_at": (datetime.now(timezone.utc) + timedelta(days=30)).isoformat(),
        },
    )
    assert exc1.status_code == 201
    assert exc1.json()["effective_state"] == "active"

    # 2. Создаём ПРОСРОЧЕННОЕ исключение — НЕ должно скрывать критическое нарушение и должно попасть в expired_exceptions
    exc2 = client.post(
        "/api/v1/exceptions",
        json={
            "server_id": server_id,
            "check_id": chk_expired,
            "reason": "Старое временное исключение",
            "approved_by": "Security Lead",
            "ticket_ref": "SEC-099",
            "expires_at": (datetime.now(timezone.utc) - timedelta(days=3)).isoformat(),
        },
    )
    assert exc2.status_code == 201
    assert exc2.json()["effective_state"] == "expired"

    stats_after = client.get("/api/v1/dashboard/stats").json()
    assert stats_after["critical_findings"] == crit_before - 1
    assert stats_after["expired_exceptions"] == 1
    assert stats_after["active_exceptions"] == 1

    waived = client.get(
        "/api/v1/findings",
        params={"server_id": server_id, "status": "WAIVED", "only_open": "false"},
    ).json()
    assert any(f["check_id"] == chk_active for f in waived)

    # 3. Отзываем действующее исключение — critical_findings должен вернуться к исходному
    rev = client.delete(f"/api/v1/exceptions/{exc1.json()['id']}")
    assert rev.status_code == 200
    assert rev.json()["effective_state"] == "revoked"

    stats_revoked = client.get("/api/v1/dashboard/stats").json()
    assert stats_revoked["critical_findings"] == crit_before
    assert stats_revoked["active_exceptions"] == 0


def test_run_local_scan_via_api(client: TestClient, fixture_root: Path):
    r = client.post(
        "/api/v1/scans/run",
        json={
            "root": str(fixture_root / "hardened"),
            "hostname_override": "fixture-hardened-api.local",
            "environment": "staging",
            "role": "test-node",
        },
    )
    assert r.status_code == 201, r.text
    data = r.json()
    assert data["hostname"] == "fixture-hardened-api.local"
    assert data["total_checks"] == 138
    assert data["raw_score"] >= 95


def test_older_report_does_not_reverse_drift(client, hardened_report):
    payload = {"report": hardened_report.to_dict(), "scanned_at": "2026-01-02T00:00:00Z"}
    assert client.post("/api/v1/scans/ingest", json=payload).status_code == 201
    payload["scanned_at"] = "2026-01-01T00:00:00Z"
    payload["report"]["results"][0]["status"] = "FAIL"
    assert client.post("/api/v1/scans/ingest", json=payload).status_code == 422
    assert client.get("/api/v1/dashboard/stats").json()["total_scans"] == 1
    assert client.get("/api/v1/drift").json() == []


def test_partial_improvement_is_not_a_fix(client, vulnerable_report):
    report = vulnerable_report.to_dict()
    report["results"] = [next(r for r in report["results"] if r["status"] == "FAIL")]
    for status, expected in (("FAIL", 0), ("WARN", 0), ("PASS", 1)):
        report["results"][0]["status"] = status
        response = client.post("/api/v1/scans/ingest", json={"report": report})
        assert response.status_code == 201
        assert client.get("/api/v1/dashboard/stats").json()["remediated_findings"] == expected


def test_demo_seed_keeps_manual_exception(tmp_path):
    # Одноразовая БД без сканов, но с созданным вручную глобальным исключением.
    url = f"sqlite:///{tmp_path / 'demo.db'}"
    engine = create_engine(url)
    Base.metadata.create_all(engine)
    sessions = sessionmaker(bind=engine)
    with sessions.begin() as db:
        db.add(models.PolicyException(
            check_id="SSH-01", reason="Manual exception", approved_by="test",
            expires_at=datetime.now(timezone.utc) + timedelta(days=1),
        ))
    cmd = [sys.executable, str(Path(__file__).resolve().parents[1] / "scripts" / "seed_demo.py")]
    env = dict(os.environ, DATABASE_URL=url)
    subprocess.run(cmd, env=env, check=True)
    assert subprocess.run(cmd + ["--reset"], env=env).returncode == 2
    with sessions() as db:
        assert db.query(models.PolicyException).one().reason == "Manual exception"
        assert db.query(models.Scan).count() == 0
    engine.dispose()

def test_future_scanned_at_is_rejected(client, hardened_report):
    report = hardened_report.to_dict()
    future = (datetime.now(timezone.utc) + timedelta(days=1)).isoformat()
    response = client.post("/api/v1/scans/ingest", json={"report": report, "scanned_at": future})
    assert response.status_code == 422
    assert client.get("/api/v1/dashboard/stats").json()["total_scans"] == 0


def test_rejected_older_report_does_not_change_server(client, hardened_report):
    report = hardened_report.to_dict()
    report["hostname"] = "meta-host"
    created = client.post(
        "/api/v1/scans/ingest",
        json={
            "report": report,
            "server": {"hostname": "meta-host", "environment": "production", "role": "app"},
            "scanned_at": "2026-01-02T00:00:00Z",
        },
    )
    assert created.status_code == 201
    rejected = client.post(
        "/api/v1/scans/ingest",
        json={
            "report": report,
            "server": {"hostname": "meta-host", "environment": "staging", "role": "changed-role"},
            "scanned_at": "2026-01-01T00:00:00Z",
        },
    )
    assert rejected.status_code == 422
    servers = client.get("/api/v1/servers").json()
    row = next(item for item in servers if item["hostname"] == "meta-host")
    assert row["environment"] == "production"
    assert row["role"] == "app"


def test_local_scan_older_than_stored_scan_returns_422(client, fixture_root: Path):
    hostname = "fixture-hardened-api.local"
    created = client.post(
        "/api/v1/scans/run",
        json={"root": str(fixture_root / "hardened"), "hostname_override": hostname, "role": "keep-role"},
    )
    assert created.status_code == 201, created.text
    db = next(client.app.dependency_overrides[get_db]())
    try:
        scan = db.query(models.Scan).one()
        scan.scanned_at = datetime.now(timezone.utc) + timedelta(days=1)
        db.commit()
    finally:
        db.close()
    response = client.post(
        "/api/v1/scans/run",
        json={
            "root": str(fixture_root / "hardened"),
            "hostname_override": hostname,
            "environment": "staging",
            "role": "mutated-by-local",
        },
    )
    assert response.status_code == 422, response.text
    assert client.get("/api/v1/dashboard/stats").json()["total_scans"] == 1
    servers = client.get("/api/v1/servers").json()
    row = next(item for item in servers if item["hostname"] == hostname)
    assert row["role"] == "keep-role"
