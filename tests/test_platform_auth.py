"""Тесты API-токена для операций записи (ISP_API_TOKEN)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

from linux_audit.engine import run_scan
from linux_audit.host import Host

from isp_platform.config import settings
from isp_platform.database import Base, get_db
from isp_platform.main import create_app
from tests.test_platform_api import make_test_engine

TOKEN = "test-token-0123456789"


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


def _ingest_payload(fixture_root: Path):
    report = run_scan(Host(root=str(fixture_root / "hardened"))).to_dict()
    return {"report": report, "server": {"hostname": "auth-test-01"}}


def _exception_payload(check_id="SSH-01"):
    return {
        "check_id": check_id,
        "reason": "Проверка авторизации записи",
        "approved_by": "Security Lead",
        "expires_at": (datetime.now(timezone.utc) + timedelta(days=7)).isoformat(),
    }


def test_writes_require_token_when_configured(client: TestClient, monkeypatch, fixture_root: Path):
    monkeypatch.setattr(settings, "isp_api_token", TOKEN)
    monkeypatch.setattr(settings, "app_env", "production")

    assert client.post("/api/v1/scans/ingest", json=_ingest_payload(fixture_root)).status_code == 401
    assert client.post("/api/v1/scans/ingest", json=_ingest_payload(fixture_root), headers={"X-API-Token": "wrong"}).status_code == 401
    assert client.post("/api/v1/scans/run", json={"root": str(fixture_root / "hardened")}).status_code == 401
    assert client.post("/api/v1/exceptions", json=_exception_payload()).status_code == 401

    ok = client.post("/api/v1/scans/ingest", json=_ingest_payload(fixture_root), headers={"X-API-Token": TOKEN})
    assert ok.status_code == 201, ok.text

    bearer = client.post(
        "/api/v1/scans/run",
        json={"root": str(fixture_root / "hardened"), "hostname_override": "auth-run"},
        headers={"Authorization": f"Bearer {TOKEN}"},
    )
    assert bearer.status_code == 201, bearer.text

    exc = client.post("/api/v1/exceptions", json=_exception_payload(), headers={"X-API-Token": TOKEN})
    assert exc.status_code == 201, exc.text
    eid = exc.json()["id"]
    assert client.patch(f"/api/v1/exceptions/{eid}", json={"reason": "Обновлённая причина"}).status_code == 401
    assert client.delete(f"/api/v1/exceptions/{eid}").status_code == 401
    assert (
        client.patch(
            f"/api/v1/exceptions/{eid}", json={"reason": "Обновлённая причина"}, headers={"X-API-Token": TOKEN}
        ).status_code
        == 200
    )
    assert client.delete(f"/api/v1/exceptions/{eid}", headers={"X-API-Token": TOKEN}).status_code == 200

    # Чтение остаётся доступным без токена
    assert client.get("/api/v1/dashboard/stats").status_code == 200
    assert client.get("/api/v1/exceptions").status_code == 200


def test_production_without_token_refuses_writes(client: TestClient, monkeypatch, fixture_root: Path):
    monkeypatch.setattr(settings, "isp_api_token", "")
    monkeypatch.setattr(settings, "app_env", "production")

    assert client.post("/api/v1/scans/ingest", json=_ingest_payload(fixture_root)).status_code == 503
    assert client.post("/api/v1/scans/run", json={"root": str(fixture_root / "hardened")}).status_code == 503
    assert client.post("/api/v1/exceptions", json=_exception_payload()).status_code == 503
    assert client.patch("/api/v1/exceptions/1", json={"reason": "Обновлённая причина"}).status_code == 503
    assert client.delete("/api/v1/exceptions/1").status_code == 503
    assert client.get("/health").status_code == 200


def test_development_without_token_allows_writes(client: TestClient, monkeypatch, fixture_root: Path):
    monkeypatch.setattr(settings, "isp_api_token", "")
    monkeypatch.setattr(settings, "app_env", "development")
    r = client.post("/api/v1/scans/ingest", json=_ingest_payload(fixture_root))
    assert r.status_code == 201, r.text
