"""Выделенный токен Prometheus (ISP_METRICS_TOKEN): только право metrics:read."""

from __future__ import annotations

from fastapi.testclient import TestClient

from isp_platform.config import settings

METRICS_TOKEN = "metrics-only-token-0123456789"
BOOTSTRAP_TOKEN = "bootstrap-token-987654321"


def _production(monkeypatch, metrics_token: str = METRICS_TOKEN) -> None:
    monkeypatch.setattr(settings, "app_env", "production")
    monkeypatch.setattr(settings, "isp_api_token", BOOTSTRAP_TOKEN)
    monkeypatch.setattr(settings, "isp_metrics_token", metrics_token)


def test_metrics_token_reads_metrics_in_production(client: TestClient, monkeypatch):
    _production(monkeypatch)
    assert client.get("/metrics").status_code == 401
    assert client.get("/metrics", headers={"Authorization": "Bearer wrong-token"}).status_code == 401

    resp = client.get("/metrics", headers={"Authorization": f"Bearer {METRICS_TOKEN}"})
    assert resp.status_code == 200
    assert "isp_" in resp.text
    assert client.get("/metrics", headers={"X-API-Token": METRICS_TOKEN}).status_code == 200
    # Bootstrap-токен по-прежнему работает
    assert client.get("/metrics", headers={"Authorization": f"Bearer {BOOTSTRAP_TOKEN}"}).status_code == 200


def test_metrics_token_has_no_other_permissions(client: TestClient, monkeypatch):
    _production(monkeypatch)
    hdr = {"Authorization": f"Bearer {METRICS_TOKEN}"}
    for path in (
        "/api/v1/dashboard/stats",
        "/api/v1/servers",
        "/api/v1/findings",
        "/api/v1/audit-log",
        "/api/v1/admin/users",
        "/api/v1/scheduler/schedules",
        "/api/v1/integrations/channels",
        "/api/v1/exports/reports/executive?format=json",
    ):
        assert client.get(path, headers=hdr).status_code == 403, path
    assert client.post("/api/v1/findings/sla/check", headers=hdr).status_code == 403


def test_metrics_token_placeholder_or_bootstrap_value_is_rejected(client: TestClient, monkeypatch):
    _production(monkeypatch, metrics_token="CHANGE_ME_LONG_RANDOM_METRICS_TOKEN")
    assert client.get("/metrics", headers={"Authorization": "Bearer CHANGE_ME_LONG_RANDOM_METRICS_TOKEN"}).status_code == 401

    # Если ISP_METRICS_TOKEN совпадает с ISP_API_TOKEN, он не принимается как токен мониторинга,
    # а bootstrap-токен сохраняет свои права.
    _production(monkeypatch, metrics_token=BOOTSTRAP_TOKEN)
    assert client.get("/api/v1/servers", headers={"Authorization": f"Bearer {BOOTSTRAP_TOKEN}"}).status_code == 200

    _production(monkeypatch, metrics_token="")
    assert client.get("/metrics", headers={"Authorization": f"Bearer {METRICS_TOKEN}"}).status_code == 401
