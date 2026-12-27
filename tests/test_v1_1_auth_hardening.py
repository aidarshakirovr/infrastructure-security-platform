"""Тесты усиления аутентификации и RBAC (v1.1 hardening + права v1.2)."""

from __future__ import annotations

import json
import time
from pathlib import Path

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from linux_audit.engine import run_scan
from linux_audit.host import Host

from isp_platform.auth import (
    ROLE_ADMINISTRATOR,
    ROLE_INFRASTRUCTURE_OWNER,
    ROLE_READ_ONLY,
    ROLE_SECURITY_ANALYST,
    ROLE_SECURITY_AUDITOR,
    hash_password,
    verify_oidc_jwt,
)
from isp_platform.config import settings
from isp_platform.database import get_db


def _get_test_db(client: TestClient):
    gen = client.app.dependency_overrides[get_db]()
    return next(gen)
from isp_platform.models import User, UserServerAssignment


def _ingest_payload(fixture_root: Path, hostname: str = "hardening-srv-01", hardened: bool = False):
    sub = "hardened" if hardened else "vulnerable"
    report = run_scan(Host(root=str(fixture_root / sub))).to_dict()
    return {"report": report, "server": {"hostname": hostname, "environment": "production"}}


def _create_user(db, username: str, role: str, password: str = "S3cur3-P@ss-2026!") -> User:
    u = User(
        username=username,
        email=f"{username}@example.local",
        display_name=username,
        password_hash=hash_password(password),
        role=role,
        is_active=True,
    )
    db.add(u)
    db.commit()
    db.refresh(u)
    return u


def _login_session(client: TestClient, username: str, password: str = "S3cur3-P@ss-2026!") -> tuple[str, str]:
    r = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    csrf = r.cookies.get(settings.csrf_cookie_name) or r.json().get("csrf_token") or ""
    assert csrf
    return r.cookies.get(settings.session_cookie_name, ""), csrf


def test_production_enforces_read_and_write_auth(client: TestClient, monkeypatch, fixture_root: Path):
    monkeypatch.setattr(settings, "app_env", "production")
    monkeypatch.setattr(settings, "isp_api_token", "prod-token-987654321")

    # Чтение и запись без учётных данных возвращают 401
    for path in (
        "/api/v1/dashboard/stats",
        "/api/v1/servers",
        "/api/v1/findings",
        "/api/v1/scheduler/schedules",
        "/api/v1/integrations/channels",
        "/api/v1/exports/reports/executive?format=json",
        "/metrics",
    ):
        assert client.get(path).status_code == 401, path

    assert client.post("/api/v1/scans/ingest", json=_ingest_payload(fixture_root)).status_code == 401
    assert client.get("/health").status_code == 200

    # С токеном всё доступно
    hdr = {"X-API-Token": "prod-token-987654321"}
    assert client.get("/api/v1/dashboard/stats", headers=hdr).status_code == 200
    assert client.get("/metrics", headers=hdr).status_code == 200


def test_session_cookie_flags_and_csrf_protection(client: TestClient, monkeypatch, fixture_root: Path):
    db = _get_test_db(client)
    try:
        _create_user(db, "admin_csrf", ROLE_ADMINISTRATOR)
    finally:
        db.close()

    monkeypatch.setattr(settings, "app_env", "production")
    monkeypatch.setattr(settings, "auth_required", True)

    resp = client.post(
        "/api/v1/auth/login",
        json={"username": "admin_csrf", "password": "S3cur3-P@ss-2026!"},
        headers={"X-Forwarded-Proto": "https"},
    )
    assert resp.status_code == 200, resp.text
    set_cookies = resp.headers.get_list("set-cookie")
    session_cookie_hdr = next(c for c in set_cookies if c.startswith(f"{settings.session_cookie_name}="))
    csrf_cookie_hdr = next(c for c in set_cookies if c.startswith(f"{settings.csrf_cookie_name}="))

    assert "httponly" in session_cookie_hdr.lower()
    assert "secure" in session_cookie_hdr.lower()
    assert "samesite=lax" in session_cookie_hdr.lower()
    assert "httponly" not in csrf_cookie_hdr.lower()
    assert "secure" in csrf_cookie_hdr.lower()

    session_cookie = resp.cookies.get(settings.session_cookie_name)
    csrf_token = resp.cookies.get(settings.csrf_cookie_name)
    assert session_cookie and csrf_token
    client.cookies.set(settings.session_cookie_name, session_cookie)
    client.cookies.set(settings.csrf_cookie_name, csrf_token)

    # Запись без X-CSRF-Token блокируется 403
    no_csrf = client.post("/api/v1/scans/ingest", json=_ingest_payload(fixture_root, "csrf-host"))
    assert no_csrf.status_code == 403

    # Запись с неверным X-CSRF-Token блокируется 403
    bad_csrf = client.post(
        "/api/v1/scans/ingest",
        json=_ingest_payload(fixture_root, "csrf-host"),
        headers={"X-CSRF-Token": "wrong-token"},
    )
    assert bad_csrf.status_code == 403

    # Запись с чужим Origin блокируется 403
    bad_origin = client.post(
        "/api/v1/scans/ingest",
        json=_ingest_payload(fixture_root, "csrf-host"),
        headers={"X-CSRF-Token": csrf_token, "Origin": "https://evil.example"},
    )
    assert bad_origin.status_code == 403

    # Запись с верным X-CSRF-Token проходит
    ok = client.post(
        "/api/v1/scans/ingest",
        json=_ingest_payload(fixture_root, "csrf-host"),
        headers={"X-CSRF-Token": csrf_token},
    )
    assert ok.status_code == 201, ok.text


def test_oidc_jwt_strict_validation_alg_iss_aud_exp(monkeypatch):
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(private_key.public_key()))
    public_jwk["kid"] = "test-kid-1"
    public_jwk["alg"] = "RS256"

    monkeypatch.setattr(settings, "oidc_enabled", True)
    monkeypatch.setattr(settings, "oidc_issuer_url", "https://kc.example.local/realms/isp")
    monkeypatch.setattr(settings, "oidc_internal_issuer_url", "")
    monkeypatch.setattr(settings, "oidc_client_id", "isp-platform")
    monkeypatch.setattr("isp_platform.auth._fetch_oidc_discovery", lambda: {"jwks_uri": "https://kc.example.local/jwks"})
    monkeypatch.setattr("isp_platform.auth._fetch_jwks", lambda _uri: {"keys": [public_jwk]})

    now = int(time.time())
    base_claims = {
        "sub": "user-123",
        "preferred_username": "kc_analyst",
        "iss": "https://kc.example.local/realms/isp",
        "aud": "isp-platform",
        "exp": now + 300,
        "nonce": "nonce-abc",
    }

    # Валидный RS256 токен проходит
    valid_token = jwt.encode(base_claims, private_key, algorithm="RS256", headers={"kid": "test-kid-1"})
    verified = verify_oidc_jwt(valid_token, expected_nonce="nonce-abc", verify_aud=True)
    assert verified["sub"] == "user-123"

    # alg=none отклонён
    none_token = jwt.encode(base_claims, None, algorithm="none")
    with pytest.raises(ValueError, match="алгоритм"):
        verify_oidc_jwt(none_token)

    # alg=HS256 отклонён
    hs_token = jwt.encode(base_claims, "shared-secret-key-at-least-32-bytes!", algorithm="HS256")
    with pytest.raises(ValueError, match="алгоритм"):
        verify_oidc_jwt(hs_token)

    # Неверный iss отклонён
    bad_iss = jwt.encode({**base_claims, "iss": "https://evil.example/realms/isp"}, private_key, algorithm="RS256", headers={"kid": "test-kid-1"})
    with pytest.raises(ValueError, match="issuer"):
        verify_oidc_jwt(bad_iss)

    # Неверный aud отклонён
    bad_aud = jwt.encode({**base_claims, "aud": "other-client"}, private_key, algorithm="RS256", headers={"kid": "test-kid-1"})
    with pytest.raises(jwt.InvalidAudienceError):
        verify_oidc_jwt(bad_aud)

    # Истёкший exp отклонён
    expired = jwt.encode({**base_claims, "exp": now - 60}, private_key, algorithm="RS256", headers={"kid": "test-kid-1"})
    with pytest.raises(jwt.ExpiredSignatureError):
        verify_oidc_jwt(expired)


def test_service_account_scope_bypass_closed_on_ingest_and_run(client: TestClient, fixture_root: Path):
    # Создаём два сервера
    r1 = client.post("/api/v1/scans/ingest", json=_ingest_payload(fixture_root, "sa-allowed-01", hardened=True))
    r2 = client.post("/api/v1/scans/ingest", json=_ingest_payload(fixture_root, "sa-forbidden-02", hardened=True))
    assert r1.status_code == 201 and r2.status_code == 201
    allowed_id = r1.json()["server_id"]

    # Создаём SA, ограниченный только сервером sa-allowed-01
    sa_resp = client.post(
        "/api/v1/admin/service-accounts",
        json={
            "name": "ci-scoped-agent",
            "scopes": ["scans:ingest", "scans:run", "servers:read", "schedules:manage"],
            "allowed_server_ids": [allowed_id],
        },
    )
    assert sa_resp.status_code == 201, sa_resp.text
    sa_token = sa_resp.json()["token"]
    sa_hdr = {"Authorization": f"Bearer {sa_token}"}

    # 1. Чужой сервер на /ingest -> 403
    assert client.post("/api/v1/scans/ingest", json=_ingest_payload(fixture_root, "sa-forbidden-02", hardened=True), headers=sa_hdr).status_code == 403
    # 2. Неизвестный новый сервер на /ingest -> 403
    assert client.post("/api/v1/scans/ingest", json=_ingest_payload(fixture_root, "brand-new-host", hardened=True), headers=sa_hdr).status_code == 403
    # 3. Пустой hostname на /ingest -> 403
    empty_payload = _ingest_payload(fixture_root, "", hardened=True)
    empty_payload["report"]["hostname"] = ""
    assert client.post("/api/v1/scans/ingest", json=empty_payload, headers=sa_hdr).status_code == 403
    # 4. Чужой/новый сервер на /run -> 403
    assert client.post(
        "/api/v1/scans/run",
        json={"root": str(fixture_root / "hardened"), "hostname_override": "sa-forbidden-02"},
        headers=sa_hdr,
    ).status_code == 403
    # 5. Глобальный tick воркера без server_id -> 403
    assert client.post("/api/v1/scheduler/worker/tick", headers=sa_hdr).status_code == 403

    # 6. Разрешённый сервер на /ingest и /run -> 201
    ok_ingest = client.post(
        "/api/v1/scans/ingest",
        json=_ingest_payload(fixture_root, "sa-allowed-01", hardened=True),
        headers=sa_hdr,
    )
    assert ok_ingest.status_code == 201, ok_ingest.text


def test_five_roles_v1_2_rbac_matrix(client: TestClient, monkeypatch, fixture_root: Path):
    # Подготовка двух серверов в development
    s1 = client.post("/api/v1/scans/ingest", json=_ingest_payload(fixture_root, "role-srv-1")).json()["server_id"]
    s2 = client.post("/api/v1/scans/ingest", json=_ingest_payload(fixture_root, "role-srv-2")).json()["server_id"]

    db = _get_test_db(client)
    try:
        _create_user(db, "u_admin", ROLE_ADMINISTRATOR)
        _create_user(db, "u_analyst", ROLE_SECURITY_ANALYST)
        _create_user(db, "u_auditor", ROLE_SECURITY_AUDITOR)
        _create_user(db, "u_ro", ROLE_READ_ONLY)
        owner = _create_user(db, "u_owner", ROLE_INFRASTRUCTURE_OWNER)
        db.add(UserServerAssignment(user_id=owner.id, server_id=s1))
        db.commit()
    finally:
        db.close()

    monkeypatch.setattr(settings, "auth_required", True)

    def check_role(username: str, expected: dict[str, int]):
        client.cookies.clear()
        _, csrf = _login_session(client, username)
        h = {"X-CSRF-Token": csrf}

        assert client.get("/api/v1/scheduler/schedules").status_code == expected["sched_read"]
        assert client.post(
            "/api/v1/scheduler/schedules",
            json={"name": f"sched-{username}", "target_type": "sla_check", "interval_minutes": 60, "timezone": "Europe/Moscow"},
            headers=h,
        ).status_code == expected["sched_manage"]
        assert client.get("/api/v1/integrations/channels").status_code == expected["integ_read"]
        assert client.post(
            "/api/v1/integrations/dispatch-test",
            json={"event_type": "critical_finding", "severity": "critical", "summary": "test"},
            headers=h,
        ).status_code == expected["integ_manage"]
        assert client.get("/metrics").status_code == expected["metrics_read"]
        assert client.get("/api/v1/exports/reports/executive?format=json").status_code == expected["export_read"]

    check_role("u_admin", {"sched_read": 200, "sched_manage": 201, "integ_read": 200, "integ_manage": 200, "metrics_read": 200, "export_read": 200})
    check_role("u_analyst", {"sched_read": 200, "sched_manage": 201, "integ_read": 200, "integ_manage": 403, "metrics_read": 200, "export_read": 200})
    check_role("u_auditor", {"sched_read": 200, "sched_manage": 403, "integ_read": 200, "integ_manage": 403, "metrics_read": 200, "export_read": 200})
    check_role("u_ro", {"sched_read": 200, "sched_manage": 403, "integ_read": 403, "integ_manage": 403, "metrics_read": 403, "export_read": 403})
    check_role("u_owner", {"sched_read": 200, "sched_manage": 403, "integ_read": 403, "integ_manage": 403, "metrics_read": 403, "export_read": 200})

    # Owner видит только свой сервер s1 в отчёте и получает 403 на чужой s2
    exec_owner = client.get("/api/v1/exports/reports/executive?format=json")
    assert exec_owner.status_code == 200
    assert exec_owner.json()["summary"]["servers_count"] == 1
    assert client.get(f"/api/v1/exports/reports/technical?format=json&server_id={s2}").status_code == 403


def test_seed_demo_refused_in_production(monkeypatch):
    import scripts.seed_demo as seed_mod

    monkeypatch.setattr(settings, "app_env", "production")
    with pytest.raises(RuntimeError, match="production"):
        seed_mod.seed()
