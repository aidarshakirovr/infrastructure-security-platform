"""Тесты RBAC, Keycloak OIDC, сервисных учёток и сценариев прав из раздела 15."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from linux_audit.engine import run_scan
from linux_audit.host import Host

from isp_platform import auth as auth_mod
from isp_platform.config import settings
from isp_platform.routers import auth as auth_router_mod


def _make_report(hostname: str, status_val: str = "FAIL") -> dict:
    return {
        "tool": "linux-audit",
        "version": "1.0.0",
        "hostname": hostname,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "root": "/",
        "score": 0 if status_val == "FAIL" else 100,
        "counts": {"PASS": 1 if status_val == "PASS" else 0, "FAIL": 1 if status_val == "FAIL" else 0, "WARN": 0, "SKIP": 0, "total": 1},
        "weights": {"achieved": 0, "possible": 10},
        "privileged": True,
        "notes": [],
        "results": [
            {
                "id": "SSH-01",
                "title": "Disable SSH root login",
                "category": "ssh",
                "cis": "5.2.8",
                "cis_title": "Ensure SSH root login is disabled",
                "severity": "critical",
                "status": status_val,
                "found": "PermitRootLogin yes" if status_val == "FAIL" else "PermitRootLogin no",
                "remediation": "Set PermitRootLogin no",
                "rationale": "Prevent direct root SSH",
                "mitre": ["T1021.004"],
                "mitre_names": ["SSH"],
            }
        ],
    }


def _bootstrap_admin_and_servers(client: TestClient) -> tuple[int, int]:
    """Создаёт 2 сервера и учётку администратора в локальном режиме."""
    r1 = client.post("/api/v1/scans/ingest", json={"report": _make_report("srv-alpha.prod", "FAIL")})
    r2 = client.post("/api/v1/scans/ingest", json={"report": _make_report("srv-beta.prod", "FAIL")})
    assert r1.status_code == 201 and r2.status_code == 201
    srv1_id = r1.json()["server_id"]
    srv2_id = r2.json()["server_id"]

    u_admin = client.post(
        "/api/v1/admin/users",
        json={"username": "adm", "role": "administrator", "password": "AdminPassword123!"},
    )
    assert u_admin.status_code == 201, u_admin.text
    return srv1_id, srv2_id


def _login(client: TestClient, username: str, password: str) -> str:
    client.cookies.clear()
    client.headers.pop("X-CSRF-Token", None)
    r = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    csrf = r.json().get("csrf_token") or ""
    assert csrf
    client.headers["X-CSRF-Token"] = csrf
    return csrf


def test_rbac_matrix_all_five_roles_and_server_scoping(client: TestClient, monkeypatch):
    srv1_id, srv2_id = _bootstrap_admin_and_servers(client)
    monkeypatch.setattr(settings, "auth_required", True)

    # Анонимный доступ запрещён при auth_required=True
    assert client.get("/api/v1/dashboard/stats").status_code == 401
    assert client.get("/api/v1/servers").status_code == 401

    _login(client, "adm", "AdminPassword123!")
    # Создаём пользователей остальных 4 ролей
    for uname, role, sids in (
        ("ana", "security_analyst", []),
        ("aud", "security_auditor", []),
        ("ro", "read_only", []),
        ("own", "infrastructure_owner", [srv1_id]),
    ):
        cr = client.post(
            "/api/v1/admin/users",
            json={"username": uname, "role": role, "password": "UserPassword123!", "assigned_server_ids": sids},
        )
        assert cr.status_code == 201, cr.text

    # 1. Read Only: видит данные, НЕ может менять, НЕ может экспортировать, НЕ видит журнал действий
    _login(client, "ro", "UserPassword123!")
    assert client.get("/api/v1/servers").status_code == 200
    assert client.get("/api/v1/findings").status_code == 200
    assert client.get("/api/v1/exports/findings?format=csv").status_code == 403
    assert client.get("/api/v1/exports/servers?format=json").status_code == 403
    assert client.get("/api/v1/audit-log").status_code == 403
    assert (
        client.post(
            "/api/v1/exceptions",
            json={
                "server_id": srv1_id,
                "check_id": "SSH-01",
                "reason": "Попытка Read Only",
                "expires_at": (datetime.now(timezone.utc) + timedelta(days=5)).isoformat(),
            },
        ).status_code
        == 403
    )
    assert client.post("/api/v1/scans/ingest", json={"report": _make_report("srv-alpha.prod")}).status_code == 403

    # 2. Security Auditor: читает историю, журнал действий и экспортирует отчёты, но НЕ может менять состояние
    _login(client, "aud", "UserPassword123!")
    assert client.get("/api/v1/audit-log").status_code == 200
    exp_csv = client.get("/api/v1/exports/findings?format=csv")
    assert exp_csv.status_code == 200
    assert "srv-alpha.prod" in exp_csv.text and "srv-beta.prod" in exp_csv.text
    assert client.post("/api/v1/scans/ingest", json={"report": _make_report("srv-alpha.prod")}).status_code == 403
    assert client.get("/api/v1/admin/users").status_code == 403

    # 3. Infrastructure Owner: работает ТОЛЬКО со своим сервером (srv1_id); чужой (srv2_id) закрыт и не раскрывается
    _login(client, "own", "UserPassword123!")
    own_servers = client.get("/api/v1/servers").json()
    assert [s["id"] for s in own_servers] == [srv1_id]
    own_stats = client.get("/api/v1/dashboard/stats").json()
    assert own_stats["servers_count"] == 1
    assert client.get(f"/api/v1/servers/{srv1_id}/history").status_code == 200
    # Прямой доступ к чужому серверу -> 403 без раскрытия имени/данных
    foreign_hist = client.get(f"/api/v1/servers/{srv2_id}/history")
    assert foreign_hist.status_code == 403
    assert "srv-beta.prod" not in foreign_hist.text
    assert client.get(f"/api/v1/findings?server_id={srv2_id}").status_code == 403
    assert client.get(f"/api/v1/drift?server_id={srv2_id}").status_code == 403
    assert client.get(f"/api/v1/exports/findings?format=json&server_id={srv2_id}").status_code == 403

    # Поиск и экспорт для владельца возвращают только его сервер
    own_findings = client.get("/api/v1/findings").json()
    assert own_findings and all(f["server_id"] == srv1_id for f in own_findings)
    own_export = client.get("/api/v1/exports/servers?format=json").json()
    assert [s["id"] for s in own_export] == [srv1_id]

    # Заявка на исключение: для своего сервера 201 (pending), для чужого 403
    ok_exc = client.post(
        "/api/v1/exceptions",
        json={
            "server_id": srv1_id,
            "check_id": "SSH-01",
            "reason": "Согласование на период обновления",
            "approver_username": "ana",
            "expires_at": (datetime.now(timezone.utc) + timedelta(days=7)).isoformat(),
        },
    )
    assert ok_exc.status_code == 201
    assert ok_exc.json()["effective_state"] == "pending"
    assert (
        client.post(
            "/api/v1/exceptions",
            json={
                "server_id": srv2_id,
                "check_id": "SSH-01",
                "reason": "Попытка на чужой сервер",
                "expires_at": (datetime.now(timezone.utc) + timedelta(days=7)).isoformat(),
            },
        ).status_code
        == 403
    )
    # Владелец не может сам согласовывать исключения и не видит аудит-лог
    assert client.post(f"/api/v1/exceptions/{ok_exc.json()['id']}/approve", json={"reason": "ok"}).status_code == 403
    assert client.get("/api/v1/audit-log").status_code == 403

    # 4. Security Analyst: согласовывает заявку, разбирает нарушения, но не управляет пользователями/SLA-политикой
    _login(client, "ana", "UserPassword123!")
    assert client.post(f"/api/v1/exceptions/{ok_exc.json()['id']}/approve", json={"reason": "Одобрено"}).status_code == 200
    assert client.get("/api/v1/admin/users").status_code == 403
    assert (
        client.put(
            "/api/v1/policies/sla",
            json={
                "critical_hours": 12,
                "high_hours": 72,
                "medium_hours": 360,
                "low_hours": 1000,
                "escalation_manager": "lead@example.local",
                "exception_reminder_hours": 48,
            },
        ).status_code
        == 403
    )


def test_reversible_role_changes_logout_and_session_revocation(client: TestClient, monkeypatch):
    srv1_id, _ = _bootstrap_admin_and_servers(client)
    monkeypatch.setattr(settings, "auth_required", True)

    _login(client, "adm", "AdminPassword123!")
    u = client.post(
        "/api/v1/admin/users",
        json={"username": "bob", "role": "read_only", "password": "BobPassword123!"},
    ).json()

    # Логин под bob (read_only): экспорт запрещён
    bob_csrf = _login(client, "bob", "BobPassword123!")
    bob_cookie = client.cookies.get(settings.session_cookie_name)
    assert bob_cookie
    assert client.get("/api/v1/exports/servers?format=json").status_code == 403

    # Администратор повышает bob -> security_analyst (обратимое изменение роли)
    _login(client, "adm", "AdminPassword123!")
    up = client.patch(f"/api/v1/admin/users/{u['id']}", json={"role": "security_analyst"})
    assert up.status_code == 200 and up.json()["role"] == "security_analyst"

    # Старая сессия bob сразу получает новые права
    client.cookies.clear()
    client.cookies.set(settings.session_cookie_name, bob_cookie)
    assert client.get("/api/v1/exports/servers?format=json").status_code == 200

    # Администратор возвращает bob -> read_only
    _login(client, "adm", "AdminPassword123!")
    down = client.patch(f"/api/v1/admin/users/{u['id']}", json={"role": "read_only"})
    assert down.status_code == 200 and down.json()["role"] == "read_only"

    # Права bob немедленно отозваны обратно
    client.cookies.clear()
    client.cookies.set(settings.session_cookie_name, bob_cookie)
    client.cookies.set(settings.csrf_cookie_name, bob_csrf)
    client.headers["X-CSRF-Token"] = bob_csrf
    assert client.get("/api/v1/exports/servers?format=json").status_code == 403

    # Выход из системы (logout) делает токен сессии недействительным
    out = client.post("/api/v1/auth/logout")
    assert out.status_code == 200
    client.cookies.clear()
    client.cookies.set(settings.session_cookie_name, bob_cookie)
    assert client.get("/api/v1/servers").status_code == 401

    # Повторный вход и отзыв сессий администратором
    _login(client, "bob", "BobPassword123!")
    bob_cookie_2 = client.cookies.get(settings.session_cookie_name)
    assert bob_cookie_2
    _login(client, "adm", "AdminPassword123!")
    rev = client.post(f"/api/v1/admin/users/{u['id']}/revoke-sessions")
    assert rev.status_code == 200 and rev.json()["revoked_sessions"] >= 1
    client.cookies.clear()
    client.cookies.set(settings.session_cookie_name, bob_cookie_2)
    assert client.get("/api/v1/servers").status_code == 401


def test_service_accounts_least_privilege_and_revocation(client: TestClient, monkeypatch, fixture_root: Path):
    _bootstrap_admin_and_servers(client)
    monkeypatch.setattr(settings, "auth_required", True)
    _login(client, "adm", "AdminPassword123!")

    sa_resp = client.post(
        "/api/v1/admin/service-accounts",
        json={
            "name": "ansible-ingest-only",
            "description": "Только отправка отчётов Ansible",
            "scopes": ["scans:ingest"],
        },
    )
    assert sa_resp.status_code == 201, sa_resp.text
    sa_data = sa_resp.json()
    sa_token = sa_data["token"]
    assert sa_token.startswith("isp_sa_")

    # Сбрасываем cookie, работаем только по токену сервисной учётки
    client.cookies.clear()
    report = run_scan(Host(root=str(fixture_root / "hardened"))).to_dict()
    assert (
        client.post(
            "/api/v1/scans/ingest",
            json={"report": report, "server": {"hostname": "sa-node-01"}},
            headers={"X-API-Token": sa_token},
        ).status_code
        == 201
    )
    # Всё остальное запрещено (403)
    assert client.get("/api/v1/findings", headers={"X-API-Token": sa_token}).status_code == 403
    assert client.get("/api/v1/audit-log", headers={"X-API-Token": sa_token}).status_code == 403
    assert client.get("/api/v1/admin/users", headers={"X-API-Token": sa_token}).status_code == 403

    # Отзыв сервисной учётки -> 401
    _login(client, "adm", "AdminPassword123!")
    assert client.post(f"/api/v1/admin/service-accounts/{sa_data['id']}/revoke").status_code == 200
    client.cookies.clear()
    assert (
        client.post(
            "/api/v1/scans/ingest",
            json={"report": report, "server": {"hostname": "sa-node-02"}},
            headers={"X-API-Token": sa_token},
        ).status_code
        == 401
    )


def test_oidc_keycloak_callback_and_bearer_jwt_verification(client: TestClient, monkeypatch):
    # Генерируем временную RSA-пару для имитации Keycloak JWKS
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_jwk = jwt.algorithms.RSAAlgorithm.to_jwk(private_key.public_key(), as_dict=True)
    public_jwk["kid"] = "test-kc-key-1"

    issuer = "http://keycloak.test/realms/isp"
    monkeypatch.setattr(settings, "oidc_enabled", True)
    monkeypatch.setattr(settings, "oidc_issuer_url", issuer)
    monkeypatch.setattr(settings, "oidc_internal_issuer_url", issuer)
    monkeypatch.setattr(settings, "oidc_client_id", "isp-platform")

    # Анонимное чтение при включённом OIDC требует аутентификации (401)
    assert client.get("/api/v1/servers").status_code == 401

    # Подменяем сетевые вызовы discovery/JWKS/token
    monkeypatch.setattr(auth_mod, "_fetch_oidc_discovery", lambda: {"jwks_uri": f"{issuer}/certs"})
    monkeypatch.setattr(auth_mod, "_fetch_jwks", lambda _uri: {"keys": [public_jwk]})

    # 1. Редирект на Keycloak OIDC login
    login_r = client.get("/api/v1/auth/oidc/login", follow_redirects=False)
    assert login_r.status_code == 302
    loc = login_r.headers["location"]
    assert issuer in loc and "state=" in loc and "nonce=" in loc

    from urllib.parse import parse_qs, urlparse

    qs = parse_qs(urlparse(loc).query)
    state = qs["state"][0]
    nonce = qs["nonce"][0]

    now = datetime.now(timezone.utc)
    id_token = jwt.encode(
        {
            "iss": issuer,
            "aud": "isp-platform",
            "sub": "kc-sub-analyst-1",
            "preferred_username": "kc_analyst",
            "email": "kc_analyst@example.local",
            "name": "Keycloak Analyst",
            "nonce": nonce,
            "realm_access": {"roles": ["security_analyst"]},
            "iat": int(now.timestamp()),
            "exp": int((now + timedelta(minutes=15)).timestamp()),
        },
        private_key,
        algorithm="RS256",
        headers={"kid": "test-kc-key-1"},
    )
    monkeypatch.setattr(auth_router_mod, "exchange_oidc_code", lambda _code: {"id_token": id_token, "access_token": id_token})

    # 2. Callback проверяет подпись JWKS, nonce, маппит роль и ставит HttpOnly-сессию
    cb = client.get(f"/api/v1/auth/oidc/callback?code=fake-code&state={state}", follow_redirects=False)
    assert cb.status_code == 302
    me = client.get("/api/v1/auth/me").json()
    assert me["authenticated"] is True
    assert me["username"] == "kc_analyst"
    assert me["role"] == "security_analyst"
    assert client.get("/api/v1/servers").status_code == 200

    # 3. Прямой Bearer JWT тоже работает
    client.cookies.clear()
    me_jwt = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {id_token}"}).json()
    assert me_jwt["authenticated"] is True and me_jwt["role"] == "security_analyst"
