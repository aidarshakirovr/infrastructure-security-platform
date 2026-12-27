"""Раздел 09: ответственный за сервер виден на панели только тем, кому это разрешено."""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi.testclient import TestClient

from isp_platform.config import settings


def _report(hostname: str) -> dict:
    return {
        "tool": "linux-audit",
        "version": "1.0.0",
        "hostname": hostname,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "root": "/",
        "score": 0,
        "counts": {"PASS": 0, "FAIL": 1, "WARN": 0, "SKIP": 0, "total": 1},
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
                "status": "FAIL",
                "found": "PermitRootLogin yes",
                "remediation": "Set PermitRootLogin no",
                "rationale": "Prevent direct root SSH",
                "mitre": ["T1021.004"],
                "mitre_names": ["SSH"],
            }
        ],
    }


def _login(client: TestClient, username: str, password: str) -> None:
    client.cookies.clear()
    client.headers.pop("X-CSRF-Token", None)
    r = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    client.headers["X-CSRF-Token"] = r.json()["csrf_token"]


def test_server_owners_visible_by_role_without_leaking_identities(client: TestClient, monkeypatch):
    ids = {}
    for host in ("own-a.prod", "own-b.prod"):
        r = client.post("/api/v1/scans/ingest", json={"report": _report(host)})
        assert r.status_code == 201, r.text
        ids[host] = r.json()["server_id"]

    users = [
        ("adm", "administrator", "AdminPassword123!", []),
        ("own1", "infrastructure_owner", "OwnerPassword123!", [ids["own-a.prod"]]),
        ("own2", "infrastructure_owner", "OwnerPassword123!", [ids["own-a.prod"], ids["own-b.prod"]]),
        ("viewer", "read_only", "ViewerPassword123!", []),
    ]
    for username, role, password, assigned in users:
        r = client.post(
            "/api/v1/admin/users",
            json={
                "username": username,
                "role": role,
                "password": password,
                "display_name": f"User {username}",
                "assigned_server_ids": assigned,
            },
        )
        assert r.status_code == 201, r.text

    def owners_by_host() -> dict[str, list[str] | None]:
        servers = client.get("/api/v1/servers")
        assert servers.status_code == 200, servers.text
        stats = client.get("/api/v1/dashboard/stats")
        assert stats.status_code == 200, stats.text
        summary = {s["hostname"]: s["owners"] for s in servers.json()}
        problem = {p["hostname"]: p["server_owners"] for p in stats.json()["problem_servers"]}
        assert summary == problem
        return summary

    # Локальный демо-режим (администратор): видны все закреплённые ответственные.
    assert owners_by_host() == {"own-a.prod": ["User own1", "User own2"], "own-b.prod": ["User own2"]}

    _login(client, "own1", "OwnerPassword123!")
    assert owners_by_host() == {"own-a.prod": ["User own1"]}

    _login(client, "viewer", "ViewerPassword123!")
    assert set(owners_by_host().values()) == {None}

    # Анонимное чтение при заданном токене не раскрывает ответственных.
    client.cookies.clear()
    client.headers.pop("X-CSRF-Token", None)
    monkeypatch.setattr(settings, "isp_api_token", "bootstrap-token-for-test")
    assert set(owners_by_host().values()) == {None}
