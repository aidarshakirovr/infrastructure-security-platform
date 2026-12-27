"""Тесты журнала действий (раздел 06), жизненного цикла нарушений и SLA (раздел 07), согласования исключений (раздел 08)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

from isp_platform.config import settings


def _make_report(hostname: str, status_val: str = "FAIL", severity: str = "critical") -> dict:
    return {
        "tool": "linux-audit",
        "version": "1.0.0",
        "hostname": hostname,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "root": "/",
        "score": 0 if status_val == "FAIL" else (50 if status_val == "WARN" else 100),
        "counts": {
            "PASS": 1 if status_val == "PASS" else 0,
            "FAIL": 1 if status_val == "FAIL" else 0,
            "WARN": 1 if status_val == "WARN" else 0,
            "SKIP": 0,
            "total": 1,
        },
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
                "severity": severity,
                "status": status_val,
                "found": f"state={status_val}",
                "remediation": "Set PermitRootLogin no",
                "rationale": "Prevent direct root SSH",
                "mitre": ["T1021.004"],
                "mitre_names": ["SSH"],
            }
        ],
    }


def test_finding_lifecycle_sla_overdue_and_notifications(client: TestClient):
    t1 = (datetime.now(timezone.utc) - timedelta(hours=48)).isoformat()
    t2 = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat()
    t3 = (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat()
    t4 = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()

    # 1. Настраиваемая политика SLA (по умолчанию Critical=24h, High=168h, Medium=720h, Low=2160h)
    pol = client.get("/api/v1/policies/sla").json()
    assert (pol["critical_hours"], pol["high_hours"], pol["medium_hours"], pol["low_hours"]) == (24, 168, 720, 2160)

    upd_pol = client.put(
        "/api/v1/policies/sla",
        json={
            "critical_hours": 12,
            "high_hours": 168,
            "medium_hours": 720,
            "low_hours": 2160,
            "escalation_manager": "ciso@example.local",
            "exception_reminder_hours": 48,
        },
    )
    assert upd_pol.status_code == 200 and upd_pol.json()["critical_hours"] == 12

    # 2. Первое обнаружение FAIL 48 часов назад -> статус Open и просрочен по SLA (12ч)
    r1 = client.post(
        "/api/v1/scans/ingest",
        json={"report": _make_report("sla-node-01", "FAIL", "critical"), "scanned_at": t1},
    )
    assert r1.status_code == 201
    cases = client.get("/api/v1/findings/cases").json()
    assert len(cases) == 1
    case = cases[0]
    assert case["task_status"] == "open"
    assert case["latest_check_status"] == "FAIL"
    assert case["is_overdue"] is True

    # Просроченные задачи и запись уведомлений владельцу + эскалация руководителю
    overdue = client.get("/api/v1/findings/overdue").json()
    assert len(overdue) == 1 and overdue[0]["id"] == case["id"]

    sla_check = client.post("/api/v1/findings/sla/check").json()
    assert sla_check["overdue_count"] == 1
    assert sla_check["owner_notifications"] == 1
    assert sla_check["escalations"] == 1

    notifs = client.get("/api/v1/notifications").json()
    types = {n["event_type"] for n in notifs}
    assert "sla_overdue_owner" in types and "sla_escalation_manager" in types
    assert any(n["recipient"] == "ciso@example.local" for n in notifs)

    # 3. Назначение исполнителя автоматически переводит Open -> In Progress с комментарием
    p1 = client.patch(
        f"/api/v1/findings/cases/{case['id']}",
        json={"assignee": "ivan.petrov", "comment": "Взял в работу"},
    )
    assert p1.status_code == 200
    assert p1.json()["task_status"] == "in_progress"
    assert p1.json()["assignee"] == "ivan.petrov"

    # 4. Нельзя закрыть (Resolved), пока результат проверки FAIL
    bad_res = client.patch(f"/api/v1/findings/cases/{case['id']}", json={"task_status": "resolved"})
    assert bad_res.status_code == 422

    # 5. Перевод в Pending Verification, затем FAIL -> WARN (не закрывает задачу!)
    assert (
        client.patch(
            f"/api/v1/findings/cases/{case['id']}",
            json={"task_status": "pending_verification", "comment": "Правлено в Ansible"},
        ).status_code
        == 200
    )
    assert (
        client.post(
            "/api/v1/scans/ingest",
            json={"report": _make_report("sla-node-01", "WARN", "critical"), "scanned_at": t2},
        ).status_code
        == 201
    )
    after_warn = client.get(f"/api/v1/findings/cases/{case['id']}").json()
    assert after_warn["latest_check_status"] == "WARN"
    assert after_warn["task_status"] == "pending_verification"
    assert client.patch(f"/api/v1/findings/cases/{case['id']}", json={"task_status": "resolved"}).status_code == 422

    # 6. Повторный скан с PASS автоматически закрывает задачу в Resolved
    assert (
        client.post(
            "/api/v1/scans/ingest",
            json={"report": _make_report("sla-node-01", "PASS", "critical"), "scanned_at": t3},
        ).status_code
        == 201
    )
    after_pass = client.get(f"/api/v1/findings/cases/{case['id']}").json()
    assert after_pass["task_status"] == "resolved"
    assert after_pass["resolved_at"] is not None

    # 7. Повторный FAIL переводит задачу в Reopened и сохраняет всю прежнюю историю
    assert (
        client.post(
            "/api/v1/scans/ingest",
            json={"report": _make_report("sla-node-01", "FAIL", "critical"), "scanned_at": t4},
        ).status_code
        == 201
    )
    after_reopen = client.get(f"/api/v1/findings/cases/{case['id']}").json()
    assert after_reopen["task_status"] == "reopened"
    assert after_reopen["reopened_count"] == 1
    assert len(after_reopen["history"]) >= 5

    # 8. False Positive требует причину и сохраняет автора
    assert client.patch(f"/api/v1/findings/cases/{case['id']}", json={"task_status": "false_positive"}).status_code == 422
    fp = client.patch(
        f"/api/v1/findings/cases/{case['id']}",
        json={"task_status": "false_positive", "reason": "Сервер в изолированной тестовой песочнице"},
    )
    assert fp.status_code == 200
    assert fp.json()["task_status"] == "false_positive"
    assert fp.json()["decision_author"]


def test_exception_approval_no_self_approval_expiry_and_audit_trail(client: TestClient, monkeypatch):
    # Подготавливаем сервер с FAIL и двух пользователей: analyst_a (автор) и analyst_b (согласующий) + auditor
    r = client.post("/api/v1/scans/ingest", json={"report": _make_report("exc-node-01", "FAIL", "critical")})
    assert r.status_code == 201
    srv_id = r.json()["server_id"]

    for uname, role in (("analyst_a", "security_analyst"), ("analyst_b", "security_analyst"), ("auditor_1", "security_auditor")):
        assert (
            client.post(
                "/api/v1/admin/users",
                json={"username": uname, "role": role, "password": "StrongPassword123!"},
            ).status_code
            == 201
        )

    monkeypatch.setattr(settings, "auth_required", True)

    # 1. analyst_a подаёт заявку на исключение (статус pending, НЕ скрывает FAIL)
    r_la = client.post("/api/v1/auth/login", json={"username": "analyst_a", "password": "StrongPassword123!"})
    assert r_la.status_code == 200
    client.headers["X-CSRF-Token"] = r_la.json()["csrf_token"]
    req_exc = client.post(
        "/api/v1/exceptions",
        headers={"X-Request-ID": "req-trace-exc-001"},
        json={
            "server_id": srv_id,
            "check_id": "SSH-01",
            "reason": "Ожидание окна обслуживания",
            "resource_owner": "team-payments",
            "approver_username": "analyst_b",
            "compensating_controls": "Доступ только с бастиона + MFA",
            "ticket_ref": "SEC-2026-999",
            "jira_url": "https://jira.example.local/browse/SEC-2026-999",
            "expires_at": (datetime.now(timezone.utc) + timedelta(hours=24)).isoformat(),
        },
    )
    assert req_exc.status_code == 201, req_exc.text
    exc = req_exc.json()
    assert exc["effective_state"] == "pending"
    assert exc["jira_url"] == "https://jira.example.local/browse/SEC-2026-999"

    # Самостоятельное согласование запрещено (403)
    self_app = client.post(f"/api/v1/exceptions/{exc['id']}/approve", json={"reason": "Сам себе одобрю"})
    assert self_app.status_code == 403

    # Пока заявка pending, нарушение остаётся открытым (raw_score=0, compliance_pct=0)
    st_pending = client.get("/api/v1/dashboard/stats").json()
    assert st_pending["raw_compliance_pct"] == 0
    assert st_pending["compliance_pct"] == 0
    assert st_pending["pending_exceptions"] == 1

    # 2. analyst_b согласовывает заявку -> две оценки расходятся: аудит=0%, политика=100%
    r_lb = client.post("/api/v1/auth/login", json={"username": "analyst_b", "password": "StrongPassword123!"})
    assert r_lb.status_code == 200
    client.headers["X-CSRF-Token"] = r_lb.json()["csrf_token"]
    app_r = client.post(f"/api/v1/exceptions/{exc['id']}/approve", json={"reason": "Компенсирующие меры проверены"})
    assert app_r.status_code == 200 and app_r.json()["effective_state"] == "active"

    st_active = client.get("/api/v1/dashboard/stats").json()
    assert st_active["raw_compliance_pct"] == 0
    assert st_active["compliance_pct"] == 100
    assert st_active["active_exceptions"] == 1

    # Поскольку срок через 24ч (< 72ч по умолчанию), записаны напоминания владельцу и согласующему
    notifs = client.get("/api/v1/notifications").json()
    assert any(n["event_type"] == "exception_expiring_owner" and n["recipient"] == "team-payments" for n in notifs)
    assert any(n["event_type"] == "exception_expiring_approver" and n["recipient"] == "analyst_b" for n in notifs)

    # 3. Изменение срока фиксируется в истории; при истечении срока исключение автоматически прекращается,
    #    а сохраняющееся нарушение (FAIL) автоматически переоткрывается!
    upd = client.patch(
        f"/api/v1/exceptions/{exc['id']}",
        json={
            "expires_at": (datetime.now(timezone.utc) - timedelta(minutes=2)).isoformat(),
            "change_reason": "Сокращение срока по решению комитета",
        },
    )
    assert upd.status_code == 200

    # Чтение статистики/задач автоматически истекает исключение и возвращает задачу в reopened
    st_exp = client.get("/api/v1/dashboard/stats").json()
    assert st_exp["expired_exceptions"] == 1
    assert st_exp["active_exceptions"] == 0
    assert st_exp["compliance_pct"] == 0
    cases = client.get("/api/v1/findings/cases").json()
    assert cases[0]["task_status"] == "reopened"

    # 4. Аудитор проверяет журнал действий: корреляция по request_id, нет секретов, append-only
    r_au = client.post("/api/v1/auth/login", json={"username": "auditor_1", "password": "StrongPassword123!"})
    assert r_au.status_code == 200
    client.headers["X-CSRF-Token"] = r_au.json()["csrf_token"]
    # Попытка неудачного входа тоже попадает в журнал без пароля
    bad_login = client.post("/api/v1/auth/login", json={"username": "auditor_1", "password": "WrongSecretPassword999!"})
    assert bad_login.status_code == 401
    assert client.post("/api/v1/auth/login", json={"username": "auditor_1", "password": "StrongPassword123!"}).status_code == 200

    logs_all = client.get("/api/v1/audit-log?limit=200").json()
    raw_dump = str(logs_all)
    assert "WrongSecretPassword999!" not in raw_dump
    assert "StrongPassword123!" not in raw_dump

    # Корреляция по request_id
    corr = client.get("/api/v1/audit-log?request_id=req-trace-exc-001").json()
    assert len(corr) == 1 and corr[0]["action"] == "exception.request"

    # Фильтр по объекту (id исключения): видны request, denied self-approve, approve, update, expire
    exc_logs = client.get(f"/api/v1/audit-log?object_type=exception&object_id={exc['id']}").json()
    actions = {e["action"] for e in exc_logs}
    assert {"exception.request", "exception.approve", "exception.update", "exception.expire"} <= actions
    assert any(e["action"] == "exception.approve" and e["result"] == "denied" for e in exc_logs)

    # Журнал действий неизменяем через API (append-only)
    assert client.delete("/api/v1/audit-log").status_code == 405
    assert client.post("/api/v1/audit-log", json={}).status_code == 405
    assert client.patch("/api/v1/audit-log", json={}).status_code == 405
