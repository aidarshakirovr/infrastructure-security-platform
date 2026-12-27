#!/usr/bin/env python3
"""ОПЦИОНАЛЬНОЕ заполнение БД демонстрационными данными (DEMO DATA).

Скрипт запускает реальный движок linux_audit на встроенных фикстурах hardened и vulnerable,
формирует историю сканов для 15 типовых серверов банковской инфраструктуры (30 сканов — по 2 на сервер, 138 проверок),
создаёт демонстрационные учётные записи RBAC, сервисные учётки, жизненный цикл нарушений и SLA,
заявки на согласование исключений и события журнала действий.

Все сканы, созданные этим скриптом, помечаются флагом is_demo=True.
"""

from __future__ import annotations

import argparse
import copy
import json
import os
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from linux_audit.engine import run_scan
from linux_audit.host import Host
from linux_audit.models import Report, compute_score, count_statuses
from sqlalchemy import select

from demo.build_fixtures import build_common
from isp_platform.auth import (
    ROLE_ADMINISTRATOR,
    ROLE_INFRASTRUCTURE_OWNER,
    ROLE_READ_ONLY,
    ROLE_SECURITY_ANALYST,
    ROLE_SECURITY_AUDITOR,
    _principal_from_user,
    generate_service_token,
    hash_password,
    is_production,
)
from isp_platform.database import SessionLocal, init_db
from isp_platform.models import (
    DriftEvent,
    Finding,
    FindingCase,
    PolicyException,
    Scan,
    Server,
    ServiceAccount,
    User,
    UserServerAssignment,
)
from isp_platform.schemas import FindingCaseUpdateRequest, PolicyExceptionCreate, ServerMetadata
from isp_platform.services.audit_service import ingest_report
from isp_platform.services.dashboard_service import get_dashboard_stats
from isp_platform.services.exception_service import create_exception
from isp_platform.services.sla_service import check_overdue_and_notify, update_finding_case

DEMO_FLEET = [
    ("core-pay-01.prod", "production", "payment-core", "Ubuntu 24.04 LTS", "10.20.1.11", 0, 2),
    ("core-pay-02.prod", "production", "payment-core", "Ubuntu 24.04 LTS", "10.20.1.12", 0, 2),
    ("pg-ledger-01.prod", "production", "database", "Ubuntu 22.04 LTS", "10.20.2.10", 1, 3),
    ("pg-ledger-02.prod", "production", "database", "Ubuntu 22.04 LTS", "10.20.2.11", 1, 2),
    ("api-gw-01.dmz", "dmz", "api-gateway", "Ubuntu 24.04 LTS", "10.20.3.10", 2, 3),
    ("api-gw-02.dmz", "dmz", "api-gateway", "Ubuntu 24.04 LTS", "10.20.3.11", 1, 2),
    ("k8s-worker-01.prod", "production", "k8s-node", "Ubuntu 22.04 LTS", "10.20.4.11", 2, 3),
    ("k8s-worker-02.prod", "production", "k8s-node", "Ubuntu 22.04 LTS", "10.20.4.12", 2, 2),
    ("k8s-worker-03.prod", "production", "k8s-node", "Ubuntu 22.04 LTS", "10.20.4.13", 3, 3),
    ("kafka-broker-01.prod", "production", "messaging", "Ubuntu 22.04 LTS", "10.20.5.11", 2, 2),
    ("dev-sandbox-01.dev", "development", "app-dev", "Ubuntu 24.04 LTS", "10.20.7.15", 3, 2),
    ("bastion-01.mgmt", "management", "bastion", "Ubuntu 24.04 LTS", "10.20.9.5", 0, 2),
    ("ci-runner-01.stage", "staging", "ci-runner", "Ubuntu 22.04 LTS", "10.20.8.14", 6, 3),
    ("app-scoring-01.stage", "staging", "ml-scoring", "Ubuntu 22.04 LTS", "10.20.8.21", 5, 3),
    ("legacy-report-01.prod", "production", "reporting", "Ubuntu 22.04 LTS", "10.20.6.40", 9, 2),
]


def _make_variant(
    hard_report: Report,
    vuln_map: dict,
    hostname: str,
    fail_ids: set[str],
    generated_at: str,
) -> Report:
    results = []
    for item in hard_report.results:
        if item.id in fail_ids and item.id in vuln_map:
            results.append(copy.deepcopy(vuln_map[item.id]))
        else:
            results.append(copy.deepcopy(item))
    score, weights = compute_score(results)
    return Report(
        tool=hard_report.tool,
        version=hard_report.version,
        hostname=hostname,
        generated_at=generated_at,
        root=hard_report.root,
        score=score,
        counts=count_statuses(results),
        weights=weights,
        results=results,
        notes=["Демонстрационный срез на основе реального прогона linux-audit по фикстурам."],
        privileged=True,
    )


def seed() -> None:
    if is_production():
        raise RuntimeError("Загрузка демо-данных запрещена в production (APP_ENV=production)")
    init_db()
    with tempfile.TemporaryDirectory() as tmp:
        hard_root = Path(tmp) / "hardened"
        vuln_root = Path(tmp) / "vulnerable"
        hard_root.mkdir()
        vuln_root.mkdir()
        build_common(hard_root, hardened=True)
        build_common(vuln_root, hardened=False)
        hard_report = run_scan(Host(root=str(hard_root)))
        vuln_report = run_scan(Host(root=str(vuln_root)))
    vuln_map = {r.id: r for r in vuln_report.results}

    non_crit_fails = [r.id for r in vuln_report.results if r.status == "FAIL" and r.severity != "critical"]
    crit_fails = [r.id for r in vuln_report.results if r.status == "FAIL" and r.severity == "critical"]

    now = datetime.now(timezone.utc)
    db = SessionLocal()
    try:
        # Идемпотентность: если в БД уже есть данные или ручные исключения, ничего не трогаем.
        if any(
            db.query(model.id).first() is not None
            for model in (Server, Scan, Finding, DriftEvent, PolicyException, User)
        ):
            print("БД уже содержит данные. Для повторной демонстрации укажите новую пустую БД.")
            return

        for idx, (hostname, env, role, os_name, ip, target_fails, remediated_n) in enumerate(DEMO_FLEET):
            offset = (idx * 3) % max(1, len(non_crit_fails) - 16)
            recent_non_crit = set(non_crit_fails[offset : offset + target_fails])
            carried_fails: set[str] = set()

            if hostname == "legacy-report-01.prod" and len(crit_fails) >= 2:
                carried_fails.update(crit_fails[:2])
                if recent_non_crit:
                    carried_fails.add(next(iter(recent_non_crit)))
            elif hostname == "ci-runner-01.stage" and len(crit_fails) >= 3:
                carried_fails.add(crit_fails[2])
            elif hostname == "app-scoring-01.stage" and len(crit_fails) >= 4:
                carried_fails.add(crit_fails[3])
            elif hostname == "api-gw-01.dmz" and len(crit_fails) >= 5:
                carried_fails.add(crit_fails[4])

            curr_fail_ids = recent_non_crit | carried_fails
            # Предыдущий скан (как в v1.0): текущие нарушения плюс remediated_n дополнительных,
            # которые затем были устранены.
            extra_fixed = set(non_crit_fails[offset + target_fails : offset + target_fails + remediated_n])
            prev_fail_ids = curr_fail_ids | extra_fixed

            # Для одного сервера имитируем ровно один регресс (конфигурационный дрейф).
            if hostname == "k8s-worker-03.prod" and curr_fail_ids:
                prev_fail_ids.discard(sorted(curr_fail_ids)[0])

            # 2 среза на сервер (30 сканов всего). Предыдущие сканы разнесены по дням (2–6 дней назад),
            # чтобы график динамики содержал несколько точек; давность достаточна для просрочки
            # критических задач SLA (24 ч), но не раздувает число просрочек.
            prev_days = 2 + (idx % 5)
            scan_plan = [
                (now - timedelta(days=prev_days, hours=idx % 6), prev_fail_ids),
                (now - timedelta(hours=idx + 1), curr_fail_ids),
            ]

            meta = ServerMetadata(
                hostname=hostname,
                environment=env,
                role=role,
                os_name=os_name,
                ip_address=ip,
                tags=f"{env},{role}",
            )

            for ts, fail_set in scan_plan:
                rep = _make_variant(
                    hard_report, vuln_map, hostname, fail_set, ts.strftime("%Y-%m-%d %H:%M:%S UTC")
                )
                ingest_report(db, rep, server_meta=meta, scanned_at=ts, is_demo=True, actor_id="demo-seed")

        # Демонстрационные пользователи RBAC (5 ролей)
        demo_pw = os.environ.get("ISP_DEMO_USER_PASS", "").strip()
        if demo_pw.startswith("CHANGE_ME"):
            demo_pw = ""
        pw_hash = hash_password(demo_pw) if demo_pw else None
        if pw_hash is None:
            print("Примечание: ISP_DEMO_USER_PASS не задан — демо-пользователи созданы без пароля для локального входа.")
        demo_users = [
            User(username="admin", email="admin@demo.local", display_name="Администратор ИБ", role=ROLE_ADMINISTRATOR, password_hash=pw_hash),
            User(username="analyst", email="analyst@demo.local", display_name="Е. Волкова (Security Analyst)", role=ROLE_SECURITY_ANALYST, password_hash=pw_hash),
            User(username="auditor", email="auditor@demo.local", display_name="Д. Морозов (Security Auditor)", role=ROLE_SECURITY_AUDITOR, password_hash=pw_hash),
            User(username="viewer", email="viewer@demo.local", display_name="Наблюдатель (Read Only)", role=ROLE_READ_ONLY, password_hash=pw_hash),
            User(username="owner", email="owner@demo.local", display_name="И. Петров (Infrastructure Owner)", role=ROLE_INFRASTRUCTURE_OWNER, password_hash=pw_hash),
        ]
        db.add_all(demo_users)
        db.flush()

        # Закрепляем за Infrastructure Owner 3 сервера платёжного контура
        owner_user = next(u for u in demo_users if u.username == "owner")
        analyst_user = next(u for u in demo_users if u.username == "analyst")
        owner_hosts = ("core-pay-01.prod", "core-pay-02.prod", "pg-ledger-01.prod")
        for srv in db.scalars(select(Server).where(Server.hostname.in_(owner_hosts))).all():
            db.add(UserServerAssignment(user_id=owner_user.id, server_id=srv.id))

        # Сервисные учётные записи с минимальными правами
        _, pref1, hash1 = generate_service_token()
        _, pref2, hash2 = generate_service_token()
        db.add_all([
            ServiceAccount(
                name="ansible-collector",
                description="Интеграция Ansible: только загрузка отчётов (scans:ingest)",
                scopes_json=json.dumps(["scans:ingest"]),
                allowed_server_ids_json="[]",
                token_prefix=pref1,
                token_hash=hash1,
                created_by="demo-seed",
            ),
            ServiceAccount(
                name="siem-exporter",
                description="Интеграция SIEM: чтение и экспорт отчётов без изменений",
                scopes_json=json.dumps(["servers:read", "findings:read", "exports:read"]),
                allowed_server_ids_json="[]",
                token_prefix=pref2,
                token_hash=hash2,
                created_by="demo-seed",
            ),
        ])
        db.commit()

        # 3 действующих исключения (с владельцем, компенсирующими мерами и Jira), 1 ожидающее согласования, 2 просроченных
        if len(crit_fails) >= 5:
            create_exception(
                db,
                PolicyExceptionCreate(
                    hostname="api-gw-01.dmz",
                    check_id=crit_fails[4],
                    reason="Временное согласованное исключение на период миграции конфигурации балансировщика.",
                    approved_by="А. Смирнов (Head of InfraSec)",
                    resource_owner="dmz-platform-team",
                    compensating_controls="Ограничение доступа по ACL на периметровом МСЭ и мониторинг SIEM",
                    ticket_ref="SEC-2026-801",
                    jira_url="https://jira.example.local/browse/SEC-2026-801",
                    expires_at=now + timedelta(days=21),
                ),
                auto_approve=True,
            )
        create_exception(
            db,
            PolicyExceptionCreate(
                hostname="kafka-broker-01.prod",
                check_id=non_crit_fails[0],
                reason="Требуется для совместимости со службой телеметрии до релиза v2.4.",
                approved_by="Е. Волкова (Security Architect)",
                resource_owner="messaging-team",
                compensating_controls="Изолированный VLAN и аудит подключений",
                ticket_ref="SEC-2026-794",
                jira_url="https://jira.example.local/browse/SEC-2026-794",
                expires_at=now + timedelta(days=14),
            ),
            auto_approve=True,
        )
        create_exception(
            db,
            PolicyExceptionCreate(
                hostname="pg-ledger-01.prod",
                check_id=non_crit_fails[6],
                reason="Согласовано для регламентного окна резервного копирования.",
                approved_by="А. Смирнов (Head of InfraSec)",
                resource_owner="owner",
                compensating_controls="Зашифрованный канал резервного копирования и контроль целостности",
                ticket_ref="SEC-2026-770",
                jira_url="https://jira.example.local/browse/SEC-2026-770",
                expires_at=now + timedelta(days=30),
            ),
            auto_approve=True,
        )
        # 1 заявка в статусе pending (от owner -> на согласование analyst)
        owner_principal = _principal_from_user(db, owner_user, auth_method="session")
        create_exception(
            db,
            PolicyExceptionCreate(
                hostname="pg-ledger-01.prod",
                check_id=non_crit_fails[1],
                reason="Запрос на временное исключение до планового обновления ядра PostgreSQL-узла.",
                resource_owner="owner",
                approver_username="analyst",
                compensating_controls="Доступ ограничен только с bastion-01.mgmt по MFA",
                ticket_ref="SEC-2026-845",
                jira_url="https://jira.example.local/browse/SEC-2026-845",
                expires_at=now + timedelta(days=10),
            ),
            principal=owner_principal,
            auto_approve=False,
        )
        # 2 просроченных исключения
        create_exception(
            db,
            PolicyExceptionCreate(
                hostname="legacy-report-01.prod",
                check_id=crit_fails[0] if crit_fails else non_crit_fails[1],
                reason="Исключение на вывод legacy-сервиса из эксплуатации (срок истёк, требуется продление или закрытие).",
                approved_by="А. Смирнов (Head of InfraSec)",
                resource_owner="reporting-team",
                ticket_ref="SEC-2026-512",
                jira_url="https://jira.example.local/browse/SEC-2026-512",
                expires_at=now - timedelta(days=5),
            ),
            auto_approve=True,
        )
        create_exception(
            db,
            PolicyExceptionCreate(
                hostname="ci-runner-01.stage",
                check_id=non_crit_fails[2],
                reason="Временный доступ для отладки сборочного пайплайна (просрочено).",
                approved_by="Е. Волкова (Security Architect)",
                resource_owner="devops-ci-team",
                ticket_ref="SEC-2026-604",
                jira_url="https://jira.example.local/browse/SEC-2026-604",
                expires_at=now - timedelta(days=2),
            ),
            auto_approve=True,
        )

        # Демонстрация жизненного цикла задач (In Progress, Pending Verification, SLA overdue + эскалация)
        analyst_principal = _principal_from_user(db, analyst_user, auth_method="session")
        open_cases = db.scalars(
            select(FindingCase).where(FindingCase.task_status == "open").order_by(FindingCase.id.asc()).limit(4)
        ).all()
        if len(open_cases) >= 1:
            update_finding_case(
                db,
                open_cases[0].id,
                FindingCaseUpdateRequest(
                    assignee="И. Петров (InfraOps)",
                    comment="Взято в работу в текущем спринте усиления конфигурации",
                ),
                principal=analyst_principal,
            )
        if len(open_cases) >= 2:
            update_finding_case(
                db,
                open_cases[1].id,
                FindingCaseUpdateRequest(
                    task_status="pending_verification",
                    assignee="Е. Волкова",
                    comment="Параметр исправлен в Ansible-роли, ожидает повторного скана",
                ),
                principal=analyst_principal,
            )
        # Просрочки SLA (задачи на legacy-report-01.prod открыты 7 дней назад с critical SLA 24h)
        check_overdue_and_notify(db, now=now)

        stats = get_dashboard_stats(db)
        print("DEMO-данные успешно загружены:")
        print(f"  Серверов под контролем:   {stats.servers_count}")
        print(f"  Сканов в истории:         {stats.total_scans}")
        print(f"  Проверок безопасности:    {stats.checks_count}")
        print(f"  Фактический аудит:        {stats.raw_compliance_pct}%")
        print(f"  Соответствие политикам:   {stats.compliance_pct}%")
        print(f"  Критических отклонений:   {stats.critical_findings}")
        print(f"  Устранено нарушений:      {stats.remediated_findings}")
        print(f"  Просроченных задач SLA:   {stats.overdue_cases_count}")
        print(f"  Просроченных исключений:  {stats.expired_exceptions}")
        print(f"  Ожидают согласования:     {stats.pending_exceptions}")
    finally:
        db.close()


if __name__ == "__main__":
    argparse.ArgumentParser(description=__doc__).parse_args()
    seed()
