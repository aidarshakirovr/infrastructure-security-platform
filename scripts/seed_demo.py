#!/usr/bin/env python3
"""ОПЦИОНАЛЬНОЕ заполнение БД демонстрационными данными (DEMO DATA).

Скрипт запускает реальный движок linux_audit на встроенных фикстурах hardened и vulnerable,
формирует историю сканов для 15 типовых серверов банковской инфраструктуры,
демонстрирует устранение нарушений (remediation), дрейф конфигураций и
временные исключения (включая просроченные).

Все сканы, созданные этим скриптом, помечаются флагом is_demo=True.
"""

from __future__ import annotations

import copy
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from demo.build_fixtures import build_common
from linux_audit.engine import run_scan
from linux_audit.host import Host
from linux_audit.models import Report, compute_score, count_statuses

from isp_platform.database import SessionLocal, init_db
from isp_platform.models import DriftEvent, Finding, PolicyException, Scan, Server
from isp_platform.schemas import PolicyExceptionCreate, ServerMetadata
from isp_platform.services.audit_service import ingest_report
from isp_platform.services.dashboard_service import get_dashboard_stats
from isp_platform.services.exception_service import create_exception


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
    ("kafka-broker-02.prod", "production", "messaging", "Ubuntu 22.04 LTS", "10.20.5.12", 3, 2),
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


def seed(reset: bool = False) -> None:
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

    # Разделяем реальные падающие проверки фикстуры vulnerable по критичности
    non_crit_fails = [r.id for r in vuln_report.results if r.status == "FAIL" and r.severity != "critical"]
    crit_fails = [r.id for r in vuln_report.results if r.status == "FAIL" and r.severity == "critical"]

    now = datetime.now(timezone.utc)
    db = SessionLocal()
    try:
        if reset and db.query(Scan).filter(Scan.is_demo.is_(False)).count() > 0:
            print("В БД есть реальные проверки. --reset отменён, данные не изменены.")
            return
        if reset:
            db.query(DriftEvent).delete()
            db.query(Finding).delete()
            db.query(PolicyException).delete()
            db.query(Scan).delete()
            db.query(Server).delete()
            db.commit()
        elif db.query(Server).count() > 0:
            print("БД уже содержит данные. Используйте --reset для пересоздания demo-набора.")
            return

        for idx, (hostname, env, role, os_name, ip, target_fails, remediated_n) in enumerate(DEMO_FLEET):
            # Подбираем реальные check_id из vulnerable-фикстуры
            offset = (idx * 3) % max(1, len(non_crit_fails) - 12)
            curr_fail_ids = set(non_crit_fails[offset : offset + target_fails])

            # Добавляем по 1-2 критических отклонения на отдельные серверы (legacy / staging / api-gw)
            if hostname == "legacy-report-01.prod" and len(crit_fails) >= 2:
                curr_fail_ids.update(crit_fails[:2])
            elif hostname == "ci-runner-01.stage" and len(crit_fails) >= 3:
                curr_fail_ids.add(crit_fails[2])
            elif hostname == "app-scoring-01.stage" and len(crit_fails) >= 4:
                curr_fail_ids.add(crit_fails[3])
            elif hostname == "api-gw-01.dmz" and len(crit_fails) >= 5:
                # Будет закрыто действующим исключением (waived)
                curr_fail_ids.add(crit_fails[4])

            # Предыдущий скан (7 дней назад) имел дополнительные нарушения, которые затем устранили
            extra_fixed = set(non_crit_fails[offset + target_fails : offset + target_fails + remediated_n])
            prev_fail_ids = curr_fail_ids | extra_fixed

            # Для одного сервера имитируем регресс (конфигурационный дрейф)
            if hostname == "k8s-worker-03.prod" and curr_fail_ids:
                regressed_id = next(iter(curr_fail_ids))
                prev_fail_ids.discard(regressed_id)

            meta = ServerMetadata(
                hostname=hostname,
                environment=env,
                role=role,
                os_name=os_name,
                ip_address=ip,
                tags=f"{env},{role}",
            )

            t_prev = now - timedelta(days=7, hours=idx)
            r_prev = _make_variant(
                hard_report, vuln_map, hostname, prev_fail_ids, t_prev.strftime("%Y-%m-%d %H:%M:%S UTC")
            )
            ingest_report(db, r_prev, server_meta=meta, scanned_at=t_prev, is_demo=True)

            t_curr = now - timedelta(hours=idx + 1)
            r_curr = _make_variant(
                hard_report, vuln_map, hostname, curr_fail_ids, t_curr.strftime("%Y-%m-%d %H:%M:%S UTC")
            )
            ingest_report(db, r_curr, server_meta=meta, scanned_at=t_curr, is_demo=True)

        # Создаём 3 действующих исключения и 2 просроченных
        if len(crit_fails) >= 5:
            create_exception(
                db,
                PolicyExceptionCreate(
                    hostname="api-gw-01.dmz",
                    check_id=crit_fails[4],
                    reason="Временное согласованное исключение на период миграции конфигурации балансировщика.",
                    approved_by="А. Смирнов (Head of InfraSec)",
                    ticket_ref="SEC-2026-801",
                    expires_at=now + timedelta(days=21),
                ),
            )
        create_exception(
            db,
            PolicyExceptionCreate(
                hostname="kafka-broker-01.prod",
                check_id=non_crit_fails[0],
                reason="Требуется для совместимости со службой телеметрии до релиза v2.4.",
                approved_by="Е. Волкова (Security Architect)",
                ticket_ref="SEC-2026-794",
                expires_at=now + timedelta(days=14),
            ),
        )
        create_exception(
            db,
            PolicyExceptionCreate(
                hostname="pg-ledger-01.prod",
                check_id=non_crit_fails[6],
                reason="Согласовано для регламентного окна резервного копирования.",
                approved_by="А. Смирнов (Head of InfraSec)",
                ticket_ref="SEC-2026-770",
                expires_at=now + timedelta(days=30),
            ),
        )
        # 2 просроченных исключения
        create_exception(
            db,
            PolicyExceptionCreate(
                hostname="legacy-report-01.prod",
                check_id=crit_fails[0] if crit_fails else non_crit_fails[1],
                reason="Исключение на вывод legacy-сервиса из эксплуатации (срок истёк, требуется продление или закрытие).",
                approved_by="А. Смирнов (Head of InfraSec)",
                ticket_ref="SEC-2026-512",
                expires_at=now - timedelta(days=5),
            ),
        )
        create_exception(
            db,
            PolicyExceptionCreate(
                hostname="ci-runner-01.stage",
                check_id=non_crit_fails[2],
                reason="Временный доступ для отладки сборочного пайплайна (просрочено).",
                approved_by="Е. Волкова (Security Architect)",
                ticket_ref="SEC-2026-604",
                expires_at=now - timedelta(days=2),
            ),
        )

        stats = get_dashboard_stats(db)
        print("DEMO-данные успешно загружены:")
        print(f"  Серверов под контролем:   {stats.servers_count}")
        print(f"  Проверок безопасности:    {stats.checks_count}")
        print(f"  Соответствие политикам:   {stats.compliance_pct}%")
        print(f"  Критических отклонений:   {stats.critical_findings}")
        print(f"  Устранено нарушений:      {stats.remediated_findings}")
        print(f"  Просроченных исключений:  {stats.expired_exceptions}")
    finally:
        db.close()


if __name__ == "__main__":
    seed(reset="--reset" in sys.argv)
