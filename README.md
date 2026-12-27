# Infrastructure Security Platform (на базе linux-audit)

[![CI](https://github.com/aidarshakirovr/infrastructure-security-platform/actions/workflows/ci.yml/badge.svg)](https://github.com/aidarshakirovr/infrastructure-security-platform/actions/workflows/ci.yml)

![Веб-панель Infrastructure Security Platform с демонстрационными данными](docs/dashboard.png)

Эволюция консольного аудитора [`linux-audit`](https://github.com/aidarshakirovr/linux-audit) в централизованную платформу контроля защищённости Linux-инфраструктуры: хранение результатов проверок в PostgreSQL, расчёт соответствия по контрольным областям CIS, обнаружение изменений конфигураций (drift), управление временными исключениями со сроком действия, классификация нарушений по критичности, история сканов, рекомендации по устранению и веб-панель.

> **Важно про обратную совместимость:** CLI `linux-audit` развивается в [отдельном репозитории](https://github.com/aidarshakirovr/linux-audit) и по-прежнему работает на стандартной библиотеке Python 3 без внешних зависимостей. Платформа не хранит копию движка, а подключает [`linux-audit` как версионированную зависимость](#зависимость-от-linux-audit) и переиспользует его напрямую (`linux_audit.engine.run_scan`, `diff_reports`, `compute_score`, 138 проверок).

---

## Что реализовано в MVP

| Компонент | Реализация |
|---|---|
| **Интеграция `linux-audit`** | Приём JSON-отчётов через `POST /api/v1/scans/ingest`, прямой запуск движка `POST /api/v1/scans/run`, плейбук Ansible `ansible/collect_audit.yml`. |
| **Аудит конфигураций Linux** | 138 проверок по 20 категориям (SSH, sudo, PAM, учётные записи, права на файлы, монтирование, модули ядра, sysctl, файрвол, обновления, службы, порты, логи, auditd, cron, баннеры, AppArmor, core dump, NTP, Docker). |
| **Проверки на основе CIS Benchmarks** | Каждая проверка сопоставлена с контрольными областями CIS Ubuntu Linux 22.04/24.04 и техниками MITRE ATT&CK; каталог доступен в API (`GET /api/v1/catalog`) и в веб-панели. *Платформа не претендует на официальную сертификацию CIS.* |
| **Контроль изменений (Drift)** | При каждом новом скане сервера выполняется автоматическое сравнение с предыдущим сканом (`linux_audit.reports.diff.diff_reports` + фиксация изменения значения `found`): `improved`, `regressed`, `config_changed`, `added`, `removed`. |
| **Временные исключения из политик ИБ** | CRUD (`/api/v1/exceptions`) с привязкой к серверу или глобально, указанием причины, согласующего, тикета и срока действия `expires_at`. Действующие исключения переводят нарушение в `WAIVED` и учитываются в расчёте соответствия; просроченные автоматически перестают действовать и попадают в счётчик просроченных. |
| **Классификация по критичности** | 4 уровня (`critical`, `high`, `medium`, `low`) с весами из `linux_audit.models.Severity`, фильтрация в API и на веб-панели. |
| **Веб-панель со статистикой** | 6 ключевых показателей из реальных данных БД: серверы под контролем, проверки безопасности, соответствие политикам (%), критические отклонения, устранено нарушений, просроченные исключения; графики, таблицы серверов, нарушений, дрейфа и исключений. |
| **История проверок** | Хранение всех сканов в БД, динамика соответствия по серверу (`GET /api/v1/servers/{id}/history`), diff между сканами (`GET /api/v1/scans/{id}/diff`). |
| **Рекомендации по устранению** | По каждому нарушению выводятся найденное состояние (`found`), обоснование (`rationale`) и конкретная рекомендация (`remediation`), а также приоритизированный план (`GET /api/v1/scans/{id}/remediation`). |
| **Развёртывание через Docker Compose** | `Dockerfile` + `docker-compose.yml` (PostgreSQL 16 + FastAPI с healthcheck и named volume) + `.env.example`. |

---

## Архитектура

```
┌──────────────────────────────┐        ┌──────────────────────────────────────────┐
│ Целевые Linux-серверы        │        │ Infrastructure Security Platform (FastAPI) │
│  • linux-audit scan --json   │──HTTP─▶│  • /api/v1/scans/ingest & /scans/run     │
│  • ansible/collect_audit.yml │  JSON  │  • linux_audit (138 проверок, diff)      │
└──────────────────────────────┘        │  • Drift Engine & Exception Engine       │
                                        │  • Web Dashboard (/) & OpenAPI (/docs)   │
                                        └────────────────────┬─────────────────────┘
                                                             │ SQLAlchemy 2
                                                             ▼
                                        ┌──────────────────────────────────────────┐
                                        │ PostgreSQL 16 (или SQLite локально)      │
                                        │ servers · scans · findings ·             │
                                        │ drift_events · policy_exceptions         │
                                        └──────────────────────────────────────────┘
```

---

## Быстрый старт

### Вариант 1: Docker Compose (PostgreSQL 16 + FastAPI)

```bash
cp .env.example .env
# Отредактируйте .env: задайте надёжный POSTGRES_PASSWORD и ISP_API_TOKEN (openssl rand -hex 32)
docker compose up -d --build
```

После запуска:
- Веб-панель: `http://localhost:8000/`
- Документация API (Swagger): `http://localhost:8000/docs`
- Healthcheck: `http://localhost:8000/health`

Порт панели по умолчанию публикуется только на `127.0.0.1` (переменная `API_BIND`).

### Вариант 2: Локальный запуск (Python 3.12+ и SQLite/PostgreSQL)

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python3 demo/build_fixtures.py

# Запуск веб-панели и API (по умолчанию используется SQLite ./isp_local.db,
# либо задайте DATABASE_URL=postgresql+psycopg://... в .env)
uvicorn isp_platform.main:app --host 127.0.0.1 --port 8000
```

### Опционально: заполнение демонстрационными данными (DEMO)

Все показатели на веб-панели всегда считаются из реальных записей в БД. Чтобы быстро посмотреть заполненную панель (15 серверов, история сканов, дрейф, устранения и исключения, включая просроченные), можно запустить скрипт генерации **демонстрационных данных** (помечаются флагом `is_demo=True` и плашкой `DEMO-ДАННЫЕ` в интерфейсе):

```bash
python3 scripts/seed_demo.py
```

Скрипт заполняет только пустую базу. Если в базе уже есть данные, он ничего не меняет. Флаг `--reset` удалён, поскольку у исключений нет признака принадлежности к демо. Для нового прогона укажите отдельную пустую БД через `DATABASE_URL`. Панель и скрипт должны подключаться к одной базе.

---

## Как загрузить результаты аудита

При передаче `scanned_at` загружайте отчёты одного сервера в хронологическом порядке. Более ранний отчёт после более позднего получит HTTP 422, в том числе при локальном запуске проверки. `scanned_at` более чем на 5 минут в будущем тоже отклоняется с HTTP 422. Без `scanned_at` используется время приёма. Показатель «Устранено нарушений» учитывает переходы из FAIL или WARN в PASS. Переход FAIL → WARN виден в истории как улучшение.

1. **Через CLI `linux-audit` + `curl`:**
   ```bash
   linux-audit scan --json /tmp/audit.json --fail-on never
   python3 -c 'import json, sys; print(json.dumps({"report": json.load(open("/tmp/audit.json")), "server": {"environment": "production", "role": "app"}}))' \
     | curl -sS -X POST http://127.0.0.1:8000/api/v1/scans/ingest -H "Content-Type: application/json" -H "X-API-Token: $ISP_API_TOKEN" -d @-
   ```
2. **Через Ansible (массовый сбор с парка серверов):**
   ```bash
   ansible-playbook -i ansible/inventory.example.ini ansible/collect_audit.yml -e "isp_api_url=http://127.0.0.1:8000"
   ```
3. **Через веб-панель:** вкладка **«Загрузка / Скан»** — загрузка JSON-файла или прямой запуск проверки по локальному корню / фикстуре.

### Авторизация операций записи

Операции записи (`POST /api/v1/scans/ingest`, `POST /api/v1/scans/run`, создание, изменение и отзыв исключений) защищены API-токеном `ISP_API_TOKEN`. Токен передаётся в заголовке `X-API-Token: <токен>` или `Authorization: Bearer <токен>`. Без верного токена API отвечает `401`. Если в production (`APP_ENV=production`) токен не задан, запись запрещена (`503`). Чтение данных и веб-панель токена не требуют.

- Веб-панель запрашивает токен при первой операции записи (или по кнопке **«API-токен»** в шапке) и хранит его только в `sessionStorage` вкладки.
- Ansible: токен берётся из переменной `isp_api_token`, по умолчанию из переменной окружения `ISP_API_TOKEN`; можно передать через Ansible Vault.
- Пример загрузки отчёта:
  ```bash
  curl -sS -X POST http://127.0.0.1:8000/api/v1/scans/ingest \
    -H "Content-Type: application/json" -H "X-API-Token: $ISP_API_TOKEN" -d @payload.json
  ```

---

## Зависимость от linux-audit

Движок аудита подключается как Python-пакет [`linux-audit`](https://github.com/aidarshakirovr/linux-audit) с закреплённой версией. Строка зависимости в `requirements.txt`:

```text
linux-audit @ https://github.com/aidarshakirovr/linux-audit/archive/refs/tags/v1.0.0.tar.gz
```

Используется архив релизного тега `v1.0.0` с GitHub, поэтому для установки не нужен `git` (в том числе в образе `python:3.12-slim`). Пакет ставится вместе с остальными зависимостями (`pip install -r requirements.txt`) и в Docker-образе. Чтобы перейти на новую версию движка, обновите тег в этой строке и прогоните тесты.

CLI из установленного пакета:

```bash
linux-audit list
python3 demo/build_fixtures.py
linux-audit scan --root tests/fixtures/hardened --json /tmp/hardened.json --fail-on never
linux-audit diff /tmp/vulnerable.json /tmp/hardened.json
```

---

## Тестирование

Используйте отдельную одноразовую базу для `ISP_TEST_DATABASE_URL`. Тесты пересоздают таблицы в этой БД. По умолчанию используется SQLite в памяти.

```bash
pytest -q
```

Тесты платформы работают с установленным пакетом `linux-audit`. Покрываются интеграционные тесты API (`tests/test_platform_api.py`: ingest, локальный запуск, дрейф статусов и значений, действующие/просроченные/отозванные исключения, расчёт 6 метрик дашборда, история и рекомендации) и проверка защиты операций записи токеном (`tests/test_platform_auth.py`). Тесты самого движка (каталог, парсеры, фикстуры hardened/vulnerable, скоринг, diff, CLI) находятся в [репозитории linux-audit](https://github.com/aidarshakirovr/linux-audit).

---

## Roadmap (следующий этап развития)

За рамками MVP оставлены, но архитектурно предусмотрены:
- **Разграничение прав доступа (RBAC):** роли Admin, Security Analyst, Auditor, Infra Owner (OIDC / JWT).
- **Журнал действий пользователей (Audit Log):** фиксация создания/отзыва исключений, запусков сканов и изменений политик.
- **Контроль сроков устранения нарушений (SLA):** дедлайны по критичности (например, Critical — 7 дней, High — 30 дней) и эскалация просрочек.
- **Автоматические проверки по расписанию:** периодический сбор через Celery / APScheduler / Ansible AWX.
- **PDF-отчёты для руководства:** выгрузка сводного отчёта по соответствию и динамике.
- **Telegram-уведомления:** алерты о новых критических отклонениях, регрессах дрейфа и истекающих исключениях.
- **Интеграция с Grafana:** экспорт метрик соответствия в Prometheus (`/metrics`) и готовые дашборды Grafana.

---

## Документация linux-audit

Описание проверок, каталог с пунктами CIS и техниками MITRE ATT&CK, флаги CLI, примеры отчётов и ограничения движка приведены в [README репозитория linux-audit](https://github.com/aidarshakirovr/linux-audit#readme).

## Лицензия

MIT. Автор: Aidar Shakirov.
