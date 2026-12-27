# Infrastructure Security Platform

[![CI](https://github.com/aidarshakirovr/infrastructure-security-platform/actions/workflows/ci.yml/badge.svg)](https://github.com/aidarshakirovr/infrastructure-security-platform/actions/workflows/ci.yml)
![Version](https://img.shields.io/badge/version-1.1.0-blue)
![Python](https://img.shields.io/badge/python-3.12+-blue)
![License](https://img.shields.io/badge/license-MIT-green)

Веб-платформа централизованного контроля защищённости Linux-инфраструктуры поверх движка [linux-audit](https://github.com/aidarshakirovr/linux-audit) (`v1.0.0`).

Платформа принимает JSON-отчёты проверок (138 проверок в 20 категориях, ориентированных на CIS Ubuntu 22.04/24.04 и MITRE ATT&CK), хранит историю сканов по серверам, выявляет дрейф конфигураций между проверками, ведёт временные исключения из политик ИБ с контролем сроков и рассчитывает фактическое соответствие.

> **Стек:** Python 3.12, FastAPI, SQLAlchemy 2, Alembic, Pydantic v2, PostgreSQL 16 (SQLite для локального запуска), Docker Compose, Ansible, веб-панель на HTML/CSS/JS без тяжёлых фреймворков.

![Веб-панель Infrastructure Security Platform (демонстрационные данные)](docs/dashboard.png)
*На снимке отображены демонстрационные данные (`DEMO-ДАННЫЕ`), сформированные встроенным скриптом `scripts/seed_demo.py` на фикстурах `hardened` и `vulnerable`.*

---

## Архитектура и поток данных

```mermaid
flowchart LR
    H["Linux-хосты / фикстуры<br/>linux-audit v1.0.0 (read-only)"] -->|Ansible / HTTP POST JSON| API
    subgraph API["FastAPI REST API (порт 8000)"]
        M["Middleware:<br/>лимит размера (413) · rate limit (429)<br/>CORS allowlist · security headers"] --> AUTH["Проверка прав:<br/>ISP_API_TOKEN на запись<br/>(v1.1: OIDC / RBAC)"]
        AUTH --> VAL["Валидация схемы,<br/>хронологии scanned_at,<br/>расчёт дрейфа и оценки"]
    end
    VAL -->|SQLAlchemy 2 + Alembic| DB[("PostgreSQL 16<br/>(или SQLite локально)")]
    DB --> UI["Веб-панель (/)<br/>и OpenAPI (/docs)"]
```

**Где проверяются права:**
- Все изменяющие эндпоинты (`POST /api/v1/scans/ingest`, `POST /api/v1/scans/run`, `POST/PATCH/DELETE /api/v1/exceptions`) защищены зависимостью `require_api_token` (`X-API-Token` или `Authorization: Bearer`). В `APP_ENV=production` без заданного `ISP_API_TOKEN` запись заблокирована (`503`).
- В v1.0 чтение (`GET`) открыто для локального стенда или работы за корпоративным reverse proxy; ролевой доступ (RBAC / Keycloak) и проверка прав на каждый сервер запланированы на этап v1.1.

---


---

## Возможности v1.1: RBAC, Keycloak OIDC, журнал действий, SLA и согласование исключений

### Ролевая модель доступа (RBAC)

Права проверяются на каждое действие и каждый сервер в REST API; веб-панель скрывает недоступные операции.

| Роль | Область видимости | Основные возможности |
|---|---|---|
| **Administrator** (`administrator`) | Все серверы | Управление пользователями, ролями, привязкой серверов, сервисными учётками, политикой SLA и всеми данными. |
| **Security Analyst** (`security_analyst`) | Все серверы | Разбор нарушений, запуск и загрузка сканов, согласование/отклонение/отзыв чужих заявок на исключения, экспорт, чтение журнала действий. |
| **Security Auditor** (`security_auditor`) | Все серверы | Только чтение истории, нарушений, дрейфа, исключений и журнала действий, а также экспорт отчётов (JSON/CSV). |
| **Read Only** (`read_only`) | Разрешённые серверы | Просмотр разрешённых данных без изменений и без экспорта. |
| **Infrastructure Owner** (`infrastructure_owner`) | Только закреплённые серверы | Работа только со своими серверами в поиске, истории, дашборде, дрейфе и выгрузках; доступ к чужому серверу возвращает `403` без раскрытия данных. Может переводить задачи в работу и подавать заявки на исключения (без права согласования). |

### Вход в систему, Keycloak OIDC и режимы работы

- **Быстрый локальный старт (по умолчанию, `OIDC_ENABLED=false`, `AUTH_REQUIRED=false`):** `ISP_API_TOKEN` продолжает работать как bootstrap/сервисный токен для операций записи; локальная разработка без токена остаётся доступной.
- **Строгий режим и Keycloak OIDC (`OIDC_ENABLED=true` или `AUTH_REQUIRED=true`):** все операции чтения и записи требуют аутентификации (HttpOnly-сессия, OIDC Bearer JWT, сервисный токен или `ISP_API_TOKEN`).
- **Опциональный профиль Docker Compose `keycloak`:**
  ```bash
  # Задайте KEYCLOAK_ADMIN_PASSWORD и POSTGRES_PASSWORD в .env (см. .env.example)
  docker compose --profile keycloak up -d --build
  ```
  При запуске автоматически импортируется realm `isp` из `keycloak/realm-isp.json` с 5 ролями RBAC и клиентом `isp-platform` (без зашитых секретов). Поддерживаются срок действия сессии (`SESSION_TTL_MINUTES`), выход из системы (`POST /api/v1/auth/logout`) и немедленный отзыв сессий администратором (`POST /api/v1/admin/users/{id}/revoke-sessions`).
- **Сервисные учётные записи (`/api/v1/admin/service-accounts`):** отдельная запись для каждой интеграции с минимальными правами (например, `ansible-collector` только со scope `scans:ingest`). Токены хранятся в БД в виде SHA-256 хеша и показываются один раз при создании.

### Журнал действий (Audit Log)

- Append-only журнал (`GET /api/v1/audit-log`; `POST`/`PUT`/`PATCH`/`DELETE` запрещены — HTTP 405).
- Фиксирует входы (успешные и неудачные), выходы, создание и изменение пользователей и ролей, сервисные учётки, запуск и загрузку сканов, экспорт отчётов, полный цикл исключений и изменения политики SLA.
- Каждое событие содержит время в UTC, `actor_id`, `actor_role`, `action`, `object_type`, `object_id`, `result`, `request_id` (`X-Request-ID`) и очищенные от секретов детали.

### Жизненный цикл нарушений и SLA

- Статус задачи (`FindingCase`) хранится отдельно от результата проверки (`Finding`): `Open` → `In Progress` (при назначении исполнителя с комментарием) → `Pending Verification` → `Resolved` (только после подтверждения `PASS`), а также `Accepted Risk`, `False Positive` (обязательна причина и автор) и `Reopened` (при повторном `FAIL` с сохранением всей истории).
- Настраиваемая политика SLA (`GET/PUT /api/v1/policies/sla`): по умолчанию `Critical` — 24 часа, `High` — 7 дней, `Medium` — 30 дней, `Low` — 90 дней.
- Просроченные задачи (`GET /api/v1/findings/overdue`) и проверка эскалаций (`POST /api/v1/findings/sla/check`) фиксируют уведомления владельцу и эскалацию ответственному руководителю в `notification_events` (внешние каналы доставки планируются в v1.2).

### Согласование исключений из политик

- Заявка включает владельца ресурса, сервер, проверку, обоснование, компенсирующие меры, ссылку на Jira и назначенного согласующего.
- Самостоятельное согласование собственной заявки запрещено и в интерфейсе, и в API (`403 Forbidden` + запись `denied` в аудит-логе).
- Автоматическое истечение срока (`sync_exception_expirations`) прекращает действие исключения и возвращает сохраняющееся `FAIL`/`WARN`-нарушение в `Reopened`, а заблаговременные напоминания фиксируются для владельца и согласующего.
- В интерфейсе и API раздельно отображаются **фактический результат аудита** (`raw_score` / `raw_compliance_pct`) и **соответствие политике с учётом принятых рисков** (`effective_score` / `compliance_pct`).

---

## Быстрый старт

### Требования
- **Docker Compose:** Docker 24+, Docker Compose v2.20+.
- **Локальный запуск:** Python 3.12+, `pip` / `venv`.

### Вариант 1: Docker Compose (PostgreSQL 16 + Alembic)

```bash
git clone https://github.com/aidarshakirovr/infrastructure-security-platform.git
cd infrastructure-security-platform
cp .env.example .env
# Задайте реальные POSTGRES_PASSWORD и ISP_API_TOKEN в .env (openssl rand -hex 32)
docker compose up -d --build
```

Контейнер при запуске автоматически применяет миграции `alembic upgrade head` и поднимает панель на `http://127.0.0.1:8000` (только на localhost по умолчанию).

Проверка готовности:
```bash
curl -fsS http://127.0.0.1:8000/health
# {"status":"ok","version":"1.0.0"}
```

### Вариант 2: локальный запуск (SQLite)

```bash
git clone https://github.com/aidarshakirovr/infrastructure-security-platform.git
cd infrastructure-security-platform
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
export DATABASE_URL=sqlite:///./isp_local.db
alembic upgrade head
uvicorn isp_platform.main:app --host 127.0.0.1 --port 8000
```

После запуска откройте:
- Веб-панель: `http://127.0.0.1:8000/`
- Интерактивный OpenAPI (Swagger UI): `http://127.0.0.1:8000/docs`
- Схема OpenAPI (JSON): `http://127.0.0.1:8000/openapi.json`

### Основные переменные окружения

| Переменная | По умолчанию | Назначение |
|---|---|---|
| `APP_ENV` | `development` (`production` в Compose) | Режим работы; в `production` запись без `ISP_API_TOKEN` запрещена |
| `ISP_API_TOKEN` | *(пусто)* | Секрет для изменяющих API-операций (`X-API-Token` / `Bearer`) |
| `DATABASE_URL` | `sqlite:///./isp_local.db` | Строка подключения SQLAlchemy (PostgreSQL или SQLite) |
| `ALLOW_LOCAL_SCAN` | `true` (`false` в Compose) | Разрешить локальный запуск `POST /api/v1/scans/run` |
| `CORS_ALLOW_ORIGINS` | `http://127.0.0.1:8000,http://localhost:8000` | Список разрешённых Origin (без `*`) |
| `MAX_REQUEST_BODY_BYTES` | `2097152` (2 MiB) | Максимальный размер тела HTTP-запроса |
| `RATE_LIMIT_ENABLED` | `true` | Ограничение частоты запросов (read: 120/мин, write: 30/мин) |
| `ISP_TEST_DATABASE_URL` | *(пусто)* | Отдельная одноразовая БД PostgreSQL для интеграционных тестов |

---

## Демонстрационные данные

Чтобы открыть наполненную панель на пустой базе, загрузите демо-набор (15 учебных серверов на реальных результатах `linux-audit`):

```bash
# Для Docker Compose:
docker compose exec app python scripts/seed_demo.py

# Для локального запуска (пустая SQLite-база):
DATABASE_URL=sqlite:///./isp_demo.db alembic upgrade head
DATABASE_URL=sqlite:///./isp_demo.db python scripts/seed_demo.py
```

Скрипт идемпотентен: если в базе уже есть серверы или сканы, повторный запуск ничего не перезаписывает и не удаляет существующие данные и исключения ИБ. Чтобы начать с чистого листа, используйте отдельную новую базу данных.

---

## Пример работы с API

Загрузка отчёта `linux-audit` (`POST /api/v1/scans/ingest`):

```bash
curl -sS -X POST http://127.0.0.1:8000/api/v1/scans/ingest \
  -H "Content-Type: application/json" \
  -H "X-API-Token: $ISP_API_TOKEN" \
  -d '{
    "server": {"hostname": "app-01.prod", "environment": "production", "role": "app"},
    "report": {
      "tool": "linux-audit",
      "version": "1.0.0",
      "hostname": "app-01.prod",
      "results": [{
        "id": "SSH-01", "title": "PermitRootLogin", "category": "ssh",
        "cis": "5.2.10", "cis_title": "Ensure SSH root login is disabled",
        "severity": "critical", "status": "PASS",
        "found": "PermitRootLogin no", "remediation": "Set PermitRootLogin no"
      }]
    }
  }'
```

Ожидаемый ответ (`HTTP 201 Created`):

```json
{
  "id": 1,
  "server_id": 1,
  "hostname": "app-01.prod",
  "tool": "linux-audit",
  "version": "1.0.0",
  "raw_score": 100,
  "effective_score": 100,
  "total_checks": 1,
  "pass_count": 1,
  "fail_count": 0,
  "warn_count": 0,
  "skip_count": 0,
  "waived_count": 0
}
```

---

## Тестирование и изоляция тестовой БД

### Быстрый прогон (SQLite в памяти)
```bash
pytest --cov=isp_platform --cov-report=term-missing
```

### Интеграционный прогон на отдельном PostgreSQL 16
Тесты **никогда** не должны запускаться против рабочей БД. В `tests/db_isolation.py` встроена защита:
- сравниваются фактические цели `DATABASE_URL` и `ISP_TEST_DATABASE_URL` (включая синонимы `localhost`/`127.0.0.1`, драйверы и серверную идентичность PostgreSQL);
- на каждый прогон создаётся одноразовая схема `isp_test_<id>` с маркером принадлежности `_isp_test_owner`;
- перед `drop_all` и `DROP SCHEMA` подтверждается принадлежность схемы текущему запуску; при несовпадении очистка прерывается.

Подготовка ограниченной роли и отдельной тестовой БД (см. `scripts/postgres_test_role.sql`):
```bash
psql -U postgres -c "CREATE DATABASE isp_test_db;"
psql -U postgres -d isp_test_db -f scripts/postgres_test_role.sql
ISP_TEST_DATABASE_URL="postgresql+psycopg://isp_test_user:<pass>@127.0.0.1:5432/isp_test_db" pytest -v
```

---

## Резервное копирование и миграции

```bash
# Создание резервной копии PostgreSQL + SHA-256:
DATABASE_URL="postgresql://isp_user:<pass>@127.0.0.1:5432/isp_db" ./scripts/backup_postgres.sh ./backups

# Восстановление в отдельную пустую БД, накат миграций и сверка числа записей:
TARGET_DATABASE_URL="postgresql://isp_user:<pass>@127.0.0.1:5432/isp_restore_db" \
  ./scripts/restore_postgres.sh ./backups/isp_backup_<timestamp>.dump
```

---

## Зависимость `linux-audit`: фиксация, обновление и откат

В `requirements.txt` закреплён тег `linux-audit v1.0.0` вместе с контрольной суммой `#sha256=...`.
- **Примечание о стабильности архивов GitHub:** URL вида `/archive/refs/tags/*.tar.gz` формируются GitHub динамически и теоретически могут изменить байты при обновлении git/gzip на стороне GitHub. После публикации GitHub Release `v1.0.0` в `linux-audit` рекомендуется прикрепить собранный wheel (`linux_audit-1.0.0-py3-none-any.whl`) и перевести ссылку в `requirements.txt` на неизменяемый артефакт релиза с `#sha256=...`.
- **Обновление версии:** замените тег и `#sha256=` в `requirements.txt`, пересоберите образ и прогоните полный набор тестов (`pytest`) и проверки CI.
- **Откат:** верните предыдущий тег и `#sha256=` в `requirements.txt` (`git checkout`), переустановите зависимости и проверьте `linux-audit --version`.

---

## Ограничения, безопасность и планы развития

- **Границы проверок:** оценки платформы отражают результаты эвристических read-only проверок `linux-audit` и **не являются сертификацией или подтверждением полного соответствия CIS Benchmarks**. Часть проверок требует привилегий root (иначе получает статус `SKIP`).
- **Безопасность:** подробное описание активов, границ доверия и мер защиты приведено в [THREAT_MODEL.md](THREAT_MODEL.md) и [SECURITY.md](SECURITY.md).
- **История изменений:** [CHANGELOG.md](CHANGELOG.md).
- **Планы развития:**
  - **v1.1:** ролевой доступ (RBAC / OIDC / Keycloak), журнал действий (Audit Log), SLA по срокам устранения нарушений, согласование исключений без самосогласования.
  - **v1.2:** обновлённая веб-панель с графиками динамики, планировщик проверок и очередь задач, уведомления (Telegram, почта, Webhook, Prometheus/SIEM), экспорт отчётов в PDF/CSV/JSON.

## Связанные проекты и лицензия

- Движок проверок: [linux-audit](https://github.com/aidarshakirovr/linux-audit)
- Лицензия: [MIT](LICENSE). Автор: Aidar Shakirov.
