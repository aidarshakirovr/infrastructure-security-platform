# Infrastructure Security Platform

[Быстрый старт](#быстрый-старт) · [Демо](#демонстрационные-данные) · [Панель](docs/dashboard.png)

[![CI](https://github.com/aidarshakirovr/infrastructure-security-platform/actions/workflows/ci.yml/badge.svg)](https://github.com/aidarshakirovr/infrastructure-security-platform/actions/workflows/ci.yml)
![Version](https://img.shields.io/badge/version-1.2.0-blue)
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
        M["Middleware:<br/>лимит размера (413) · rate limit (429)<br/>CORS allowlist · security headers"] --> AUTH["Проверка прав:<br/>RBAC / OIDC Keycloak /<br/>Service Tokens / API Token"]
        AUTH --> VAL["Валидация схемы,<br/>хронологии scanned_at,<br/>расчёт дрейфа и оценки"]
    end
    VAL -->|SQLAlchemy 2 + Alembic| DB[("PostgreSQL 16<br/>(или SQLite локально)")]
    DB --> UI["Веб-панель (/)<br/>и OpenAPI (/docs)"]
```

**Где проверяются права:**
- Изменяющие API-эндпоинты (кроме входа `POST /api/v1/auth/login` и выхода `POST /api/v1/auth/logout`) используют зависимость `require_permission(..., is_write=True)`: она проверяет субъект, необходимое право RBAC и CSRF для сессионных запросов. Например, для `POST /api/v1/scans/ingest` требуется право `scans:ingest`, для `POST /api/v1/scans/run` — `scans:run`.
- В `APP_ENV=production` (а также при включённых `AUTH_REQUIRED` или `OIDC_ENABLED`) защищённые API-запросы требуют аутентификацию и проверку разрешений. Поддерживаются сессии, OIDC Bearer, сервисные токены и настроенный bootstrap-токен. Отсутствующие или недействительные учётные данные приводят к `401`, недостаточные права — к `403`. Проверка состояния `/health` доступна отдельно. В режиме разработки локальный просмотр возможен для стенда.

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
  При запуске автоматически импортируется realm `isp` из `keycloak/realm-isp.json` с 5 ролями RBAC и клиентом `isp-platform` (без зашитых секретов).
  Порядок включения входа через Keycloak:
  1. В `.env` задайте `OIDC_ENABLED=true` (по умолчанию `false`, без этого `/api/v1/auth/oidc/login` отвечает `503`, а кнопка «Войти через Keycloak (OIDC)» в панели скрыта) и `KEYCLOAK_ADMIN_PASSWORD`.
  2. Если Keycloak опубликован не на порту 8080 (`KEYCLOAK_PORT`), укажите тот же порт в `OIDC_ISSUER_URL`, например `http://127.0.0.1:18080/realms/isp`. `OIDC_INTERNAL_ISSUER_URL=http://keycloak:8080/realms/isp` менять не нужно: внутри сети Compose Keycloak слушает порт 8080.
  3. Если платформа опубликована не на порту 8000 (`API_PORT`), укажите этот порт в `PUBLIC_BASE_URL` и `OIDC_REDIRECT_URI` и добавьте callback в Keycloak (см. абзац о `redirectUris` ниже).
  4. Пересоздайте контейнеры: `docker compose --profile keycloak up -d`.
  5. В импортированном realm `isp` нет пользователей (пароли не хранятся в репозитории). Создайте пользователя в консоли администратора Keycloak `http://127.0.0.1:8080/admin/` (вход под `KEYCLOAK_ADMIN` / `KEYCLOAK_ADMIN_PASSWORD`): realm `isp` → Users → Add user, задайте Username, Email, First name и Last name (без них Keycloak попросит заполнить профиль при первом входе), затем Credentials → Set password (Temporary: Off) и Role mapping → Assign role → одну из ролей realm `isp`: `administrator`, `security_analyst`, `security_auditor`, `read_only`, `infrastructure_owner`. Без роли realm пользователь не получит прав платформы.
  6. Откройте панель, нажмите «Войти» → «Войти через Keycloak (OIDC)», войдите созданным пользователем. После возврата в панель создаётся HttpOnly-сессия с ролью из Keycloak.
  7. Выход: кнопка «Выйти» завершает сессию платформы и перенаправляет браузер на endpoint выхода Keycloak (`/protocol/openid-connect/logout`), который завершает SSO-сессию и показывает страницу «You are logged out». Повторный вход через Keycloak снова запрашивает логин и пароль.
 В `redirectUris` клиента `isp-platform` зарегистрированы только callback-адреса для порта 8000 (`http://127.0.0.1:8000/api/v1/auth/oidc/callback` и `http://localhost:8000/api/v1/auth/oidc/callback`). Если платформа доступна на другом порту (например, `API_PORT=18000`), добавьте точный адрес `http://127.0.0.1:18000/api/v1/auth/oidc/callback` в Valid redirect URIs клиента в консоли Keycloak или в `keycloak/realm-isp.json` до импорта: Keycloak не поддерживает шаблоны вида `http://127.0.0.1:*/...` для порта. Поддерживаются срок действия сессии (`SESSION_TTL_MINUTES`), выход из системы (`POST /api/v1/auth/logout`) и немедленный отзыв сессий администратором (`POST /api/v1/admin/users/{id}/revoke-sessions`).
- **Сервисные учётные записи (`/api/v1/admin/service-accounts`):** отдельная запись для каждой интеграции с минимальными правами (например, `ansible-collector` только со scope `scans:ingest`). Токены хранятся в БД в виде SHA-256 хеша и показываются один раз при создании.

### Журнал действий (Audit Log)

- Append-only журнал (`GET /api/v1/audit-log`; `POST`/`PUT`/`PATCH`/`DELETE` запрещены — HTTP 405).
- Фиксирует входы (успешные и неудачные), выходы, создание и изменение пользователей и ролей, сервисные учётки, запуск и загрузку сканов, экспорт отчётов, полный цикл исключений и изменения политики SLA.
- Каждое событие содержит время в UTC, `actor_id`, `actor_role`, `action`, `object_type`, `object_id`, `result`, `request_id` (`X-Request-ID`) и очищенные от секретов детали.

### Жизненный цикл нарушений и SLA

- Статус задачи (`FindingCase`) хранится отдельно от результата проверки (`Finding`): `Open` → `In Progress` (при назначении исполнителя с комментарием) → `Pending Verification` → `Resolved` (только после подтверждения `PASS`), а также `Accepted Risk`, `False Positive` (обязательна причина и автор) и `Reopened` (при повторном `FAIL` с сохранением всей истории).
- Настраиваемая политика SLA (`GET/PUT /api/v1/policies/sla`): по умолчанию `Critical` — 24 часа, `High` — 7 дней, `Medium` — 30 дней, `Low` — 90 дней.
- Просроченные задачи (`GET /api/v1/findings/overdue`) и проверка эскалаций (`POST /api/v1/findings/sla/check`) фиксируют уведомления владельцу и эскалацию ответственному руководителю в `notification_events` и доставляются во внешние каналы (Telegram, Email, Webhook, Jira, SIEM Syslog/JSON).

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
# {"status":"ok","version":"1.2.0"}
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

Если в каталоге есть `.env` от Docker Compose, добавьте `APP_ENV=development` перед `alembic` и `uvicorn` (см. раздел «Демонстрационные данные»).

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

Для входа под демонстрационными пользователями (`admin`, `analyst`, `auditor`, `viewer`, `owner`) нужен пароль `ISP_DEMO_USER_PASS`: без него пользователи создаются без пароля, и войти через панель в режиме production нельзя. Значение `CHANGE_ME...` считается незаданным.

**Docker Compose.** Сервисы Compose работают в `APP_ENV=production`, а `scripts/seed_demo.py` в production запускаться отказывается, поэтому команда `docker compose exec app python scripts/seed_demo.py` завершится ошибкой «Загрузка демо-данных запрещена в production». Для демонстрационного стенда используйте отдельный одноразовый сервис `demo-seed` из `docker-compose.demo.yml`: он выполняет seed с `APP_ENV=development` только внутри себя, а работающие `app` и `worker` остаются в production.

```bash
# 1. В .env задайте пароль демо-пользователей (и снимите комментарий со строки):
#    ISP_DEMO_USER_PASS=<свой пароль>
# 2. Стек уже запущен (docker compose up -d --build), миграции применены.
# 3. Одноразовая загрузка демо-данных:
docker compose -f docker-compose.yml -f docker-compose.demo.yml run --rm --build demo-seed
```

После загрузки войдите в панель под `admin` с паролем из `ISP_DEMO_USER_PASS`. Не используйте демонстрационный стенд с реальными данными.

**Локальный запуск (пустая SQLite-база):**

```bash
APP_ENV=development DATABASE_URL=sqlite:///./isp_demo.db alembic upgrade head
APP_ENV=development DATABASE_URL=sqlite:///./isp_demo.db ISP_DEMO_USER_PASS=<свой пароль> python scripts/seed_demo.py
APP_ENV=development DATABASE_URL=sqlite:///./isp_demo.db uvicorn isp_platform.main:app --host 127.0.0.1 --port 8000
```

> **Внимание:** настройки читают файл `.env` из текущего каталога. Если в каталоге лежит `.env` от Docker Compose (вариант 1, `APP_ENV=production`), локальный запуск SQLite тоже получит `APP_ENV=production`: seed завершится ошибкой, а чтение API потребует аутентификацию. Явно задайте `APP_ENV=development` в команде (как выше) или запускайте локальный вариант в отдельном клоне без `.env`.

Скрипт идемпотентен: если в базе уже есть серверы или сканы, повторный запуск ничего не перезаписывает и не удаляет существующие данные и исключения ИБ. Чтобы начать с чистого листа, используйте отдельную новую базу данных.

---

## Пример работы с API

Загрузка сокращённого демонстрационного отчёта `linux-audit` (`POST /api/v1/scans/ingest`). Запускайте этот пример только на учебном стенде; флаг `is_demo` отделяет демонстрационные сканы от рабочих:

```bash
curl -sS -X POST http://127.0.0.1:8000/api/v1/scans/ingest \
  -H "Content-Type: application/json" \
  -H "X-API-Token: $ISP_API_TOKEN" \
  -d '{
    "server": {"hostname": "lab-01.demo", "environment": "stage", "role": "app"},
    "is_demo": true,
    "report": {
      "tool": "linux-audit",
      "version": "1.0.0",
      "hostname": "lab-01.demo",
      "results": [{
        "id": "SSH-18", "title": "Вход root по SSH запрещён", "category": "ssh",
        "cis": "5.1.20", "cis_title": "Ensure sshd PermitRootLogin is disabled",
        "severity": "critical", "status": "PASS",
        "found": "PermitRootLogin no", "remediation": "",
        "mitre": ["T1078.001", "T1021.004"],
        "mitre_names": ["Valid Accounts: Default Accounts", "Remote Services: SSH"]
      }]
    }
  }'
```

Пример сокращённого ответа (`HTTP 201 Created`) для одной успешной проверки. Идентификаторы зависят от состояния БД; полный формат ответа описан в OpenAPI:

```json
{
  "id": 1,
  "server_id": 1,
  "hostname": "lab-01.demo",
  "tool": "linux-audit",
  "version": "1.0.0",
  "raw_score": 100,
  "effective_score": 100,
  "total_checks": 1,
  "pass_count": 1,
  "fail_count": 0,
  "warn_count": 0,
  "skip_count": 0,
  "waived_count": 0,
  "is_demo": true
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
  - **v1.0–v1.2 реализованы:** изоляция тестовой БД, RBAC + Keycloak OIDC, журнал действий, SLA и согласование исключений, обновлённая веб-панель с трендами и MTTR, планировщик и очередь задач, уведомления/интеграции (Telegram, Email, Webhook, Jira, Prometheus/Grafana, SIEM) и экспорт отчётов PDF/CSV/JSON.

## Связанные проекты и лицензия

- Движок проверок: [linux-audit](https://github.com/aidarshakirovr/linux-audit)
- Лицензия: [MIT](LICENSE). Автор: Aidar Shakirov.

---

## Возможности v1.2 (Автоматизация, интеграции и отчёты)

### Панель мониторинга
- **Фильтры и периоды:** переключение периодов **7 / 30 / 90 дней**, разделение сред (**Production / Stage / Development**), отделение **рабочих отчётов от демо-данных** (`all` / `real` / `demo`), поиск по серверу и коду проверки.
- **Показатели и достоверность:** раздельные счётчики серверов, правил (`138`) и сканов, динамика оценки, **MTTR** с пояснением расчёта и размером выборки, явное различие между «Нет данных» и нулевым значением.
- **Интерфейс:** светлая и тёмная темы, адаптивная вёрстка для ПК и телефона, текстовое дублирование цветовых бейджей, переходы из проблемных серверов и топа нарушений к истории сервера и карточке нарушения.

### Планировщик, очередь задач и Ansible
- **Расписания и воркер:** сервис `worker` в `docker-compose.yml` (`python -m isp_platform.worker`, запускается после `app` healthcheck без гонки миграций), поддержка IANA часовых поясов (`Europe/Moscow`), повторные попытки с экспоненциальным backoff и сохранение причины окончательного отказа.
- **Защита от дублей и давность данных:** уникальный `run_id` для сканов (повторная доставка возвращает существующий скан с заголовком `X-ISP-Deduplicated: true`), контроль свежести серверов (`GET /api/v1/scheduler/freshness`).
- **Массовый сбор через Ansible:** `ansible/collect_audit.yml` с изоляцией сбоев по каждому узлу (`block/rescue`), чтобы ошибка одного хоста не останавливала обработку остальных.

### Уведомления, SIEM и мониторинг
- **Каналы (отключены по умолчанию):** Telegram, Email (SMTP), Webhook (HMAC-SHA256 `X-ISP-Signature-256`), Jira (идемпотентная привязка задачи к карточке нарушения без дублей) и SIEM (JSON HTTP / Syslog RFC 5424).
- **Конфиденциальность и SSRF-защита:** строгий allowlist полей (`GET /api/v1/integrations/siem-schema`, схема `isp.siem.v1`) исключает пароли, токены, cookies и внутренние конфиги; исходящие URL проверяются на SSRF; ошибки доставки сохраняются в журнале `GET /api/v1/integrations/deliveries`.
- **Prometheus и Grafana:** агрегированные метрики на `GET /metrics` (защищены правом `metrics:read`) и опциональный профиль `docker compose --profile monitoring up -d` (`monitoring/prometheus.yml`, дашборд Grafana).

  В production `/metrics` закрыт, поэтому Prometheus передаёт выделенный токен `ISP_METRICS_TOKEN`, который даёт только право `metrics:read` и не подходит для остальных API. Задайте в `.env` собственное значение (`openssl rand -hex 32`), отличное от `ISP_API_TOKEN`, затем запустите `docker compose --profile monitoring up -d`. При старте контейнер Prometheus записывает токен во временный файл `/tmp/isp-prometheus/metrics_token` и читает его через `credentials_file`; файл не хранится в репозитории, токен не выводится в логи. Если `ISP_METRICS_TOKEN` не задан, оставлен `CHANGE_ME...` или совпадает с `ISP_API_TOKEN`, target `isp-platform` будет DOWN (HTTP 401), а `/metrics` останется защищённым. Grafana: `http://127.0.0.1:3000` (логин `GRAFANA_ADMIN_USER` / `GRAFANA_ADMIN_PASSWORD`).

### Отчёты для двух аудиторий (PDF, CSV, JSON)
- **Управленческий отчёт** (`GET /api/v1/exports/reports/executive?format=pdf|csv|json`): общая оценка, ключевые риски, критические отклонения, выполнение SLA, согласованные исключения, динамика устранения и рекомендации по приоритетам.
- **Технический отчёт** (`GET /api/v1/exports/reports/technical?format=pdf|csv|json`): сервер, код проверки, категория, критичность, дата обнаружения, ответственный, фактическое vs ожидаемое состояние, рекомендация, CIS/MITRE и команда повторной проверки.
- **Защита выгрузки:** применяются права RBAC и фильтры, поддерживается кириллица в PDF (DejaVuSans), защита от CSV formula injection.
