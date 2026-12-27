# История изменений — Infrastructure Security Platform

Формат основан на [Keep a Changelog](https://keepachangelog.com/ru/1.1.0/), проект использует [Semantic Versioning](https://semver.org/lang/ru/).

## [1.0.0] - 2026-12-27

### API
- Добавлена строгая валидация входящих отчётов `linux-audit` (структура, допустимые `status` и `severity`, лимит числа проверок `MAX_REPORT_RESULTS`).
- Добавлены лимит размера HTTP-запроса (`MAX_REQUEST_BODY_BYTES`, HTTP 413), ограничение частоты запросов (`RateLimitMiddleware`, HTTP 429 + `Retry-After`), заголовки безопасности (CSP, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`) и allowlist CORS (`CORS_ALLOW_ORIGINS`).
- Добавлены глобальные обработчики ошибок без возврата стектрейсов и корректный ответ `503` на `/health` при недоступности БД.
- Повышена устойчивость одновременной доставки отчётов при конкурентном создании записи сервера.

### CLI и скрипты
- Добавлены скрипты резервного копирования и восстановления PostgreSQL с проверкой SHA-256 и сверкой числа строк (`scripts/backup_postgres.sh`, `scripts/restore_postgres.sh`).
- Добавлен SQL-скрипт настройки ограниченной тестовой роли PostgreSQL (`scripts/postgres_test_role.sql`).
- Добавлен `scripts/docker_entrypoint.sh`, выполняющий `alembic upgrade head` перед запуском Uvicorn.

### Схема данных и БД
- Подключены миграции Alembic (`alembic.ini`, `alembic/env.py`, базовая идемпотентная миграция `0001_initial_schema`, совместимая с существующими БД, созданными через `create_all`).
- Реализована полная изоляция тестовой БД (`tests/db_isolation.py`): одноразовая схема на каждый прогон PostgreSQL, сравнение фактических целей `DATABASE_URL` и `ISP_TEST_DATABASE_URL`, проверка маркера принадлежности перед `drop_all`.

### Безопасность, зависимости и CI
- Закреплена зависимость `linux-audit v1.0.0` с проверкой SHA-256 архива.
- Обновлены FastAPI (`0.169.0`), Starlette (`1.11.2`), `python-multipart` (`0.0.37`), `pytest` (`9.2.0`), добавлен `httpx2` (`2.18.2`): устранены уязвимости `pip-audit` и предупреждение `BlockingPortal`.
- Расширен CI: `ruff`, `mypy`, `pytest` + `coverage.py`, `bandit`, `pip-audit`, `gitleaks`, `trivy`, генерация CycloneDX SBOM через `syft`, Dependabot, минимальные права jobs и закрепление внешних GitHub Actions по полному SHA коммита.
- Добавлена модель угроз (`THREAT_MODEL.md`) и актуализирована политика безопасности (`SECURITY.md`).

## [0.1.0] - 2026-12-27

### Добавлено
- Первый MVP веб-платформы поверх движка `linux-audit`: FastAPI, SQLAlchemy 2, PostgreSQL 16 / SQLite, веб-панель без тяжёлого фронтенда, история сканов, дрейф конфигураций, временные исключения, Ansible-сценарий сбора и демонстрационные фикстуры.
- Исправлены безопасная идемпотентная загрузка демо (удалён `--reset`), проверка хронологии отчётов и подсчёт устранённых нарушений (`FAIL -> WARN` не считается полным устранением).
