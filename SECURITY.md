# Политика безопасности — Infrastructure Security Platform

## Область действия

Политика относится к коду веб-платформы (`isp_platform/`), миграциям Alembic, скриптам резервного копирования и восстановления, Dockerfile, Docker Compose, Ansible-сценариям и CI-конфигурации данного репозитория.

Движок проверок [linux-audit](https://github.com/aidarshakirovr/linux-audit) развивается и выпускается отдельно; слабые настройки, выявленные движком на проверяемом хосте, являются результатом аудита, а не уязвимостью платформы.

## Поддерживаемые версии

| Версия | Поддержка обновлений безопасности |
|---|---|
| `1.0.x` | Да |
| `< 1.0.0` | Нет (обновитесь до `1.0.0`) |

## Как сообщить об уязвимости

1. Создайте приватное обращение через [GitHub Security Advisories](https://github.com/aidarshakirovr/infrastructure-security-platform/security/advisories/new).
2. Не публикуйте детали уязвимости, PoC или случайно найденные секреты в публичных issues до согласования исправления.
3. Укажите версию платформы, шаги воспроизведения и оценку влияния.

## Реализованные базовые меры защиты (v1.0)

- **Аутентификация записи:** все изменяющие API-запросы (`POST`, `PATCH`, `DELETE`) в `APP_ENV=production` требуют действующий `ISP_API_TOKEN` (сравнение через `hmac.compare_digest`). Без заданного токена в production запись заблокирована (HTTP 503).
- **Валидация и лимиты:** проверка структуры и значений JSON-отчётов, ограничение размера HTTP-запроса (`MAX_REQUEST_BODY_BYTES`, HTTP 413), ограничение числа проверок в отчёте (`MAX_REPORT_RESULTS`, HTTP 422), защита от возврата внутренних стектрейсов.
- **HTTP-защита:** rate limiting (HTTP 429 + `Retry-After`), явный allowlist CORS (`CORS_ALLOW_ORIGINS`, без `*`), заголовки `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, `Content-Security-Policy`.
- **Контейнер и БД:** запуск приложения от непривилегированного пользователя (`isp`, UID 10001), `cap_drop: [ALL]`, `no-new-privileges: true`, внутренняя сеть для PostgreSQL без публикации порта наружу, миграции Alembic, резервное копирование и проверка восстановления.
- **Изоляция тестов:** защита от совпадения `ISP_TEST_DATABASE_URL` и `DATABASE_URL`, одноразовые схемы и проверка маркера принадлежности перед очисткой.

## Ротация секретов

### Замена `ISP_API_TOKEN`
1. Сгенерируйте новый токен: `openssl rand -hex 32`.
2. Обновите значение `ISP_API_TOKEN` в `.env` (или хранилище секретов) и в секретах Ansible / CI-агентов.
3. Перезапустите контейнер приложения: `docker compose up -d app`.
4. Убедитесь, что старый токен возвращает HTTP 401, а новый — HTTP 201 на тестовой загрузке.

### Замена `POSTGRES_PASSWORD`
1. Создайте резервную копию БД: `./scripts/backup_postgres.sh ./backups`.
2. Измените пароль роли в PostgreSQL: `ALTER USER isp_user WITH PASSWORD '<новый_пароль>';`.
3. Обновите `POSTGRES_PASSWORD` и `DATABASE_URL` в `.env`, затем перезапустите стек: `docker compose up -d`.
4. Проверьте `GET /health` (HTTP 200).
