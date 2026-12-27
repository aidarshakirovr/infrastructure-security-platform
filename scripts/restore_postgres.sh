#!/usr/bin/env bash
# Восстановление резервной копии PostgreSQL в целевую пустую базу,
# прогон миграций Alembic и сверка количества записей.
# Использование:
#   TARGET_DATABASE_URL="postgresql://user:pass@host:5432/isp_restore_db" \
#     ./scripts/restore_postgres.sh /path/to/isp_backup.dump

set -euo pipefail

DUMP_FILE="${1:?Укажите путь к файлу резервной копии (.dump)}"
TARGET_URL="${TARGET_DATABASE_URL:?Задайте TARGET_DATABASE_URL}"

if [[ ! -f "$DUMP_FILE" ]]; then
  echo "Ошибка: файл резервной копии не найден: $DUMP_FILE" >&2
  exit 1
fi

if [[ -f "${DUMP_FILE}.sha256" ]]; then
  sha256sum -c "${DUMP_FILE}.sha256"
fi

PG_URL="${TARGET_URL/postgresql+psycopg:/postgresql:}"
SQLA_URL="${PG_URL/postgresql:/postgresql+psycopg:}"

# Фильтруем SET transaction_timeout для совместимости клиента pg_dump 17+ с сервером PostgreSQL 16.
pg_restore --no-owner --no-privileges --file=- "$DUMP_FILE" \
  | grep -v '^SET transaction_timeout' \
  | psql "$PG_URL" -v ON_ERROR_STOP=1 -q

if command -v alembic >/dev/null 2>&1; then
  DATABASE_URL="$SQLA_URL" alembic upgrade head
elif [[ -n "${PYTHON:-}" ]]; then
  DATABASE_URL="$SQLA_URL" "$PYTHON" -m alembic upgrade head
fi

echo "Количество записей после восстановления:"
psql "$PG_URL" -v ON_ERROR_STOP=1 -At -c "
SELECT 'servers=' || count(*) FROM servers
UNION ALL SELECT 'scans=' || count(*) FROM scans
UNION ALL SELECT 'findings=' || count(*) FROM findings
UNION ALL SELECT 'drift_events=' || count(*) FROM drift_events
UNION ALL SELECT 'policy_exceptions=' || count(*) FROM policy_exceptions;
"
