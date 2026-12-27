#!/usr/bin/env bash
# Резервное копирование PostgreSQL в custom-формат с контрольной суммой SHA-256.
# Использование:
#   DATABASE_URL="postgresql://user:pass@host:5432/isp_db" ./scripts/backup_postgres.sh [output_dir]
#   или через стандартные переменные PGHOST/PGPORT/PGDATABASE/PGUSER/PGPASSWORD.

set -euo pipefail

OUT_DIR="${1:-./backups}"
mkdir -p "$OUT_DIR"
chmod 700 "$OUT_DIR"

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_FILE="$OUT_DIR/isp_backup_${STAMP}.dump"

if [[ -n "${DATABASE_URL:-}" ]]; then
  PG_URL="${DATABASE_URL/postgresql+psycopg:/postgresql:}"
  pg_dump --format=custom --no-owner --no-privileges --file="$OUT_FILE" "$PG_URL"
else
  pg_dump --format=custom --no-owner --no-privileges --file="$OUT_FILE"
fi

chmod 600 "$OUT_FILE"
sha256sum "$OUT_FILE" > "${OUT_FILE}.sha256"
echo "Резервная копия создана: $OUT_FILE"
echo "SHA-256: $(cut -d' ' -f1 "${OUT_FILE}.sha256")"
