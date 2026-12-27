#!/usr/bin/env bash
set -euo pipefail

if [[ "${RUN_MIGRATIONS:-true}" == "true" ]]; then
  alembic upgrade head
fi

exec uvicorn isp_platform.main:app --host "${API_HOST:-0.0.0.0}" --port "${API_PORT:-8000}"
