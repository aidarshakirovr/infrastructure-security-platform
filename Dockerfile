FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

RUN apt-get update && \
    apt-get install -y --no-install-recommends fonts-dejavu-core && \
    rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY alembic.ini .
COPY alembic ./alembic
COPY isp_platform ./isp_platform
COPY scripts ./scripts
COPY demo ./demo
COPY tests/fixtures ./tests/fixtures
RUN python demo/build_fixtures.py && \
    chmod +x /app/scripts/docker_entrypoint.sh /app/scripts/backup_postgres.sh /app/scripts/restore_postgres.sh

RUN groupadd --gid 10001 isp && \
    useradd --uid 10001 --gid 10001 --create-home --shell /usr/sbin/nologin isp && \
    chown -R isp:isp /app

USER isp

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3)" || exit 1

ENTRYPOINT ["/app/scripts/docker_entrypoint.sh"]
