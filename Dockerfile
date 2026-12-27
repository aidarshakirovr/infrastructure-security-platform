FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY linux-audit ./linux-audit
COPY linux_audit ./linux_audit
COPY isp_platform ./isp_platform
COPY scripts ./scripts
COPY demo ./demo
COPY tests/fixtures ./tests/fixtures
RUN python demo/build_fixtures.py

RUN useradd --create-home --shell /bin/bash isp && \
    chown -R isp:isp /app

USER isp

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3)" || exit 1

CMD ["uvicorn", "isp_platform.main:app", "--host", "0.0.0.0", "--port", "8000"]
