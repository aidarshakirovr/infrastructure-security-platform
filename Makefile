PYTHON ?= python3
APP_PYTHON = $(if $(wildcard .venv/bin/python),.venv/bin/python,$(PYTHON))

.PHONY: help venv fixtures test isp-test list scan isp-run isp-seed clean

help:
	@echo "=== Infrastructure Security Platform (FastAPI + PostgreSQL) ==="
	@echo "make venv      - создать .venv и установить зависимости, включая linux-audit"
	@echo "make test      - прогнать тесты платформы (движок linux-audit берётся из установленного пакета)"
	@echo "make fixtures  - собрать учебные деревья tests/fixtures/{hardened,vulnerable}"
	@echo "make isp-seed  - заполнить локальную БД демонстрационными данными (DEMO; не в production)"
	@echo "                 Docker Compose: docker compose -f docker-compose.yml -f docker-compose.demo.yml run --rm --build demo-seed"
	@echo "make isp-run   - запустить веб-панель и REST API на http://127.0.0.1:8000"
	@echo ""
	@echo "=== CLI установленного пакета linux-audit ==="
	@echo "make list      - каталог проверок (138)"
	@echo "make scan      - аудит текущей системы (без root часть проверок будет SKIP)"

venv:
	$(PYTHON) -m venv .venv
	.venv/bin/pip install -q -r requirements.txt

fixtures:
	$(APP_PYTHON) demo/build_fixtures.py

test isp-test:
	@if [ ! -x .venv/bin/pytest ]; then $(MAKE) venv; fi
	.venv/bin/pytest -q

list:
	$(APP_PYTHON) -m linux_audit list

scan:
	$(APP_PYTHON) -m linux_audit scan --fail-on never

# Локальный запуск. Если рядом лежит .env от Docker Compose с APP_ENV=production, seed откажется работать:
# тогда выполните APP_ENV=development make isp-seed. Для Docker Compose используйте docker-compose.demo.yml.
isp-seed:
	$(APP_PYTHON) scripts/seed_demo.py

isp-run:
	$(APP_PYTHON) -m uvicorn isp_platform.main:app --host 127.0.0.1 --port 8000 --reload

clean:
	rm -rf .pytest_cache __pycache__ isp_platform/__pycache__
