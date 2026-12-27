PYTHON ?= python3

.PHONY: help test list scan demo reports clean venv isp-run isp-seed isp-test

help:
	@echo "=== linux-audit CLI (zero dependencies) ==="
	@echo "make test      - прогнать все тесты (linux-audit + ISP API)"
	@echo "make scan      - аудит текущей системы (без root часть проверок будет SKIP)"
	@echo "make demo      - прогон по фикстурам hardened и vulnerable, отчёты в docs/proof"
	@echo "make list      - каталог проверок (138)"
	@echo ""
	@echo "=== Infrastructure Security Platform (FastAPI + PostgreSQL) ==="
	@echo "make isp-seed  - заполнить локальную БД демонстрационными данными (DEMO)"
	@echo "make isp-run   - запустить веб-панель и REST API на http://127.0.0.1:8000"

venv:
	$(PYTHON) -m venv .venv
	.venv/bin/pip install -q -r requirements.txt

test isp-test:
	@if [ ! -x .venv/bin/pytest ]; then $(MAKE) venv; fi
	PYTHONPATH=. .venv/bin/pytest -q

list:
	$(PYTHON) -m linux_audit list

scan:
	$(PYTHON) -m linux_audit scan --json docs/proof/local.json --html docs/proof/local.html --fail-on never

demo reports:
	@mkdir -p docs/proof
	$(PYTHON) demo/build_fixtures.py
	$(PYTHON) -m linux_audit scan --root tests/fixtures/hardened --json docs/proof/hardened.json --html docs/proof/hardened.html --fix-script docs/proof/hardened-fix.sh --fail-on never
	$(PYTHON) -m linux_audit scan --root tests/fixtures/vulnerable --json docs/proof/vulnerable.json --html docs/proof/vulnerable.html --fix-script docs/proof/vulnerable-fix.sh --fail-on never
	$(PYTHON) -m linux_audit diff docs/proof/vulnerable.json docs/proof/hardened.json --html docs/proof/diff.html

isp-seed:
	$(PYTHON) scripts/seed_demo.py --reset

isp-run:
	uvicorn isp_platform.main:app --host 127.0.0.1 --port 8000 --reload

clean:
	rm -rf .pytest_cache __pycache__ linux_audit/__pycache__ linux_audit/checks/__pycache__ linux_audit/reports/__pycache__ isp_platform/__pycache__
