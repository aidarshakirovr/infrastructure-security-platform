from __future__ import annotations

import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from linux_audit.engine import run_scan
from linux_audit.host import Host

from demo.build_fixtures import build_common
from isp_platform import models  # noqa: F401
from isp_platform.database import get_db
from isp_platform.main import create_app
from isp_platform.security import rate_limiter
from tests.db_isolation import TestDatabaseGuard


@pytest.fixture(scope="session")
def fixture_root(tmp_path_factory: pytest.TempPathFactory) -> Path:
    # Git не сохраняет все биты прав доступа, которые проверяет аудит.
    root = tmp_path_factory.mktemp("hosts")
    for name, hardened in (("hardened", True), ("vulnerable", False)):
        base = root / name
        base.mkdir()
        build_common(base, hardened=hardened)
    return root


@pytest.fixture(scope="session")
def hardened_host(fixture_root: Path) -> Host:
    return Host(root=str(fixture_root / "hardened"))


@pytest.fixture(scope="session")
def vulnerable_host(fixture_root: Path) -> Host:
    return Host(root=str(fixture_root / "vulnerable"))


@pytest.fixture(scope="session")
def hardened_report(hardened_host):
    return run_scan(hardened_host)


@pytest.fixture(scope="session")
def vulnerable_report(vulnerable_host):
    return run_scan(vulnerable_host)


@pytest.fixture(scope="session")
def all_ids(hardened_report):
    return [r.id for r in hardened_report.results]


@pytest.fixture(autouse=True)
def _isolate_platform_settings():
    """Тесты не должны зависеть от локального .env (APP_ENV, ISP_API_TOKEN, лимиты)."""
    from isp_platform.config import settings

    saved = (
        settings.app_env,
        settings.isp_api_token,
        settings.allow_local_scan,
        settings.auto_create_tables,
        settings.rate_limit_enabled,
        settings.rate_limit_read_per_minute,
        settings.rate_limit_write_per_minute,
        settings.max_request_body_bytes,
        settings.max_report_results,
        settings.cors_allow_origins,
        settings.auth_required,
        settings.oidc_enabled,
        settings.local_auth_enabled,
    )
    settings.app_env = "development"
    settings.isp_api_token = ""
    settings.allow_local_scan = True
    settings.auto_create_tables = False
    settings.rate_limit_enabled = False
    settings.rate_limit_read_per_minute = 120
    settings.rate_limit_write_per_minute = 30
    settings.max_request_body_bytes = 2_097_152
    settings.max_report_results = 500
    settings.cors_allow_origins = "http://127.0.0.1:8000,http://localhost:8000"
    settings.auth_required = False
    settings.oidc_enabled = False
    settings.local_auth_enabled = True
    rate_limiter.reset()
    try:
        yield
    finally:
        (
            settings.app_env,
            settings.isp_api_token,
            settings.allow_local_scan,
            settings.auto_create_tables,
            settings.rate_limit_enabled,
            settings.rate_limit_read_per_minute,
            settings.rate_limit_write_per_minute,
            settings.max_request_body_bytes,
            settings.max_report_results,
            settings.cors_allow_origins,
            settings.auth_required,
            settings.oidc_enabled,
            settings.local_auth_enabled,
        ) = saved
        rate_limiter.reset()


@pytest.fixture()
def client():
    guard = TestDatabaseGuard()
    engine = guard.setup()
    TestingSessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)

    app = create_app()

    def override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    try:
        with TestClient(app) as tc:
            yield tc
    finally:
        guard.cleanup()
