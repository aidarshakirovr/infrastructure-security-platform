"""Настройки платформы из переменных окружения."""

from __future__ import annotations

from urllib.parse import urlsplit, urlunsplit

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_title: str = "Infrastructure Security Platform"
    app_env: str = "development"
    database_url: str = "sqlite:///./isp_local.db"
    api_host: str = "127.0.0.1"
    api_port: int = 8000
    allow_local_scan: bool = True
    # Bootstrap / сервисный токен для операций записи (и для администрирования при запуске).
    # Пусто = без токена вне production (если не включены OIDC_ENABLED / AUTH_REQUIRED).
    isp_api_token: str = ""
    # Автосоздание таблиц при старте (для SQLite/dev). В Docker/production используются миграции Alembic.
    auto_create_tables: bool = True

    # Аутентификация, сессии и Keycloak OIDC
    auth_required: bool = False
    local_auth_enabled: bool = True
    session_cookie_name: str = "isp_session"
    session_cookie_secure: bool = False
    session_ttl_minutes: int = 60

    oidc_enabled: bool = False
    oidc_issuer_url: str = ""
    oidc_internal_issuer_url: str = ""
    oidc_client_id: str = "isp-platform"
    oidc_client_secret: str = ""
    oidc_redirect_uri: str = "http://127.0.0.1:8000/api/v1/auth/oidc/callback"
    oidc_scopes: str = "openid profile email roles"

    # SLA и уведомления по умолчанию (переопределяются в БД через таблицу sla_policies)
    default_sla_critical_hours: int = 24
    default_sla_high_hours: int = 168
    default_sla_medium_hours: int = 720
    default_sla_low_hours: int = 2160
    default_escalation_manager: str = "sec-lead@example.local"
    default_exception_reminder_hours: int = 72

    # Безопасность HTTP / API
    cors_allow_origins: str = "http://127.0.0.1:8000,http://localhost:8000"
    max_request_body_bytes: int = 2_097_152  # 2 MiB
    max_report_results: int = 500
    rate_limit_enabled: bool = True
    rate_limit_read_per_minute: int = 120
    rate_limit_write_per_minute: int = 30

    @property
    def cors_origins_list(self) -> list[str]:
        origins = [item.strip() for item in self.cors_allow_origins.split(",") if item.strip()]
        # Никогда не разрешаем wildcard вместе с credentials
        return [o for o in origins if o != "*"]

    @property
    def effective_oidc_internal_issuer(self) -> str:
        return (self.oidc_internal_issuer_url or self.oidc_issuer_url).rstrip("/")

    def redacted_database_url(self) -> str:
        """Возвращает DATABASE_URL со скрытым паролем для безопасного логирования."""
        try:
            parts = urlsplit(self.database_url)
            if parts.password is None:
                return self.database_url
            netloc = parts.hostname or ""
            if parts.username:
                netloc = f"{parts.username}:***@{netloc}"
            if parts.port:
                netloc = f"{netloc}:{parts.port}"
            return urlunsplit((parts.scheme, netloc, parts.path, parts.query, parts.fragment))
        except Exception:
            return "<redacted>"


settings = Settings()
