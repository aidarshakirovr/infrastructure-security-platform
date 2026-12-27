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
    # Токен для операций записи (ingest, run, исключения). Пусто = без токена вне production.
    isp_api_token: str = ""
    # Автосоздание таблиц при старте (для SQLite/dev). В Docker/production используются миграции Alembic.
    auto_create_tables: bool = True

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
