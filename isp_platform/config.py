"""Настройки платформы из переменных окружения."""

from __future__ import annotations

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
    api_host: str = "0.0.0.0"
    api_port: int = 8000
    allow_local_scan: bool = True
    # Токен для операций записи (ingest, run, исключения). Пусто = без токена вне production.
    isp_api_token: str = ""


settings = Settings()
