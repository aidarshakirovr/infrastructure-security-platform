"""Простая аутентификация операций записи по API-токену (ISP_API_TOKEN)."""

from __future__ import annotations

import hmac

from fastapi import HTTPException, Request, status

from isp_platform.config import settings

TOKEN_HEADER = "X-API-Token"  # noqa: S105
_PRODUCTION_ENVS = {"production", "prod"}


def _extract_token(request: Request) -> str:
    token = request.headers.get(TOKEN_HEADER, "").strip()
    if token:
        return token
    authorization = request.headers.get("Authorization", "")
    scheme, _, value = authorization.partition(" ")
    if scheme.lower() == "bearer":
        return value.strip()
    return ""


def is_production() -> bool:
    return settings.app_env.strip().lower() in _PRODUCTION_ENVS


def require_api_token(request: Request) -> None:
    """Зависимость для изменяющих эндпоинтов (ingest, run, исключения).

    - Если ISP_API_TOKEN задан, запрос должен передать его в заголовке
      ``X-API-Token`` или ``Authorization: Bearer <token>``.
    - Если токен не задан в production, запись запрещена.
    - Если токен не задан вне production (локальная разработка), запись разрешена.
    """
    configured = (settings.isp_api_token or "").strip()
    if configured.startswith("CHANGE_ME"):
        configured = ""
    if not configured:
        if is_production():
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Операции записи отключены: на сервере не задан ISP_API_TOKEN",
            )
        return

    provided = _extract_token(request)
    if not provided or not hmac.compare_digest(provided.encode("utf-8"), configured.encode("utf-8")):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Требуется действительный API-токен (заголовок X-API-Token)",
            headers={"WWW-Authenticate": "Bearer"},
        )
