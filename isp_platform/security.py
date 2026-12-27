"""Middleware безопасности HTTP/API: Request-ID, лимиты размера, rate limiting, заголовки, маскирование секретов."""

from __future__ import annotations

import logging
import re
import threading
import time
import uuid
from collections import defaultdict, deque

from fastapi import Request
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import Response

from isp_platform.config import settings

_WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
_DOCS_PATHS = {"/docs", "/redoc", "/openapi.json"}
_SECRET_RE = re.compile(
    r'(?i)(authorization|x-api-token|isp_api_token|password|passwd|secret|client_secret|id_token|access_token)([:=\s]+)([^\s,;"\x27]+)'
)


class SecretMaskingFilter(logging.Filter):
    """Скрывает возможные секреты (токены, пароли, URL-учётки) в записях лога."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = _SECRET_RE.sub(r"\1\2***", record.msg)
        return True


class RequestIdMiddleware(BaseHTTPMiddleware):
    """Присваивает каждому HTTP-запросу уникальный X-Request-ID для корреляции в журнале действий."""

    async def dispatch(self, request: Request, call_next) -> Response:
        incoming = request.headers.get("X-Request-ID", "").strip()
        if incoming and len(incoming) <= 64 and re.fullmatch(r"[A-Za-z0-9._-]+", incoming):
            req_id = incoming
        else:
            req_id = uuid.uuid4().hex
        request.state.request_id = req_id
        response = await call_next(request)
        response.headers.setdefault("X-Request-ID", req_id)
        return response


class RequestSizeLimitMiddleware(BaseHTTPMiddleware):
    """Ограничивает максимальный размер тела HTTP-запроса (HTTP 413)."""

    async def dispatch(self, request: Request, call_next) -> Response:
        limit = settings.max_request_body_bytes
        if limit > 0 and request.method in _WRITE_METHODS:
            content_length = request.headers.get("content-length")
            if content_length:
                try:
                    if int(content_length) > limit:
                        return JSONResponse(
                            status_code=413,
                            content={"detail": f"Размер запроса превышает допустимый лимит ({limit} байт)"},
                        )
                except ValueError:
                    return JSONResponse(
                        status_code=400,
                        content={"detail": "Некорректный заголовок Content-Length"},
                    )
            body = await request.body()
            if len(body) > limit:
                return JSONResponse(
                    status_code=413,
                    content={"detail": f"Размер запроса превышает допустимый лимит ({limit} байт)"},
                )
        return await call_next(request)


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Добавляет базовые HTTP-заголовки безопасности ко всем ответам."""

    async def dispatch(self, request: Request, call_next) -> Response:
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        if request.url.path in _DOCS_PATHS:
            csp = (
                "default-src 'self'; "
                "img-src 'self' data: https://fastapi.tiangolo.com; "
                "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
                "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
                "frame-ancestors 'none'; base-uri 'self'"
            )
        else:
            csp = (
                "default-src 'self'; "
                "img-src 'self' data:; "
                "style-src 'self' 'unsafe-inline'; "
                "script-src 'self'; "
                "frame-ancestors 'none'; "
                "base-uri 'self'; "
                "form-action 'self'"
            )
        response.headers.setdefault("Content-Security-Policy", csp)
        return response


class RateLimiter:
    """In-memory скользящее окно ограничения частоты запросов по IP и типу операции."""

    def __init__(self, window_seconds: float = 60.0) -> None:
        self.window_seconds = window_seconds
        self._lock = threading.Lock()
        self._buckets: dict[tuple[str, str], deque[float]] = defaultdict(deque)

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()

    def check(self, client_key: str, bucket: str, limit: int) -> tuple[bool, int]:
        if limit <= 0:
            return True, 0
        now = time.monotonic()
        cutoff = now - self.window_seconds
        key = (client_key, bucket)
        with self._lock:
            q = self._buckets[key]
            while q and q[0] <= cutoff:
                q.popleft()
            if len(q) >= limit:
                retry_after = max(1, int(self.window_seconds - (now - q[0])) + 1)
                return False, retry_after
            q.append(now)
            return True, 0


rate_limiter = RateLimiter(window_seconds=60.0)


class RateLimitMiddleware(BaseHTTPMiddleware):
    """Ограничивает частоту запросов к API (HTTP 429 с Retry-After)."""

    async def dispatch(self, request: Request, call_next) -> Response:
        if not settings.rate_limit_enabled or request.url.path == "/health" or request.url.path.startswith("/static/"):
            return await call_next(request)

        client_ip = request.client.host if request.client else "unknown"
        is_write = request.method in _WRITE_METHODS
        bucket = "write" if is_write else "read"
        limit = settings.rate_limit_write_per_minute if is_write else settings.rate_limit_read_per_minute

        allowed, retry_after = rate_limiter.check(client_ip, bucket, limit)
        if not allowed:
            return JSONResponse(
                status_code=429,
                content={"detail": "Превышен лимит частоты запросов. Повторите попытку позже."},
                headers={"Retry-After": str(retry_after)},
            )
        return await call_next(request)
