"""Точка входа FastAPI приложения Infrastructure Security Platform."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from isp_platform import __version__
from isp_platform.config import settings
from isp_platform.database import get_db, init_db
from isp_platform.routers import dashboard, drift, exceptions, findings, scans, servers
from isp_platform.security import (
    RateLimitMiddleware,
    RequestSizeLimitMiddleware,
    SecretMaskingFilter,
    SecurityHeadersMiddleware,
)

STATIC_DIR = Path(__file__).resolve().parent / "static"

logger = logging.getLogger("isp_platform")
if not any(isinstance(f, SecretMaskingFilter) for f in logger.filters):
    logger.addFilter(SecretMaskingFilter())


@asynccontextmanager
async def lifespan(_app: FastAPI):
    if settings.auto_create_tables:
        init_db()
    yield


def create_app() -> FastAPI:
    app = FastAPI(
        title=settings.app_title,
        version=__version__,
        description=(
            "Платформа контроля защищённости Linux-инфраструктуры поверх linux-audit: "
            "CIS-ориентированные проверки, контроль дрейфа конфигураций, "
            "управление временными исключениями, история проверок и рекомендации по устранению."
        ),
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins_list,
        allow_credentials=False,
        allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Content-Type", "X-API-Token", "Authorization"],
    )
    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(RateLimitMiddleware)
    app.add_middleware(RequestSizeLimitMiddleware)

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(_request: Request, exc: RequestValidationError) -> JSONResponse:
        errors = []
        for err in exc.errors():
            errors.append(
                {
                    "loc": list(err.get("loc", ())),
                    "msg": str(err.get("msg", "Ошибка валидации")),
                    "type": str(err.get("type", "value_error")),
                }
            )
        return JSONResponse(
            status_code=422,
            content={"detail": "Ошибка валидации входных данных", "errors": errors},
        )

    @app.exception_handler(SQLAlchemyError)
    async def db_exception_handler(_request: Request, exc: SQLAlchemyError) -> JSONResponse:
        logger.error("Ошибка базы данных: %s", type(exc).__name__)
        return JSONResponse(
            status_code=503,
            content={"detail": "База данных временно недоступна"},
        )

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(_request: Request, exc: Exception) -> JSONResponse:
        logger.error("Необработанная ошибка приложения: %s", type(exc).__name__)
        return JSONResponse(
            status_code=500,
            content={"detail": "Внутренняя ошибка сервера"},
        )

    app.include_router(dashboard.router)
    app.include_router(servers.router)
    app.include_router(scans.router)
    app.include_router(findings.router)
    app.include_router(drift.router)
    app.include_router(exceptions.router)

    if STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.get("/health", tags=["system"])
    def health(db: Session = Depends(get_db)):
        try:
            db.execute(text("SELECT 1"))
        except SQLAlchemyError as exc:
            logger.error("Проверка /health не прошла: %s", type(exc).__name__)
            return JSONResponse(
                status_code=503,
                content={"status": "error", "detail": "База данных недоступна", "version": __version__},
            )
        return {"status": "ok", "version": __version__}

    @app.get("/", include_in_schema=False)
    def index():
        return FileResponse(STATIC_DIR / "index.html")

    return app


app = create_app()
