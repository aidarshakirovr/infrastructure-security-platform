"""Точка входа FastAPI приложения Infrastructure Security Platform."""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import text
from sqlalchemy.orm import Session

from isp_platform import __version__
from isp_platform.config import settings
from isp_platform.database import get_db, init_db
from isp_platform.routers import dashboard, drift, exceptions, findings, scans, servers

STATIC_DIR = Path(__file__).resolve().parent / "static"


@asynccontextmanager
async def lifespan(_app: FastAPI):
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

    app.include_router(dashboard.router)
    app.include_router(servers.router)
    app.include_router(scans.router)
    app.include_router(findings.router)
    app.include_router(drift.router)
    app.include_router(exceptions.router)

    if STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.get("/health", tags=["system"])
    def health(db: Session = Depends(get_db)) -> dict:
        db.execute(text("SELECT 1"))
        return {"status": "ok", "version": __version__}

    @app.get("/", include_in_schema=False)
    def index():
        return FileResponse(STATIC_DIR / "index.html")

    return app


app = create_app()
