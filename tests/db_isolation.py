"""Изоляция тестовой базы данных и защита рабочих данных перед очисткой (Раздел 02)."""

from __future__ import annotations

import os
import re
import socket
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import create_engine, event, text
from sqlalchemy.engine import URL, Engine, make_url
from sqlalchemy.pool import StaticPool

from isp_platform.database import Base

_SCHEMA_RE = re.compile(r"^isp_test_[a-f0-9]{16}$")
_LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}


@dataclass(frozen=True)
class NormalizedTarget:
    backend: str
    host: str
    port: int | None
    database: str


def _canonical_backend(drivername: str) -> str:
    base = drivername.split("+", 1)[0].lower()
    if base in {"postgres", "postgresql"}:
        return "postgresql"
    return base


def _canonical_host(host: str | None) -> str:
    if not host:
        return "localhost"
    low = host.strip().lower()
    if low in _LOOPBACK_HOSTS:
        return "127.0.0.1"
    try:
        resolved = socket.gethostbyname(low)
        if resolved.startswith("127."):
            return "127.0.0.1"
        return resolved
    except OSError:
        return low


def normalize_db_target(raw_url: str) -> NormalizedTarget:
    """Нормализует строку подключения БД к фактической цели (бэкенд, хост, порт, база)."""
    try:
        url: URL = make_url(raw_url.strip())
    except Exception as exc:
        raise ValueError(f"Некорректный адрес подключения к БД: {exc}") from exc

    backend = _canonical_backend(url.drivername)
    if backend == "sqlite":
        db_part = url.database or ""
        if db_part in {"", ":memory:"}:
            return NormalizedTarget(backend="sqlite", host="local", port=None, database=":memory:")
        return NormalizedTarget(backend="sqlite", host="local", port=None, database=str(Path(db_part).resolve()))

    if backend == "postgresql":
        port = url.port or 5432
        db_name = (url.database or "").strip()
        if not db_name:
            raise ValueError("В адресе PostgreSQL не указано имя базы данных")
        return NormalizedTarget(
            backend="postgresql",
            host=_canonical_host(url.host),
            port=port,
            database=db_name,
        )

    return NormalizedTarget(
        backend=backend,
        host=_canonical_host(url.host),
        port=url.port,
        database=(url.database or "").strip(),
    )


def _fetch_pg_identity(raw_url: str) -> tuple[str, str, int, str] | None:
    """Возвращает фактическую идентичность PostgreSQL (db, server_addr, port, start_time) или None."""
    eng = create_engine(raw_url, pool_pre_ping=True)
    try:
        with eng.connect() as conn:
            row = conn.execute(
                text(
                    "SELECT current_database(), "
                    "COALESCE(inet_server_addr()::text, 'local'), "
                    "COALESCE(inet_server_port(), 0), "
                    "pg_postmaster_start_time()::text"
                )
            ).one()
            return (str(row[0]), str(row[1]), int(row[2]), str(row[3]))
    except Exception:
        return None
    finally:
        eng.dispose()


def ensure_distinct_from_runtime_db(test_url: str, runtime_url: str | None = None) -> None:
    """Запрещает запуск тестов, если тестовая БД совпадает с рабочей DATABASE_URL."""
    test_target = normalize_db_target(test_url)
    if test_target.backend == "sqlite" and test_target.database == ":memory:":
        return

    effective_runtime = (runtime_url if runtime_url is not None else os.environ.get("DATABASE_URL", "")).strip()
    if not effective_runtime:
        return

    runtime_target = normalize_db_target(effective_runtime)
    if test_target == runtime_target:
        raise RuntimeError(
            "Отказ запуска тестов: ISP_TEST_DATABASE_URL указывает на ту же базу данных, "
            f"что и DATABASE_URL ({test_target.backend}://{test_target.host}:{test_target.port}/{test_target.database})."
        )

    # Дополнительная проверка фактической идентичности серверов PostgreSQL
    # (на случай прокси, Docker-алиасов, DNS-синонимов или разных строк подключения).
    if test_target.backend == "postgresql" and runtime_target.backend == "postgresql":
        test_id = _fetch_pg_identity(test_url)
        runtime_id = _fetch_pg_identity(effective_runtime)
        if test_id is not None and runtime_id is not None and test_id == runtime_id:
            raise RuntimeError(
                "Отказ запуска тестов: ISP_TEST_DATABASE_URL и DATABASE_URL фактически "
                f"подключаются к одной и той же базе PostgreSQL ({test_id[0]})."
            )


class TestDatabaseGuard:
    """Одноразовое изолированное окружение БД на один прогон с проверкой принадлежности перед очисткой."""

    __test__ = False

    def __init__(self, test_url: str | None = None, runtime_url: str | None = None) -> None:
        raw = (test_url if test_url is not None else os.environ.get("ISP_TEST_DATABASE_URL", "")).strip()
        self.raw_url = raw
        self.runtime_url = runtime_url
        self.run_id = uuid.uuid4().hex[:16]
        self.schema_name: str | None = None
        self.engine: Engine | None = None
        self._is_postgres = False

    def setup(self) -> Engine:
        if not self.raw_url or self.raw_url.startswith("sqlite:///:memory:"):
            self._is_postgres = False
            self.engine = create_engine(
                "sqlite:///:memory:",
                connect_args={"check_same_thread": False},
                poolclass=StaticPool,
            )
            Base.metadata.create_all(bind=self.engine)
            return self.engine

        # Проверка корректности URL и отличия от рабочей БД ДО любых DDL-операций.
        target = normalize_db_target(self.raw_url)
        ensure_distinct_from_runtime_db(self.raw_url, self.runtime_url)

        if target.backend != "postgresql":
            raise RuntimeError(
                f"Для изолированных тестов поддерживаются только SQLite in-memory и PostgreSQL, получено: {target.backend}"
            )

        self._is_postgres = True
        self.schema_name = f"isp_test_{self.run_id}"
        assert _SCHEMA_RE.match(self.schema_name)

        # 1. Создаём одноразовую схему и маркер принадлежности текущего запуска.
        admin_engine = create_engine(self.raw_url, pool_pre_ping=True)
        try:
            with admin_engine.begin() as conn:
                conn.execute(text(f'CREATE SCHEMA "{self.schema_name}"'))
                conn.execute(
                    text(
                        f'CREATE TABLE "{self.schema_name}"."_isp_test_owner" ('
                        "run_id TEXT PRIMARY KEY, "
                        "owner_pid INTEGER NOT NULL, "
                        "created_at TIMESTAMPTZ NOT NULL"
                        ")"
                    )
                )
                conn.execute(
                    text(
                        f'INSERT INTO "{self.schema_name}"."_isp_test_owner" (run_id, owner_pid, created_at) '  # noqa: S608
                        "VALUES (:run_id, :pid, :created_at)"
                    ),
                    {
                        "run_id": self.run_id,
                        "pid": os.getpid(),
                        "created_at": datetime.now(timezone.utc),
                    },
                )
        finally:
            admin_engine.dispose()

        # 2. Создаём движок, привязанный строго к одноразовой схеме через search_path.
        schema = self.schema_name
        engine = create_engine(self.raw_url, pool_pre_ping=True)

        @event.listens_for(engine, "connect")
        def _set_search_path(dbapi_connection, _connection_record) -> None:
            cursor = dbapi_connection.cursor()
            try:
                cursor.execute(f'SET search_path TO "{schema}"')
            finally:
                cursor.close()
            dbapi_connection.commit()

        self.engine = engine
        Base.metadata.create_all(bind=self.engine)
        return self.engine

    def verify_ownership(self) -> None:
        """Подтверждает, что очищаемая схема принадлежит текущему тестовому запуску."""
        if not self._is_postgres or self.engine is None:
            return
        if not self.schema_name or not _SCHEMA_RE.match(self.schema_name) or self.schema_name == "public":
            raise RuntimeError(f"Отказ очистки: недопустимое имя тестовой схемы: {self.schema_name!r}")

        with self.engine.connect() as conn:
            current = conn.execute(text("SELECT current_schema()")).scalar()
            if current != self.schema_name:
                raise RuntimeError(
                    f"Отказ очистки: текущая схема ({current!r}) не совпадает с ожидаемой ({self.schema_name!r})."
                )
            marker = conn.execute(
                text(f'SELECT run_id FROM "{self.schema_name}"."_isp_test_owner" WHERE run_id = :run_id'),  # noqa: S608
                {"run_id": self.run_id},
            ).scalar()
            if marker != self.run_id:
                raise RuntimeError(
                    "Отказ очистки: маркер принадлежности _isp_test_owner не найден или не совпадает с текущим запуском."
                )

    def cleanup(self) -> None:
        """Удаляет только объекты текущего одноразового прогона после проверки принадлежности."""
        if self.engine is None:
            return
        try:
            if self._is_postgres:
                self.verify_ownership()
                Base.metadata.drop_all(bind=self.engine)
                assert self.schema_name is not None
                with self.engine.begin() as conn:
                    conn.execute(text(f'DROP SCHEMA IF EXISTS "{self.schema_name}" CASCADE'))
            else:
                Base.metadata.drop_all(bind=self.engine)
        finally:
            self.engine.dispose()
            self.engine = None
