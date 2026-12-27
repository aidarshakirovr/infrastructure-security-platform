"""Тесты изоляции тестовой БД и защиты рабочих данных (Раздел 02)."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from sqlalchemy import create_engine, text

from tests.db_isolation import TestDatabaseGuard, ensure_distinct_from_runtime_db, normalize_db_target


def test_invalid_database_url_fails_before_touching_tables():
    guard = TestDatabaseGuard(test_url="not-a-valid-url://??", runtime_url="")
    with pytest.raises(ValueError):
        guard.setup()


def test_same_target_detection_for_different_url_strings():
    # Разные строки, ведущие к одной PostgreSQL БД (localhost vs 127.0.0.1, драйвер, порт по умолчанию, query)
    with pytest.raises(RuntimeError, match="указывает на ту же базу данных"):
        ensure_distinct_from_runtime_db(
            test_url="postgresql+psycopg://isp_user:pass@127.0.0.1:5432/isp_db",
            runtime_url="postgresql://isp_user:pass@localhost/isp_db?sslmode=prefer",
        )

    # Разные имена баз на одном сервере — допустимо
    ensure_distinct_from_runtime_db(
        test_url="postgresql+psycopg://isp_test_user:pass@127.0.0.1:5432/isp_test_db",
        runtime_url="postgresql+psycopg://isp_user:pass@127.0.0.1:5432/isp_db",
    )


def test_same_target_detection_for_sqlite_file_paths(tmp_path: Path):
    db_file = tmp_path / "runtime.db"
    url_a = f"sqlite:///{db_file}"
    url_b = f"sqlite:///{tmp_path / '.' / 'runtime.db'}"
    with pytest.raises(RuntimeError, match="указывает на ту же базу данных"):
        ensure_distinct_from_runtime_db(test_url=url_a, runtime_url=url_b)


def test_sentinel_row_survives_refused_same_target_and_isolated_run(tmp_path: Path):
    # Создаём «учебную рабочую» БД с контрольной записью
    sentinel_db = tmp_path / "sentinel_prod.db"
    sentinel_url = f"sqlite:///{sentinel_db}"
    eng = create_engine(sentinel_url)
    try:
        with eng.begin() as conn:
            conn.execute(text("CREATE TABLE sentinel (id INTEGER PRIMARY KEY, marker TEXT NOT NULL)"))
            conn.execute(text("INSERT INTO sentinel (id, marker) VALUES (1, 'DO_NOT_TOUCH')"))

        # Попытка запустить TestDatabaseGuard на тот же URL, что и DATABASE_URL, должна остановиться до DDL
        guard_bad = TestDatabaseGuard(test_url=sentinel_url, runtime_url=sentinel_url)
        with pytest.raises(RuntimeError, match="указывает на ту же базу данных"):
            guard_bad.setup()

        # Обычный тестовый прогон (SQLite in-memory) не затрагивает отдельную БД
        guard_ok = TestDatabaseGuard(test_url="", runtime_url=sentinel_url)
        guard_ok.setup()
        guard_ok.cleanup()

        # Контрольная запись цела
        with eng.connect() as conn:
            val = conn.execute(text("SELECT marker FROM sentinel WHERE id = 1")).scalar()
            assert val == "DO_NOT_TOUCH"
    finally:
        eng.dispose()


def test_postgres_disposable_schema_ownership_and_sentinel():
    """На PostgreSQL проверяем: одноразовая схема, отказ при потере маркера и сохранность контрольной записи."""
    pg_url = os.environ.get("ISP_TEST_DATABASE_URL", "").strip()
    if not pg_url or normalize_db_target(pg_url).backend != "postgresql":
        pytest.skip("Требуется PostgreSQL в ISP_TEST_DATABASE_URL")

    # Проверяем, что отказ при совпадении целей срабатывает до изменения таблиц
    guard_same = TestDatabaseGuard(test_url=pg_url, runtime_url=pg_url)
    with pytest.raises(RuntimeError, match="указывает на ту же базу данных"):
        guard_same.setup()

    # Создаём одноразовое окружение и проверяем защиту ownership перед drop_all
    guard = TestDatabaseGuard(test_url=pg_url, runtime_url="")
    engine = guard.setup()
    try:
        assert guard.schema_name is not None
        assert guard.schema_name.startswith("isp_test_")
        guard.verify_ownership()

        # Если маркер повреждён/не совпадает — verify_ownership обязан остановить очистку
        original_run_id = guard.run_id
        guard.run_id = "0000000000000000"
        with pytest.raises(RuntimeError, match="маркер принадлежности"):
            guard.verify_ownership()
        guard.run_id = original_run_id

        # Внутри схемы можно работать, а cleanup удалит только эту схему
        with engine.connect() as conn:
            assert conn.execute(text("SELECT current_schema()")).scalar() == guard.schema_name
    finally:
        guard.cleanup()
