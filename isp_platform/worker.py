"""Фоновый воркер очереди задач Infrastructure Security Platform (отдельный сервис Compose)."""

from __future__ import annotations

import logging
import signal
import time

from isp_platform.config import settings
from isp_platform.database import SessionLocal, init_db
from isp_platform.security import SecretMaskingFilter
from isp_platform.services.scheduler_service import run_worker_once

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("isp_platform.worker")
logger.addFilter(SecretMaskingFilter())

_STOP = False


def _handle_signal(signum: int, _frame: object) -> None:
    global _STOP
    logger.info("Получен сигнал %s, завершаю работу воркера...", signum)
    _STOP = True


def main() -> None:
    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)
    if settings.auto_create_tables:
        init_db()
    logger.info(
        "Воркер запущен (poll=%ds, stale_threshold=%dh)",
        settings.worker_poll_interval_seconds,
        settings.stale_server_hours,
    )
    while not _STOP:
        try:
            with SessionLocal() as db:
                processed = run_worker_once(db)
                if processed:
                    logger.info(
                        "Обработано задач: %d (%s)",
                        len(processed),
                        ", ".join(f"{j.run_id}:{j.status}" for j in processed),
                    )
        except Exception as exc:
            logger.error("Ошибка цикла воркера: %s: %s", type(exc).__name__, exc)
        time.sleep(max(1, settings.worker_poll_interval_seconds))
    logger.info("Воркер остановлен.")


if __name__ == "__main__":
    main()
