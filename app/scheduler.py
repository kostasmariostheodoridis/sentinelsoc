"""Periodic detection using the same transactional lock as manual runs."""

import logging
import os
import signal
from datetime import timedelta
from threading import Event

from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from .db import engine
from .detection import DetectionBudgetExceeded, DetectionBusy, run

logger = logging.getLogger(__name__)


def main() -> None:
    logging.basicConfig(level=logging.INFO)
    interval = int(os.getenv("DETECTION_INTERVAL_SECONDS", "300"))
    lookback = int(os.getenv("DETECTION_LOOKBACK_HOURS", "168"))
    if not (60 <= interval <= 86400 and 1 <= lookback <= 168):
        raise SystemExit(
            "Detection interval must be 60–86400 seconds and lookback 1–168 hours"
        )
    stop = Event()

    def shutdown(*args: object) -> None:
        stop.set()

    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)
    while not stop.is_set():
        try:
            with Session(engine()) as db, db.begin():
                result = run(db, lookback=timedelta(hours=lookback))
            logger.info("Detection completed: %s", result)
        except DetectionBusy:
            logger.info("Detection skipped because another run holds the lock")
        except DetectionBudgetExceeded as exc:
            logger.warning("Detection rolled back: %s", exc)
        except SQLAlchemyError:
            logger.error(
                "Detection rolled back after an unexpected database or application error"
            )
        stop.wait(interval)


if __name__ == "__main__":
    main()
