"""File logging plus an in-memory bus for the live log page."""

from __future__ import annotations

import logging
import sys
import threading
import time
from collections import deque
from dataclasses import dataclass
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Callable


@dataclass(frozen=True)
class LogLine:
    created: float
    level: str
    name: str
    message: str

    @property
    def clock_text(self) -> str:
        return time.strftime("%H:%M:%S", time.localtime(self.created))


class LogBus:
    """Thread-safe bounded log buffer with thread-safe subscribers."""

    def __init__(self, maxlen: int = 1500):
        self._lines: deque[LogLine] = deque(maxlen=max(1, maxlen))
        self._listeners: list[Callable[[LogLine], None]] = []
        self._lock = threading.RLock()

    def add_listener(self, listener: Callable[[LogLine], None]) -> None:
        with self._lock:
            if listener not in self._listeners:
                self._listeners.append(listener)

    def publish(
        self,
        level: str,
        name: str,
        message: str,
        created: float | None = None,
    ) -> LogLine:
        line = LogLine(
            created=time.time() if created is None else float(created),
            level=str(level or "INFO").upper(),
            name=str(name or "ntd"),
            message=str(message).replace("\n", " ")[:1200],
        )
        with self._lock:
            self._lines.append(line)
            listeners = list(self._listeners)
        for listener in listeners:
            try:
                listener(line)
            except Exception as exc:  # never let a UI listener break logging
                try:
                    sys.stderr.write(f"log listener error: {exc}\n")
                except Exception:
                    pass
        return line

    def snapshot(self) -> list[LogLine]:
        with self._lock:
            return list(self._lines)

    def clear(self) -> None:
        with self._lock:
            self._lines.clear()


class _BusHandler(logging.Handler):
    def __init__(self, bus: LogBus):
        super().__init__()
        self.bus = bus

    def emit(self, record: logging.LogRecord) -> None:
        try:
            self.bus.publish(record.levelname, record.name, record.getMessage(), record.created)
        except Exception:
            self.handleError(record)


def setup_logging(log_file: Path | str, level: int = logging.INFO) -> LogBus:
    """Configure the ``ntd`` logger tree and return its live bus."""
    log_file = Path(log_file)
    log_file.parent.mkdir(parents=True, exist_ok=True, mode=0o700)

    bus = LogBus()
    logger = logging.getLogger("ntd")
    logger.setLevel(level)
    logger.propagate = False
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        try:
            handler.close()
        except Exception:
            pass

    file_handler = RotatingFileHandler(
        log_file, maxBytes=1_000_000, backupCount=2, encoding="utf-8"
    )
    file_handler.setFormatter(
        logging.Formatter(
            "%(asctime)s | %(levelname)-7s | %(name)s | %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )
    )
    logger.addHandler(file_handler)
    logger.addHandler(_BusHandler(bus))
    return bus
