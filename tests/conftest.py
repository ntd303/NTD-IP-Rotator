"""Shared pytest setup."""

import logging
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def _quiet_ntd_logger():
    logger = logging.getLogger("ntd")
    logger.addHandler(logging.NullHandler())
    logger.propagate = False
    return logger


_quiet_ntd_logger()
