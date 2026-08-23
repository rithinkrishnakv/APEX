# src/apex/util/log.py
"""Structured logging with automatic secret redaction."""

from __future__ import annotations

import logging
import sys

from apex.util.redact import redact_text

_LEVELS = {
    "quiet": logging.WARNING,
    "normal": logging.INFO,
    "verbose": logging.DEBUG,
    "debug": logging.DEBUG,
}


class RedactingFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        try:
            msg = record.getMessage()
        except Exception:
            return True
        record.msg = redact_text(msg)
        record.args = ()
        return True


def configure_logging(level: str = "normal") -> logging.Logger:
    logger = logging.getLogger("apex")
    logger.setLevel(_LEVELS.get(level, logging.INFO))
    if not logger.handlers:
        handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(logging.Formatter("%(message)s"))
        handler.addFilter(RedactingFilter())
        logger.addHandler(handler)
    logger.propagate = False
    return logger


def get_logger() -> logging.Logger:
    return logging.getLogger("apex")
