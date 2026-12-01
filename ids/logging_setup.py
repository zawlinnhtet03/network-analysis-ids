"""Centralised logging configuration (idempotent)."""

from __future__ import annotations

import logging
import os

_CONFIGURED = False

FORMAT = "%(asctime)s %(levelname)-7s %(name)s: %(message)s"


def configure_logging(level: str | int | None = None) -> None:
    """Configure root logging once for the whole app."""
    global _CONFIGURED
    if _CONFIGURED:
        return
    logging.basicConfig(
        level=level or os.getenv("IDS_LOG_LEVEL", "INFO").upper(),
        format=FORMAT,
        datefmt="%H:%M:%S",
    )
    # TensorFlow is extremely chatty at import time.
    logging.getLogger("tensorflow").setLevel(logging.ERROR)
    _CONFIGURED = True


def get_logger(name: str) -> logging.Logger:
    configure_logging()
    return logging.getLogger(name)
