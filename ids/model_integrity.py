"""Model artifact integrity checks.

Pickles and .h5 files are executable content: loading one from an untrusted
source is arbitrary code execution. These helpers let the app pin artifacts by
SHA-256 so a swapped file is detected instead of deserialised.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

from .config import MODEL_SHA256
from .logging_setup import get_logger

log = get_logger(__name__)


def sha256_file(path: str | Path, chunk_size: int = 1 << 20) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(chunk_size), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_artifact(name: str, path: str | Path) -> tuple[bool, str | None]:
    """Verify one artifact against MODEL_SHA256.

    Returns (ok, message). Missing pins are treated as "not configured" and pass
    with a warning, so the app keeps working out of the box.
    """
    expected = MODEL_SHA256.get(name)
    if not expected:
        log.warning("No SHA-256 pin configured for model artifact '%s'", name)
        return True, None
    actual = sha256_file(path)
    if actual.lower() != expected.lower():
        msg = f"Integrity check failed for {name}: expected {expected}, got {actual}"
        log.error(msg)
        return False, msg
    return True, None


def verify_all(model_files: dict[str, Path]) -> list[str]:
    """Verify every configured artifact; returns a list of error messages."""
    errors = []
    for name, path in model_files.items():
        ok, msg = verify_artifact(name, path)
        if not ok and msg:
            errors.append(msg)
    return errors
