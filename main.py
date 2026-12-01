"""Launcher: `python main.py` is equivalent to `streamlit run ids_app.py`."""

from __future__ import annotations

import sys

from ids.cli import DEFAULT_ARGS, main

__all__ = ["DEFAULT_ARGS", "main"]

if __name__ == "__main__":
    sys.exit(main())
