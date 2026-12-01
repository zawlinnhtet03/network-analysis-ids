"""Launcher: `python main.py` is equivalent to `streamlit run ids_app.py`."""

from __future__ import annotations

import sys
from pathlib import Path

DEFAULT_ARGS = ("--server.address=127.0.0.1",)


def main() -> int:
    """Start the Streamlit server bound to localhost and return its exit code."""
    from streamlit.web import cli as stcli

    app = Path(__file__).resolve().with_name("ids_app.py")
    extra = [arg for arg in sys.argv[1:] if arg != "--"]
    address_given = any(arg.startswith("--server.address") for arg in extra)
    sys.argv = ["streamlit", "run", str(app), *(() if address_given else DEFAULT_ARGS), *extra]
    return int(stcli.main())


if __name__ == "__main__":
    sys.exit(main())
