"""Console entry point: `ids-dashboard` (and `python -m ids`)."""

from __future__ import annotations

import sys
from pathlib import Path

DEFAULT_ARGS = ("--server.address=127.0.0.1",)


def _app_script() -> Path:
    """Locate ids_app.py for installed and source checkouts alike."""
    try:
        import ids_app

        return Path(ids_app.__file__).resolve()
    except ImportError:  # pragma: no cover - installed without py-modules
        return Path(__file__).resolve().parent.parent / "ids_app.py"


def main(argv: list[str] | None = None) -> int:
    """Start the Streamlit server on localhost and return its exit code."""
    from streamlit.web import cli as stcli

    app = _app_script()
    if not app.exists():
        print(f"Streamlit entry point not found: {app}", file=sys.stderr)
        return 2

    extra = [arg for arg in (argv if argv is not None else sys.argv[1:]) if arg != "--"]
    address_given = any(arg.startswith("--server.address") for arg in extra)
    sys.argv = ["streamlit", "run", str(app), *(() if address_given else DEFAULT_ARGS), *extra]
    return int(stcli.main())


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
