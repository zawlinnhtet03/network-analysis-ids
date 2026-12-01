"""Streamlit entry point.

Run with:
    streamlit run ids_app.py
    python main.py            # equivalent launcher
"""

from __future__ import annotations

import streamlit as st

from ids.config import PAGE_CONFIG
from ids.logging_setup import configure_logging

configure_logging()

# Must be the first Streamlit call in the script.
st.set_page_config(**PAGE_CONFIG)

from ids.ui.dashboard import main  # noqa: E402  (import after page config)

if __name__ == "__main__":
    main()
