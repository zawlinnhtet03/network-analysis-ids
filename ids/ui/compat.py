"""Streamlit API compatibility shims.

`use_container_width` is deprecated in current Streamlit releases (removal is
scheduled), replaced by `width="stretch"`. Supporting both keeps the dashboard
warning-free across the versions pinned in requirements.txt.
"""

from __future__ import annotations

import streamlit as st


def _version_tuple() -> tuple[int, int]:
    parts = []
    for chunk in st.__version__.split(".")[:2]:
        if not chunk.isdigit():
            break
        parts.append(int(chunk))
    return tuple(parts) if len(parts) == 2 else (0, 0)


# width="stretch" landed in Streamlit 1.46.
WIDTH_API = _version_tuple() >= (1, 46)


def stretch() -> dict:
    """Kwarg that makes an element span its container on this Streamlit."""
    return {"width": "stretch"} if WIDTH_API else {"use_container_width": True}
