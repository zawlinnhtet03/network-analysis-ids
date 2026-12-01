"""Export helpers: serialise a DataFrame to bytes for st.download_button.

Replaces the old base64 data-URI links, which silently truncate in browsers on
multi-megabyte reports and are blocked by some CSP setups.
"""

from __future__ import annotations

import io
from datetime import datetime

import pandas as pd

from ..logging_setup import get_logger

log = get_logger(__name__)

MIME_TYPES = {
    "CSV": ("text/csv", "csv"),
    "JSON": ("application/json", "json"),
    "Excel": ("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "xlsx"),
}


def build_export(df: pd.DataFrame, fmt: str = "CSV") -> tuple[bytes, str, str]:
    """Return (payload, mime_type, extension) for the requested format."""
    if df is None or df.empty:
        raise ValueError("Nothing to export: the result set is empty.")

    mime, extension = MIME_TYPES.get(fmt, MIME_TYPES["CSV"])
    if fmt == "JSON":
        payload = df.to_json(orient="records", indent=2, date_format="iso").encode("utf-8")
    elif fmt == "Excel":
        buffer = io.BytesIO()
        with pd.ExcelWriter(buffer, engine="openpyxl") as writer:
            df.to_excel(writer, index=False, sheet_name="IDS_Report")
        payload = buffer.getvalue()
    else:
        payload = df.to_csv(index=False).encode("utf-8")
    return payload, mime, extension


def report_filename(fmt: str = "CSV", timestamp: datetime | None = None) -> str:
    _, extension = MIME_TYPES.get(fmt, MIME_TYPES["CSV"])
    stamp = (timestamp or datetime.now()).strftime("%Y%m%d_%H%M%S")
    return f"ids_report_{stamp}.{extension}"
