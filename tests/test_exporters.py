"""Export helper tests."""

from __future__ import annotations

import io
import json
from datetime import datetime

import pandas as pd
import pytest

from ids.export.exporters import build_export, report_filename


@pytest.fixture()
def frame():
    return pd.DataFrame({"Prediction": ["Benign", "DDoS"], "Confidence": [0.9, 0.7]})


def test_csv_export(frame):
    payload, mime, extension = build_export(frame, "CSV")
    assert mime == "text/csv" and extension == "csv"
    assert b"Prediction" in payload


def test_json_export(frame):
    payload, mime, extension = build_export(frame, "JSON")
    assert extension == "json"
    assert json.loads(payload.decode("utf-8"))[0]["Prediction"] == "Benign"


def test_excel_export(frame):
    payload, mime, extension = build_export(frame, "Excel")
    assert extension == "xlsx"
    assert payload[:2] == b"PK"  # zip container
    assert len(pd.read_excel(io.BytesIO(payload))) == 2


def test_unknown_format_falls_back_to_csv(frame):
    payload, mime, extension = build_export(frame, "XML")
    assert extension == "csv"
    assert mime == "text/csv"


def test_empty_frame_refuses_to_export():
    with pytest.raises(ValueError):
        build_export(pd.DataFrame(), "CSV")


def test_filename_has_matching_extension():
    stamp = datetime(2024, 5, 6, 7, 8, 9)
    assert report_filename("CSV", stamp) == "ids_report_20240506_070809.csv"
    assert report_filename("Excel", stamp).endswith(".xlsx")
    assert report_filename("JSON", stamp).endswith(".json")
