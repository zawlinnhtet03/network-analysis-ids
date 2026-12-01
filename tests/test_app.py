"""Headless smoke test of the Streamlit app (no capture, no TensorFlow needed)."""

from __future__ import annotations

from pathlib import Path

import pytest

pytest.importorskip("streamlit")
pytest.importorskip("plotly")

from streamlit.testing.v1 import AppTest  # noqa: E402

APP = str(Path(__file__).resolve().parent.parent / "ids_app.py")


@pytest.fixture()
def app():
    at = AppTest.from_file(APP, default_timeout=60)
    at.run()
    return at


def test_app_renders_without_exception(app):
    assert not app.exception, [e.value for e in app.exception]


def test_header_and_controls_present(app):
    markdown = " ".join(element.value for element in app.markdown)
    assert "Advanced Network Intrusion Detection System" in markdown
    labels = [button.label for button in app.button]
    assert any("Start Capture" in label for label in labels)
    assert any("Reset" in label for label in labels)


def test_detection_is_disabled_below_minimum_flows(app):
    detection = [b for b in app.button if "Run Detection" in b.label]
    assert detection and detection[0].disabled


def test_system_is_not_exposed_to_the_network():
    """The launcher must bind to localhost unless the user overrides it."""
    from main import DEFAULT_ARGS

    assert "--server.address=127.0.0.1" in DEFAULT_ARGS
