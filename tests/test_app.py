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
    from ids.cli import DEFAULT_ARGS, _app_script

    assert "--server.address=127.0.0.1" in DEFAULT_ARGS
    assert _app_script().name == "ids_app.py"
    assert _app_script().exists()


def test_main_module_delegates_to_cli():
    import main

    assert main.main is not None
    assert main.DEFAULT_ARGS == ("--server.address=127.0.0.1",)


def test_backend_resolution_prefers_l2_then_falls_back():
    from ids.capture import sniffer

    original = sniffer._l2_available
    try:
        sniffer._l2_available = lambda: True
        assert sniffer.resolve_backend("auto")[0] == "l2"
        assert sniffer.resolve_backend("l2")[1] is None

        sniffer._l2_available = lambda: False
        backend, note = sniffer.resolve_backend("auto")
        assert backend == "l3" and note == sniffer.L3_LIMITATION
        with pytest.raises(RuntimeError, match="IDS_SOCKET_LAYER=l3"):
            sniffer.resolve_backend("l2")
    finally:
        sniffer._l2_available = original


def test_capture_errors_are_actionable():
    from ids.capture.sniffer import _error_message, is_elevated

    denied = PermissionError(13, "Access is denied")
    denied.winerror = 10013
    assert "Administrator" in _error_message(denied, "l3")

    assert "IDS_SOCKET_LAYER=l3" in _error_message(RuntimeError("winpcap is not installed"), "l2")
    assert "backend" in _error_message(OSError("bad iface"), "l2")

    # scapy's own wording must be recognised as a privilege problem, not an iface one.
    scapy_msg = RuntimeError(
        "Windows native L3 Raw sockets are only usable as administrator ! "
        "Please install Npcap to workaround !"
    )
    assert "Administrator" in _error_message(scapy_msg, "l3")
    assert isinstance(is_elevated(), bool)
