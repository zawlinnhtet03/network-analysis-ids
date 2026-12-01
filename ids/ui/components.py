"""Reusable Streamlit UI fragments.

All interpolated values are HTML-escaped before being handed to
`unsafe_allow_html`: labels and addresses ultimately derive from network
traffic, so they must never be treated as markup.
"""

from __future__ import annotations

from datetime import datetime
from html import escape

import streamlit as st

from ..config import CAPTURE_SETTINGS, DETECTION_SETTINGS, EXPORT_FORMATS
from ..detection.alerts import Alert
from ..logging_setup import get_logger

log = get_logger(__name__)

ALERT_CLASSES = {"success": "success-box", "warning": "warning-box", "danger": "alert-box"}


def sidebar_controls(interfaces: list[str] | None = None) -> dict:
    """Render sidebar controls and return their values."""
    st.sidebar.title("🛡️ IDS Dashboard Controls")

    st.sidebar.subheader("📡 Capture Settings")
    options = ["Auto"] + list(interfaces or [])
    default_index = 0
    if CAPTURE_SETTINGS["interface"] and CAPTURE_SETTINGS["interface"] in options:
        default_index = options.index(CAPTURE_SETTINGS["interface"])
    interface = st.sidebar.selectbox("Capture interface", options, index=default_index)
    bpf_filter = st.sidebar.text_input(
        "BPF filter (optional)", value=CAPTURE_SETTINGS["bpf_filter"] or "",
        help="e.g. 'tcp or udp' — narrows what is captured. Leave empty to capture everything.",
    )

    st.sidebar.subheader("🔍 Detection Settings")
    auto_detect = st.sidebar.checkbox(
        "Auto-detect attacks", value=DETECTION_SETTINGS["auto_detect_default"]
    )
    detection_interval = st.sidebar.slider(
        "Detection interval (seconds)", 5, 120, int(DETECTION_SETTINGS["detection_interval"])
    )
    st.sidebar.caption(f"Minimum flows for detection: {DETECTION_SETTINGS['min_flows_required']}")

    st.sidebar.subheader("📊 Export Options")
    export_format = st.sidebar.selectbox("Export format", list(EXPORT_FORMATS))

    st.sidebar.divider()
    st.sidebar.caption(
        "Capture requires Npcap and Administrator rights. This dashboard listens on "
        "localhost only — never expose it to an untrusted network."
    )

    return {
        "interface": None if interface == "Auto" else interface,
        "bpf_filter": bpf_filter.strip() or None,
        "auto_detect": auto_detect,
        "detection_interval": detection_interval,
        "export_format": export_format,
    }


def create_metric_card(title: str, value: str, subtitle: str = "") -> None:
    subtitle_html = f"<p>{escape(subtitle)}</p>" if subtitle else ""
    st.markdown(
        f"""<div class="metric-card"><h3>{escape(str(title))}</h3>
        <h2>{escape(str(value))}</h2>{subtitle_html}</div>""",
        unsafe_allow_html=True,
    )


def create_security_alert(alert_type: str, title: str, message: str) -> None:
    css_class = ALERT_CLASSES.get(alert_type)
    if css_class is None:
        log.debug("Unknown alert type %r; using Streamlit default", alert_type)
        st.info(f"{title}\n\n{message}")
        return
    st.markdown(
        f"""<div class="{css_class}"><h3>{escape(str(title))}</h3>
        <p>{escape(str(message))}</p></div>""",
        unsafe_allow_html=True,
    )


def render_alert(alert: Alert) -> None:
    create_security_alert(alert.level, alert.title, alert.message)


def create_main_header() -> None:
    st.markdown(
        """<div class="main-header">
        <h1>🛡️ Advanced Network Intrusion Detection System</h1>
        <p>Real-time Network Traffic Analysis &amp; Threat Detection Dashboard</p>
        </div>""",
        unsafe_allow_html=True,
    )


def create_footer(tool_label: str = "Advanced IDS Dashboard") -> None:
    st.markdown("---")
    st.caption(
        f"🛡️ {escape(tool_label)} | Last Updated: "
        f"{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"
    )
