"""Streamlit dashboard composition (all UI orchestration lives here)."""

from __future__ import annotations

from datetime import datetime

import pandas as pd
import streamlit as st

from ..capture.sniffer import CaptureState, list_interfaces
from ..config import DETECTION_SETTINGS, IDS_FEATURES, MODEL_FILES
from ..detection.alerts import attack_summary, summarise_predictions
from ..detection.model import LoadedModel, check_model_files, load_ids_model, run_detection_on_flows
from ..export.exporters import build_export, report_filename
from ..logging_setup import get_logger
from . import components as ui
from .charts import create_attack_distribution_chart, create_enhanced_visualizations
from .compat import stretch
from .theme import get_custom_css

log = get_logger(__name__)

STATE_KEYS = {
    "detection_results": pd.DataFrame(),
    "last_detection": None,
    "detected_flows": 0,
}


@st.cache_resource(show_spinner=False)
def get_capture_state() -> CaptureState:
    return CaptureState()


@st.cache_resource(show_spinner=False)
def get_model() -> tuple[LoadedModel | None, str | None]:
    """Load the model once per process; cache the failure too."""
    try:
        return load_ids_model(), None
    except Exception as exc:
        log.error("Model loading failed: %s", exc)
        return None, str(exc)


def _init_session() -> None:
    for key, default in STATE_KEYS.items():
        st.session_state.setdefault(key, default)
    st.session_state.setdefault("warned_missing_model", False)


def _model_available() -> bool:
    missing = check_model_files()
    if missing:
        st.warning("⚠️ Detection disabled — missing model artifacts:")
        for path in missing:
            st.code(path, language=None)
        st.caption(f"Expected in {MODEL_FILES['model'].parent}")
        return False
    return True


def _run_detection(state: CaptureState, notify: bool = True) -> None:
    loaded, error = get_model()
    if error:
        st.error(f"❌ {error}")
        return

    df_flows = state.processor.get_flow_feature_dataframe()
    with st.spinner("Running intrusion detection..."):
        results, error = run_detection_on_flows(df_flows, IDS_FEATURES, loaded)
    if error:
        if notify:
            st.warning(error)
        else:
            log.info("Auto-detect skipped: %s", error)
        return

    st.session_state.detection_results = results
    st.session_state.last_detection = datetime.now()
    st.session_state.detected_flows = len(results)
    if notify:
        st.success(f"Detection completed on {len(results)} flows.")


def _render_control_panel(state: CaptureState, controls: dict) -> None:
    st.subheader("🎮 Control Panel")
    col_start, col_flows, col_export, col_reset = st.columns(4)

    with col_start:
        if state.running:
            if st.button("⏹️ Stop Capture", **stretch()):
                state.stop()
                st.rerun()
        else:
            if st.button("▶️ Start Capture", **stretch()):
                state.start(controls["interface"], controls["bpf_filter"])
                st.rerun()

        error = state.processor.capture_error
        if error:
            st.error(error)
        elif state.backend:
            st.caption(f"Backend: {state.backend_label}")

    flows_ready = state.processor.flow_count
    minimum = int(DETECTION_SETTINGS["min_flows_required"])
    with col_flows:
        if flows_ready < minimum:
            st.info(f"📊 Flows: {flows_ready}/{minimum}")
            st.button("🔍 Run Detection", **stretch(), disabled=True,
                      help=f"Capture at least {minimum} completed flows first.")
        else:
            st.success(f"✅ Flows: {flows_ready}/{minimum}")
            if st.button("🔍 Run Detection", **stretch()):
                _run_detection(state)

    with col_export:
        results = st.session_state.detection_results
        if results is None or results.empty:
            st.button("📊 Export Report", **stretch(), disabled=True,
                      help="Run detection first.")
        else:
            fmt = controls["export_format"]
            try:
                payload, mime, _ = build_export(results, fmt)
                st.download_button(
                    f"📥 Download {fmt}",
                    data=payload,
                    file_name=report_filename(fmt),
                    mime=mime,
                    **stretch(),
                )
            except Exception as exc:
                st.error(f"Export failed: {exc}")

    with col_reset:
        if st.button("🔄 Reset Session", **stretch()):
            state.reset()
            st.session_state.detection_results = pd.DataFrame()
            st.session_state.last_detection = None
            st.session_state.detected_flows = 0
            st.rerun()


def _render_metrics(state: CaptureState) -> None:
    stats = state.processor.get_statistics()
    columns = st.columns(4)
    with columns[0]:
        ui.create_metric_card("📦 Total Packets", f"{stats['total_packets']:,}")
    with columns[1]:
        ui.create_metric_card("🌊 Completed Flows", f"{stats['total_flows']:,}",
                              f"active: {stats['active_flows']}")
    with columns[2]:
        ui.create_metric_card("📊 Avg Packet Size", f"{stats['avg_packet_size']:.1f} bytes")
    with columns[3]:
        ui.create_metric_card("⏱️ Capture Duration", f"{state.duration_seconds():.1f}s")


def _render_live_metrics(state: CaptureState) -> None:
    st.subheader("📈 Real-time Metrics")
    refresh = int(DETECTION_SETTINGS["live_refresh_seconds"])
    if state.running and hasattr(st, "fragment"):

        def _live() -> None:
            _render_metrics(state)

        st.fragment(run_every=refresh)(_live)()
    else:
        _render_metrics(state)


def _render_results(state: CaptureState) -> None:
    results: pd.DataFrame = st.session_state.detection_results
    if results is None or results.empty:
        return

    alert = summarise_predictions(results["Prediction"])
    ui.render_alert(alert)
    if st.session_state.last_detection:
        st.caption(
            f"Scored {len(results):,} flows at "
            f"{st.session_state.last_detection.strftime('%Y-%m-%d %H:%M:%S')}"
        )

    st.subheader("🚨 Intrusion Detection Results")
    summary = attack_summary(results["Prediction"])
    col_chart, col_table = st.columns(2)
    with col_chart:
        st.plotly_chart(create_attack_distribution_chart(summary), **stretch())
    with col_table:
        columns = [c for c in ("Prediction", "Confidence") if c in results.columns]
        st.dataframe(results[columns].tail(20), **stretch())

    with st.expander("Per-class counts"):
        table = summary.rename_axis("Label").reset_index(name="Flows")
        table["Share %"] = (table["Flows"] / len(results) * 100).round(2)
        st.dataframe(table, **stretch(), hide_index=True)


def _auto_detect_body(state: CaptureState) -> None:
    """Run detection when new completed flows are available."""
    if state.processor.flow_count < int(DETECTION_SETTINGS["min_flows_required"]):
        return
    if state.processor.flow_count <= int(st.session_state.get("detected_flows", 0)):
        return
    _run_detection(state, notify=False)


def _render_auto_detect(state: CaptureState, interval: int) -> None:
    st.caption(f"Auto-detect every {interval}s (runs only when new flows arrive)")
    if hasattr(st, "fragment"):

        def _tick() -> None:
            _auto_detect_body(state)

        st.fragment(run_every=interval)(_tick)()
    else:  # pragma: no cover - old Streamlit
        _auto_detect_body(state)


def main() -> None:
    """Render the whole dashboard. Called from ids_app.py."""
    st.markdown(get_custom_css(), unsafe_allow_html=True)
    _init_session()
    ui.create_main_header()

    controls = ui.sidebar_controls(list_interfaces())
    model_ready = _model_available()
    state = get_capture_state()

    _render_control_panel(state, controls)

    if state.backend == "l3" and state.note:
        st.warning(state.note)

    if controls["auto_detect"] and model_ready:
        _render_auto_detect(state, int(controls["detection_interval"]))

    _render_live_metrics(state)

    st.subheader("📊 Network Traffic Analysis")
    create_enhanced_visualizations(state.processor.get_dataframe())

    _render_results(state)

    st.subheader("🔍 Recent Packet Flows")
    df_flows = state.processor.get_flow_feature_dataframe()
    if df_flows.empty:
        st.info("Flow features are still being extracted. Generate some traffic (ping, browse).")
    else:
        st.dataframe(df_flows.tail(15), **stretch())

    ui.create_footer()
