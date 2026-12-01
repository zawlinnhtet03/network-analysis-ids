"""Plotly chart builders."""

from __future__ import annotations

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st
from plotly.subplots import make_subplots

from ..logging_setup import get_logger
from .compat import stretch

log = get_logger(__name__)


def create_enhanced_visualizations(df: pd.DataFrame) -> None:
    """Render the 2x2 traffic overview. The input frame is never mutated."""
    if df is None or df.empty:
        st.warning("No packet data available. Start capture to see visualizations.")
        return

    frame = df.copy()
    frame["timestamp"] = pd.to_datetime(frame["timestamp"], errors="coerce")

    fig = make_subplots(
        rows=2, cols=2,
        subplot_titles=("Protocol Distribution", "Packets per Second",
                        "Top Source IPs", "Packet Size Distribution"),
        specs=[[{"type": "pie"}, {"type": "scatter"}],
               [{"type": "bar"}, {"type": "histogram"}]],
    )

    protocols = frame["protocol"].value_counts()
    fig.add_trace(go.Pie(labels=protocols.index, values=protocols.values, name="Protocols"),
                  row=1, col=1)

    if frame["timestamp"].notna().any():
        per_second = frame.dropna(subset=["timestamp"]).groupby(
            frame["timestamp"].dt.floor("s")
        ).size()
        fig.add_trace(go.Scatter(x=per_second.index, y=per_second.values,
                                 mode="lines", name="Packets/sec"), row=1, col=2)

    top_sources = frame["source"].value_counts().head(10)
    fig.add_trace(go.Bar(x=top_sources.index, y=top_sources.values, name="Source IPs"),
                  row=2, col=1)

    fig.add_trace(go.Histogram(x=frame["size"], nbinsx=50, name="Packet Sizes"),
                  row=2, col=2)

    fig.update_layout(
        height=800, showlegend=False, title_text="Network Traffic Analysis Dashboard",
        margin={"l": 40, "r": 20, "t": 80, "b": 40},
    )
    st.plotly_chart(fig, **stretch())


def create_attack_distribution_chart(attack_summary: pd.Series) -> go.Figure:
    return px.pie(values=attack_summary.values, names=attack_summary.index,
                  title="Attack Type Distribution")
