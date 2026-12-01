import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
from plotly.subplots import make_subplots
import streamlit as st

def create_enhanced_visualizations(df, df_flows):
    """Create enhanced network traffic visualizations"""
    if df.empty:
        st.warning("No packet data available. Start capture to see visualizations.")
        return

    # Create subplots for better layout
    fig = make_subplots(
        rows=2, cols=2,
        subplot_titles=('Protocol Distribution', 'Packets per Second', 'Top Source IPs', 'Packet Size Distribution'),
        specs=[[{"type": "pie"}, {"type": "scatter"}],
               [{"type": "bar"}, {"type": "histogram"}]]
    )

    # Protocol Distribution
    protocol_counts = df['protocol'].value_counts()
    fig.add_trace(
        go.Pie(labels=protocol_counts.index, values=protocol_counts.values, name="Protocols"),
        row=1, col=1
    )

    # Packets per Second Timeline
    df['timestamp'] = pd.to_datetime(df['timestamp'])
    df_grouped = df.groupby(df['timestamp'].dt.floor('s')).size()
    fig.add_trace(
        go.Scatter(x=df_grouped.index, y=df_grouped.values, mode='lines', name="Packets/sec"),
        row=1, col=2
    )

    # Top Source IPs
    top_sources = df['source'].value_counts().head(10)
    fig.add_trace(
        go.Bar(x=top_sources.index, y=top_sources.values, name="Source IPs"),
        row=2, col=1
    )

    # Packet Size Distribution
    fig.add_trace(
        go.Histogram(x=df['size'], nbinsx=50, name="Packet Sizes"),
        row=2, col=2
    )

    fig.update_layout(height=800, showlegend=False, title_text="Network Traffic Analysis Dashboard")
    st.plotly_chart(fig, use_container_width=True)

def create_attack_distribution_chart(attack_summary):
    """Create pie chart for attack type distribution"""
    fig_attacks = px.pie(
        values=attack_summary.values, 
        names=attack_summary.index, 
        title="Attack Type Distribution"
    )
    return fig_attacks
