import streamlit as st
from datetime import datetime

def sidebar_controls():
    """Create sidebar controls for the IDS dashboard"""
    st.sidebar.title("🛡️ IDS Dashboard Controls")
    
    # Capture Controls
    st.sidebar.subheader("📡 Capture Settings")
    capture_duration = st.sidebar.slider("Capture Duration (minutes)", 1, 60, 10)
    
    # Detection Settings
    st.sidebar.subheader("🔍 Detection Settings")
    auto_detect = st.sidebar.checkbox("Auto-detect attacks", value=False)
    detection_interval = st.sidebar.slider("Detection interval (seconds)", 5, 60, 30)
    
    # Export Settings
    st.sidebar.subheader("📊 Export Options")
    export_format = st.sidebar.selectbox("Export format", ["CSV", "JSON", "Excel"])
    
    return {
        'capture_duration': capture_duration,
        'auto_detect': auto_detect,
        'detection_interval': detection_interval,
        'export_format': export_format
    }

def create_metric_card(title, value, subtitle=""):
    """Create a styled metric card"""
    st.markdown(f"""
    <div class="metric-card">
        <h3>{title}</h3>
        <h2>{value}</h2>
        {f'<p>{subtitle}</p>' if subtitle else ''}
    </div>
    """, unsafe_allow_html=True)

def create_security_alert(alert_type, title, message):
    """Create security alert boxes"""
    if alert_type == "success":
        st.markdown(f"""
        <div class="success-box">
            <h3>{title}</h3>
            <p>{message}</p>
        </div>
        """, unsafe_allow_html=True)
    elif alert_type == "warning":
        st.markdown(f"""
        <div style="background: linear-gradient(135deg, #f39c12 0%, #e67e22 100%); padding: 1rem; border-radius: 10px; color: white; text-align: center; margin: 1rem 0;">
            <h3>{title}</h3>
            <p>{message}</p>
        </div>
        """, unsafe_allow_html=True)
    elif alert_type == "danger":
        st.markdown(f"""
        <div class="alert-box">
            <h3>{title}</h3>
            <p>{message}</p>
        </div>
        """, unsafe_allow_html=True)

def create_main_header():
    """Create the main header for the dashboard"""
    st.markdown("""
    <div class="main-header">
        <h1>🛡️ Advanced Network Intrusion Detection System</h1>
        <p>Real-time Network Traffic Analysis & Threat Detection Dashboard</p>
    </div>
    """, unsafe_allow_html=True)

def create_footer():
    """Create the footer for the dashboard"""
    st.markdown("---")
    st.caption(f"🛡️ Advanced IDS Dashboard | Last Updated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} | APTYS Competition Ready")
