"""Dashboard CSS."""

from __future__ import annotations

CSS = """
<style>
    .main-header {
        background: linear-gradient(90deg, #1e3c72 0%, #2a5298 100%);
        padding: 1rem;
        border-radius: 10px;
        color: white;
        text-align: center;
        margin-bottom: 2rem;
    }
    .metric-card {
        background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
        padding: 1rem;
        border-radius: 10px;
        color: white;
        text-align: center;
        margin: 0.5rem 0;
    }
    .metric-card h3 { margin: 0 0 .25rem 0; font-size: .95rem; font-weight: 500; }
    .metric-card h2 { margin: 0; font-size: 1.6rem; }
    .alert-box, .success-box, .warning-box {
        padding: 1rem;
        border-radius: 10px;
        color: white;
        text-align: center;
        margin: 1rem 0;
        white-space: pre-line;
    }
    .alert-box { background: linear-gradient(135deg, #ff6b6b 0%, #ee5a24 100%); animation: pulse 2s infinite; }
    .success-box { background: linear-gradient(135deg, #00b894 0%, #00a085 100%); }
    .warning-box { background: linear-gradient(135deg, #f39c12 0%, #e67e22 100%); }
    @keyframes pulse {
        0% { opacity: 1; }
        50% { opacity: 0.8; }
        100% { opacity: 1; }
    }
    @media (prefers-reduced-motion: reduce) {
        .alert-box { animation: none; }
    }
</style>
"""


def get_custom_css() -> str:
    return CSS
