"""Single source of truth for paths and tunables.

Every path is resolved relative to the project root, so the app works no matter
which directory it is launched from. Each value can be overridden with an
environment variable (see README) without editing code.
"""

from __future__ import annotations

import os
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def _env_path(name: str, default: Path) -> Path:
    raw = os.getenv(name)
    return Path(raw).expanduser().resolve() if raw else default


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, default))
    except (TypeError, ValueError):
        return default


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.getenv(name, default))
    except (TypeError, ValueError):
        return default


# ---------------------------------------------------------------- model paths
def _default_models_dir() -> Path:
    """Prefer <project>/models, fall back to ./models for installed layouts."""
    for candidate in (PROJECT_ROOT / "models", Path.cwd() / "models"):
        if candidate.is_dir():
            return candidate
    return PROJECT_ROOT / "models"


MODELS_DIR = _env_path("IDS_MODELS_DIR", _default_models_dir())
MODEL_PATH = _env_path("IDS_MODEL_PATH", MODELS_DIR / "ids_model1.1.h5")
SCALER_PATH = _env_path("IDS_SCALER_PATH", MODELS_DIR / "scaler.pkl")
ENCODER_PATH = _env_path("IDS_ENCODER_PATH", MODELS_DIR / "encoder.pkl")

MODEL_FILES = {
    "model": MODEL_PATH,
    "scaler": SCALER_PATH,
    "encoder": ENCODER_PATH,
}

# Optional integrity pins: {"scaler": "<sha256>", ...}. Empty = skip verification.
# Generate with: python -m ids.tools.hash_models
MODEL_SHA256: dict[str, str] = {}

# --------------------------------------------------------------- IDS features
# Order MUST match the scaler used at training time (verified against
# scaler.feature_names_in_ of models/scaler.pkl).
IDS_FEATURES = [
    "Fwd Seg Size Min", "Init Fwd Win Bytes", "Bwd Packets/s",
    "Fwd Packet Length Max", "Bwd Header Length", "Fwd Header Length",
    "Subflow Fwd Bytes", "Fwd Packets Length Total",
    "Fwd Packet Length Std", "Total Backward Packets",
    "Fwd Packet Length Mean", "Flow IAT Mean", "Subflow Bwd Packets",
    "Avg Fwd Segment Size", "Flow Bytes/s", "Packet Length Mean",
    "Fwd Act Data Packets", "Flow IAT Max", "Flow Packets/s",
    "Flow Duration",
]

# ------------------------------------------------------------- capture settings
FLOW_SETTINGS = {
    # A flow is closed after this many seconds without traffic.
    "flow_timeout": _env_float("IDS_FLOW_TIMEOUT", 10.0),
    # Ring buffer of raw packet records kept for the UI.
    "max_packets": _env_int("IDS_MAX_PACKETS", 10000),
    # Ring buffer of finished flows (bounds memory on long captures).
    "max_flows": _env_int("IDS_MAX_FLOWS", 10000),
    # Active (incomplete) flows allowed before the oldest are force-closed.
    "max_active_flows": _env_int("IDS_MAX_ACTIVE_FLOWS", 5000),
    # Close idle flows every N packets instead of only when a new packet lands.
    "sweep_interval": _env_int("IDS_SWEEP_INTERVAL", 500),
    # Unit expected by the trained model for durations / IATs. CICFlowMeter
    # (the training data source) emits microseconds.
    "duration_unit": os.getenv("IDS_DURATION_UNIT", "us"),
    "duration_scale": {"us": 1e6, "ms": 1e3, "s": 1.0}.get(
        os.getenv("IDS_DURATION_UNIT", "us").lower(), 1e6
    ),
}

# ------------------------------------------------------------ capture backend
CAPTURE_SETTINGS = {
    "interface": os.getenv("IDS_INTERFACE") or None,
    "bpf_filter": os.getenv("IDS_BPF_FILTER") or None,
    "sniff_timeout": _env_float("IDS_SNIFF_TIMEOUT", 1.0),
    # auto  -> libpcap/Npcap when present, otherwise scapy's raw layer-3 socket
    # l2    -> force libpcap/Npcap (fails loudly if absent)
    # l3    -> force scapy's raw socket (no Npcap needed; partial TCP visibility)
    "socket_layer": (os.getenv("IDS_SOCKET_LAYER") or "auto").lower(),
}

# ---------------------------------------------------------- detection settings
DETECTION_SETTINGS = {
    "min_flows_required": _env_int("IDS_MIN_FLOWS", 30),
    "auto_detect_default": False,
    "detection_interval": _env_int("IDS_DETECTION_INTERVAL", 30),
    "live_refresh_seconds": _env_int("IDS_REFRESH_SECONDS", 2),
}

# Labels that mean "no attack" (compared case-insensitively).
BENIGN_LABELS = frozenset({"benign", "normal", "normal traffic"})

# ---------------------------------------------------------------- presentation
PAGE_CONFIG = {
    "page_title": "Advanced Network IDS Dashboard",
    "page_icon": "🛡️",
    "layout": "wide",
    "initial_sidebar_state": "expanded",
}

EXPORT_FORMATS = ("CSV", "JSON", "Excel")
