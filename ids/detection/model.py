"""Prediction engine: loads the trained artifacts and scores flow features."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import numpy as np
import pandas as pd

from ..config import (
    DETECTION_SETTINGS,
    ENCODER_PATH,
    IDS_FEATURES,
    MODEL_FILES,
    MODEL_PATH,
    SCALER_PATH,
)
from ..logging_setup import get_logger
from ..model_integrity import verify_all

log = get_logger(__name__)


@dataclass
class LoadedModel:
    model: Any
    scaler: Any
    encoder: Any
    feature_order: list[str]
    warnings: list[str] = field(default_factory=list)


def check_model_files() -> list[str]:
    """Return human-readable paths of missing artifacts."""
    return [str(path) for path in MODEL_FILES.values() if not path.exists()]


def _dependencies() -> tuple[Any, Any]:
    """Import the heavy ML deps lazily so the UI runs without them installed."""
    try:
        import joblib
        import tensorflow as tf  # noqa: F401
        from tensorflow.keras.models import load_model
    except ImportError as exc:
        raise RuntimeError(
            f"TensorFlow/scikit-learn/joblib is required for detection but is not "
            f"installed ({exc}). Run: pip install -r requirements.txt"
        ) from exc
    return load_model, joblib


def load_ids_model() -> LoadedModel:
    """Load model + scaler + encoder, validating feature parity."""
    load_model, joblib = _dependencies()

    integrity_errors = verify_all(MODEL_FILES)
    if integrity_errors:
        raise RuntimeError("; ".join(integrity_errors))

    warnings: list[str] = []
    model = load_model(str(MODEL_PATH))
    scaler = joblib.load(SCALER_PATH)
    encoder = joblib.load(ENCODER_PATH)

    feature_order = list(IDS_FEATURES)
    scaler_names = getattr(scaler, "feature_names_in_", None)
    scaler_features = [str(name) for name in scaler_names] if scaler_names is not None else []
    if scaler_features:
        if sorted(scaler_features) != sorted(feature_order):
            raise RuntimeError(
                "Scaler feature mismatch. Model expects "
                f"{scaler_features} but config provides {feature_order}."
            )
        if scaler_features != feature_order:
            warnings.append("Reordering features to match the scaler.")
            feature_order = scaler_features

    n_expected = int(getattr(scaler, "n_features_in_", len(feature_order)))
    if n_expected != len(feature_order):
        raise RuntimeError(
            f"Scaler expects {n_expected} features but {len(feature_order)} are configured."
        )

    for warning in warnings:
        log.warning(warning)
    log.info("Loaded model=%s scaler=%s encoder=%s", MODEL_PATH.name, SCALER_PATH.name, ENCODER_PATH.name)
    return LoadedModel(model, scaler, encoder, feature_order, warnings)


def _predictions_to_labels(preds: np.ndarray, encoder: Any) -> tuple[np.ndarray, np.ndarray]:
    """Handle softmax (N, C) and sigmoid (N, 1) heads and return labels + confidence."""
    if preds.ndim == 1:
        preds = preds.reshape(-1, 1)
    if preds.shape[1] == 1:  # binary head
        probability = preds[:, 0]
        indices = (probability >= 0.5).astype(int)
        confidence = np.where(indices == 1, probability, 1.0 - probability)
    else:
        indices = np.argmax(preds, axis=1)
        confidence = preds[np.arange(len(indices)), indices]
    return encoder.inverse_transform(indices), confidence


def run_detection_on_flows(
    df_flows: pd.DataFrame,
    ids_features: list[str] | None = None,
    loaded: LoadedModel | None = None,
) -> tuple[pd.DataFrame, str | None]:
    """Score flow features. Returns (results, error_message)."""
    features = list(ids_features or IDS_FEATURES)
    if loaded is None:
        try:
            loaded = load_ids_model()
        except Exception as exc:
            return pd.DataFrame(), f"Model loading failed: {exc}"

    if df_flows is None or df_flows.empty:
        return pd.DataFrame(), "No flow features to analyze."

    minimum = int(DETECTION_SETTINGS["min_flows_required"])
    if len(df_flows) < minimum:
        return pd.DataFrame(), (
            f"Insufficient data for reliable detection. Need at least {minimum} flows, "
            f"but only {len(df_flows)} are available. Capture more traffic."
        )

    missing = [col for col in features if col not in df_flows.columns]
    if missing:
        return pd.DataFrame(), f"Missing required features: {missing}"

    try:
        frame = df_flows[loaded.feature_order].astype("float64")
        non_finite = int((~np.isfinite(frame.to_numpy())).sum())
        if non_finite:
            log.warning("Replacing %d non-finite feature values with 0", non_finite)
            frame = frame.replace([np.inf, -np.inf], 0.0).fillna(0.0)

        scaled = loaded.scaler.transform(frame)
        labels, confidence = _predictions_to_labels(loaded.model.predict(scaled, verbose=0), loaded.encoder)

        result = df_flows.copy()
        result["Prediction"] = labels
        result["Confidence"] = np.round(confidence, 4)
        return result, None
    except Exception as exc:
        log.exception("Prediction failed")
        return pd.DataFrame(), f"Error during prediction: {exc}"


__all__ = [
    "LoadedModel",
    "check_model_files",
    "load_ids_model",
    "run_detection_on_flows",
]
