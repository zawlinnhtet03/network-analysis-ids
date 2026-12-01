"""Integration test against the real model artifacts (skipped without TensorFlow)."""

from __future__ import annotations

import numpy as np
import pandas as pd
import pytest

pytest.importorskip("tensorflow")
pytest.importorskip("sklearn")

from ids.config import IDS_FEATURES, MODEL_FILES  # noqa: E402
from ids.detection.alerts import summarise_predictions  # noqa: E402
from ids.detection.model import load_ids_model, run_detection_on_flows  # noqa: E402


@pytest.fixture(scope="module")
def loaded():
    if any(not path.exists() for path in MODEL_FILES.values()):
        pytest.skip("model artifacts not present")
    return load_ids_model()


@pytest.fixture(scope="module")
def flows(loaded):
    rng = np.random.default_rng(11)
    means = np.asarray(loaded.scaler.mean_, dtype=float)
    scales = np.abs(np.asarray(loaded.scaler.scale_, dtype=float)) * 0.35
    matrix = rng.normal(means, scales, size=(40, len(means)))
    return pd.DataFrame(matrix, columns=loaded.feature_order)


def test_detection_returns_labels_and_confidence(loaded, flows):
    results, error = run_detection_on_flows(flows, list(IDS_FEATURES), loaded)
    assert error is None
    assert len(results) == len(flows)
    assert results["Prediction"].isin(loaded.encoder.classes_).all()
    assert results["Confidence"].between(0.0, 1.0).all()


def test_features_are_not_degenerate(loaded, flows):
    """Every configured feature must reach the scaler as a finite number."""
    results, error = run_detection_on_flows(flows, list(IDS_FEATURES), loaded)
    assert error is None
    assert np.isfinite(results[list(IDS_FEATURES)].to_numpy()).all()


def test_insufficient_flows_is_rejected(loaded):
    few = pd.DataFrame(np.zeros((2, len(IDS_FEATURES))), columns=IDS_FEATURES)
    results, error = run_detection_on_flows(few, list(IDS_FEATURES), loaded)
    assert results.empty
    assert "at least" in error


def test_missing_feature_is_reported(loaded, flows):
    results, error = run_detection_on_flows(flows.drop(columns=["Flow Duration"]), None, loaded)
    assert results.empty
    assert "Missing required features" in error


def test_alert_is_derived_from_labels(loaded, flows):
    results, error = run_detection_on_flows(flows, list(IDS_FEATURES), loaded)
    assert error is None
    alert = summarise_predictions(results["Prediction"])
    assert alert.level in {"success", "warning", "danger"}
