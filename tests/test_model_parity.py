"""Guard: live features and trained artifacts must agree.

This is the test that would have caught the seconds-vs-microseconds bug: the
scaler's expected feature order/labels are asserted against config.
"""

from __future__ import annotations

import pytest

joblib = pytest.importorskip("joblib")
pytest.importorskip("sklearn")

from ids.config import BENIGN_LABELS, ENCODER_PATH, IDS_FEATURES, SCALER_PATH  # noqa: E402


@pytest.fixture(scope="module")
def artifacts():
    if not SCALER_PATH.exists() or not ENCODER_PATH.exists():
        pytest.skip("model artifacts not present")
    return joblib.load(SCALER_PATH), joblib.load(ENCODER_PATH)


def test_feature_order_matches_scaler(artifacts):
    scaler, _ = artifacts
    expected = list(getattr(scaler, "feature_names_in_", IDS_FEATURES))
    assert expected == list(IDS_FEATURES)


def test_scaler_feature_count_matches(artifacts):
    scaler, _ = artifacts
    assert int(scaler.n_features_in_) == len(IDS_FEATURES)


def test_benign_label_is_recognised(artifacts):
    _, encoder = artifacts
    classes = [str(label) for label in encoder.classes_]
    assert any(isinstance(label, str) and label.strip().lower() in BENIGN_LABELS for label in classes), (
        f"No benign label among model classes: {classes}"
    )


def test_feature_magnitudes_are_in_microseconds(artifacts):
    """Duration-like features must be on the same scale as the training data."""
    scaler, _ = artifacts
    means = dict(zip(list(scaler.feature_names_in_), list(scaler.mean_), strict=True))
    # CICFlowMeter emits microseconds; a seconds-based extractor would be 1e6 off.
    assert means["Flow Duration"] > 1e5, means["Flow Duration"]
    assert means["Flow IAT Mean"] > 1e3, means["Flow IAT Mean"]
