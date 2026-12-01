"""Alert logic tests — including the BENIGN/Benign casing regression."""

from __future__ import annotations

import pandas as pd

from ids.detection.alerts import is_benign, summarise_predictions


def series(*labels):
    return pd.Series(list(labels))


def test_is_benign_is_case_insensitive():
    assert is_benign("Benign")
    assert is_benign("BENIGN")
    assert is_benign(" benign ")
    assert not is_benign("DDoS")


def test_benign_majority_is_success():
    alert = summarise_predictions(series("Benign", "Benign", "DDoS"))
    assert alert.level == "success"


def test_dominant_attack_is_danger():
    alert = summarise_predictions(series("DDoS", "DDoS", "Benign"))
    assert alert.level == "danger"
    assert "DDoS" in alert.message


def test_benign_is_never_reported_as_an_attack():
    """Regression: the old code compared against 'BENIGN' and flagged 'Benign'."""
    alert = summarise_predictions(series("Benign", "Benign", "Portscan", "DDoS"))
    assert alert.level == "warning"
    assert "BENIGN" not in alert.message.upper()


def test_mixed_traffic_without_dominant_threat_is_warning():
    alert = summarise_predictions(series("Portscan", "DDoS", "Benign", "Botnet"))
    assert alert.level == "warning"
    assert "suspicious flows" in alert.message


def test_all_attacks_without_majority_is_warning():
    alert = summarise_predictions(series("Portscan", "DDoS", "Botnet"))
    assert alert.level == "warning"


def test_empty_predictions_is_warning():
    alert = summarise_predictions(pd.Series(dtype=object))
    assert alert.level == "warning"
    assert alert.title


def test_all_benign_is_success():
    alert = summarise_predictions(series("Benign", "Benign", "Benign"))
    assert alert.level == "success"
