"""Alert classification for detection results (pure, UI-independent, testable)."""

from __future__ import annotations

from dataclasses import dataclass

import pandas as pd

from ..config import BENIGN_LABELS


@dataclass(frozen=True)
class Alert:
    level: str  # "success" | "warning" | "danger"
    title: str
    message: str


def is_benign(label: object) -> bool:
    """Case-insensitive benign check (labels are 'Benign', not 'BENIGN')."""
    return str(label).strip().lower() in BENIGN_LABELS


def summarise_predictions(predictions: pd.Series, dominant_ratio: float = 0.5) -> Alert:
    """Summarise a prediction column into a single dashboard alert.

    Rules:
      * Benign is the strict majority      -> success (network normal)
      * One attack class is the majority   -> danger (critical alert)
      * Any non-benign traffic otherwise   -> warning (mixed traffic)
    """
    if predictions is None or len(predictions) == 0:
        return Alert("warning", "⚠️ NO DATA", "No detection results available.")

    counts = predictions.value_counts()
    total = int(counts.sum())
    benign_count = int(sum(count for label, count in counts.items() if is_benign(label)))
    attacks = {label: int(count) for label, count in counts.items() if not is_benign(label)}

    if benign_count > total * dominant_ratio:
        return Alert(
            "success",
            "✅ NETWORK SECURITY STATUS: NORMAL",
            "Majority of network traffic appears to be legitimate and secure",
        )

    dominant = [label for label, count in attacks.items() if count > total * dominant_ratio]
    if dominant:
        names = ", ".join(str(label) for label in dominant)
        return Alert(
            "danger",
            "🚨 CRITICAL SECURITY ALERT!",
            f"{names} DETECTED — dominant attack pattern in network traffic",
        )

    if attacks:
        suspicious = sum(attacks.values())
        detail = ", ".join(f"{label}: {count}" for label, count in sorted(
            attacks.items(), key=lambda item: item[1], reverse=True
        )[:5])
        return Alert(
            "warning",
            "⚠️ SECURITY WARNING",
            f"Mixed traffic: {suspicious} suspicious flows out of {total} ({detail})",
        )

    return Alert(
        "success",
        "✅ NETWORK SECURITY STATUS: NORMAL",
        "All network traffic appears to be legitimate and secure",
    )


def attack_summary(predictions: pd.Series) -> pd.Series:
    return predictions.value_counts()
