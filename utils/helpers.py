"""Small shared helpers."""
from __future__ import annotations

from typing import Any


def risk_color(classification: str) -> str:
    """Map a classification to an accent color used across the UI."""
    return {
        "Safe": "#2ecc71",
        "Suspicious": "#f1c40f",
        "Malicious": "#e74c3c",
    }.get(classification, "#95a5a6")


def risk_emoji(classification: str) -> str:
    return {
        "Safe": "🟢",
        "Suspicious": "🟡",
        "Malicious": "🔴",
    }.get(classification, "⚪")


def classify_score(score: int, safe_max: int, susp_max: int) -> str:
    """Convert a numeric risk score to a label using configured thresholds."""
    import config
    if score <= safe_max:
        return config.CLASS_SAFE
    if score <= susp_max:
        return config.CLASS_SUSPICIOUS
    return config.CLASS_MALICIOUS


def as_dict_list(rows: list[Any]) -> list[dict]:
    return [dict(r) for r in rows]