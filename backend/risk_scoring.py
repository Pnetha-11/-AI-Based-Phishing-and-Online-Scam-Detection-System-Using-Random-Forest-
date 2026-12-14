"""Risk scoring engine.

Combines model probability (when available) with explainable rule, URL, brand
and social-engineering evidence into a single 0-100 score. Evidence categories
are capped so the same signal is not double-counted. This is an ESTIMATE, not a
guarantee.
"""
from __future__ import annotations

from typing import Any

import config

_SEVERITY_WEIGHT = {"low": 4, "medium": 9, "high": 16}


def _evidence_score(groups: list[list[dict[str, Any]]]) -> int:
    """Sum capped severity weights across evidence groups (each capped at 25)."""
    total = 0
    for group in groups:
        subtotal = sum(_SEVERITY_WEIGHT.get(f.get("severity", "low"), 4) for f in group)
        total += min(subtotal, 25)
    return total


def compute_risk(
    ml_probability: float | None,
    url_flags: list[dict[str, Any]] | None = None,
    rule_findings: list[dict[str, Any]] | None = None,
    brand_findings: list[dict[str, Any]] | None = None,
    social_findings: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Return {score, classification, breakdown}."""
    url_flags = url_flags or []
    rule_findings = rule_findings or []
    brand_findings = brand_findings or []
    social_findings = social_findings or []

    evidence = _evidence_score([url_flags, rule_findings, brand_findings, social_findings])

    if ml_probability is not None:
        model_component = int(round(ml_probability * 60))  # up to 60 pts
        # blend: model + capped evidence, clamp to 100
        score = min(100, model_component + int(evidence * 0.6))
    else:
        # No model yet: rely on evidence, scaled so strong evidence can still
        # reach the malicious band but a single keyword cannot.
        score = min(100, evidence * 2)

    score = max(0, min(100, score))
    classification = (
        config.CLASS_SAFE if score <= config.SAFE_MAX
        else config.CLASS_SUSPICIOUS if score <= config.SUSPICIOUS_MAX
        else config.CLASS_MALICIOUS
    )
    return {
        "score": score,
        "classification": classification,
        "breakdown": {
            "ml_probability": ml_probability,
            "evidence_points": evidence,
        },
    }