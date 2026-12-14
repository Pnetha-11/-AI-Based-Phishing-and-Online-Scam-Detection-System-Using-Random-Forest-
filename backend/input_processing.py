"""Input processing pipeline.

Routes validated input to the correct analysis pipeline and assembles a full,
explainable result dict consumed by the frontend and database layer.
"""
from __future__ import annotations

from typing import Any

import config
from backend import (
    brand_domain,
    random_forest,
    recommended_actions,
    risk_scoring,
    rule_engine,
    social_engineering,
    url_features,
)

def _assemble(
    ml: dict[str, Any] | None,
    url_flags: list[dict[str, Any]],
    rule_findings: list[dict[str, Any]],
    brand_findings: list[dict[str, Any]],
    social_findings: list[dict[str, Any]],
    trust_signals: list[dict[str, Any]],
) -> dict[str, Any]:
    ml_prob = ml["scam_probability"] if ml else None
    risk = risk_scoring.compute_risk(
        ml_prob, url_flags, rule_findings, brand_findings, social_findings
    )
    red_flags = url_flags + rule_findings + brand_findings + social_findings

    ml_prediction_str = "Model not available"
    if ml:
        label_str = "Malicious" if ml["label"] == 1 else "Safe"
        ml_prediction_str = f"{label_str} (Confidence: {ml['confidence']*100:.1f}%)"

    return {
        "risk_score": risk["score"],
        "classification": risk["classification"],
        "ml_prediction": ml_prediction_str,
        "ml": ml,
        "explanation": _build_explanation(risk, red_flags, trust_signals, ml),
        "red_flags": red_flags,
        "trust_signals": trust_signals,
        "recommendations": recommended_actions.recommendations_for(risk["classification"]),
        "breakdown": risk["breakdown"],
    }

def _build_explanation(risk, red_flags, trust_signals, ml) -> str:
    parts = [f"Estimated risk {risk['score']}/100 -> {risk['classification']}."]
    if ml:
        parts.append(f"Random Forest scam probability: {ml['scam_probability']:.2f} (Confidence: {ml['confidence']*100:.1f}%).")
    else:
        parts.append("Random Forest model not yet trained; score uses rule/structural evidence only.")
    if red_flags:
        parts.append(f"{len(red_flags)} red flag(s) detected.")
    if trust_signals:
        parts.append(f"{len(trust_signals)} trust signal(s) present.")
    return " ".join(parts)

def analyze_url(url: str) -> dict[str, Any]:
    f = url_features.extract_url_features(url)
    flags = url_features.url_red_flags(f)
    trust = url_features.url_trust_signals(f)
    brands = brand_domain.analyze_brands(url)
    ml = random_forest.predict_url(f)
    return _assemble(ml, flags, [], brands, [], trust)

def analyze_message(text: str) -> dict[str, Any]:
    rules = rule_engine.analyze_message_rules(text)
    social = social_engineering.detect_social_engineering(text)
    brands = brand_domain.analyze_brands(text)
    ml = random_forest.predict_text(text)
    return _assemble(ml, [], rules["findings"], brands, social, [])

def analyze_image_text(text: str) -> dict[str, Any]:
    """Screenshot path: OCR text -> message pipeline."""
    result = analyze_message(text)
    result["input_type"] = "image"
    return result