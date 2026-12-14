"""Random Forest model loading and prediction.

Models are trained and saved in the training stage. Provides real inference with confidence scores.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, Optional

import config

def _model_path(kind: str) -> Path:
    return config.URL_MODEL_PATH if kind == "url" else config.TEXT_MODEL_PATH

def model_available(kind: str) -> bool:
    return _model_path(kind).exists()

def load_model(kind: str):
    path = _model_path(kind)
    if not path.exists():
        return None
    import joblib
    return joblib.load(path)

def predict_text(text: str) -> Optional[dict[str, Any]]:
    """Predict scam probability for a message using the text model, if present."""
    model = load_model("text")
    if model is None:
        return None
    from backend import tfidf_features
    X = tfidf_features.transform([text])
    if X is None:
        return None
    proba = model.predict_proba(X)[0]
    scam = float(proba[1]) if len(proba) > 1 else 0.0
    label = int(scam >= 0.5)
    confidence = scam if label == 1 else (1.0 - scam)
    return {"label": label, "scam_probability": scam, "confidence": confidence}

def predict_url(features: dict[str, Any]) -> Optional[dict[str, Any]]:
    """Predict using the URL model, if present."""
    model = load_model("url")
    if model is None:
        return None
    import numpy as np
    cols = ["url_length", "domain_length", "https", "ip_address",
            "subdomain_count", "special_character_count", "suspicious_keyword_count"]
    row = [[float(features[c]) for c in cols]]
    proba = model.predict_proba(row)[0]
    scam = float(proba[1]) if len(proba) > 1 else 0.0
    label = int(scam >= 0.5)
    confidence = scam if label == 1 else (1.0 - scam)
    return {"label": label, "scam_probability": scam, "confidence": confidence}