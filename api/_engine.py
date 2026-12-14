"""Serverless-safe reuse of the ScamShield detection engine for Vercel.

The Streamlit app (app.py) cannot run on Vercel, but the detection logic in
backend/ + utils/ + config.py is framework-free. This module loads those
exact modules (byte-identical logic) and exposes JSON-friendly wrappers.
Models are loaded once per warm function instance and cached.
"""
from __future__ import annotations

import os
import sys
from functools import lru_cache
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

# Import the original engine. Keep these imports at module scope so a broken
# model fails loudly in function logs instead of silently scoring 0.
import config  # noqa: E402
from backend import input_processing, random_forest  # noqa: E402
from utils.validation import is_valid_url, validate_text  # noqa: E402


@lru_cache(maxsize=1)
def _warm_models() -> dict[str, bool]:
    """Load pickles once per instance; report honest availability."""
    out: dict[str, bool] = {}
    for kind in ("url", "text"):
        try:
            out[kind] = random_forest.load_model(kind) is not None
        except Exception:
            out[kind] = False
    try:
        from backend import tfidf_features

        out["tfidf"] = tfidf_features.load_vectorizer() is not None
    except Exception:
        out["tfidf"] = False
    return out


def health() -> dict[str, Any]:
    models = _warm_models()
    return {
        "status": "ok",
        "service": "ScamShield 2.0 — Vercel API",
        "version": config.APP_VERSION,
        "models": {
            "url_random_forest": models.get("url", False),
            "text_random_forest": models.get("text", False),
            "tfidf_vectorizer": models.get("tfidf", False),
        },
        "ocr": False,  # Tesseract binary is unavailable in Vercel functions.
        "note": "Screenshot OCR runs only in the Streamlit/local app.",
    }


def _jsonable(result: dict[str, Any]) -> dict[str, Any]:
    """Ensure the analyze_* dict is JSON-serialisable (numpy-safe)."""
    import json

    return json.loads(json.dumps(result, default=str))


def analyze_url_payload(payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    url = str((payload or {}).get("url") or "").strip()
    if not url:
        return 400, {"error": "Missing 'url'."}
    if len(url) > config.MAX_URL_LEN:
        return 400, {"error": f"URL exceeds {config.MAX_URL_LEN} characters."}
    if not is_valid_url(url):
        return 400, {"error": "Invalid URL. Provide a full http(s) URL, e.g. https://example.com/login."}
    result = input_processing.analyze_url(url)
    result["input_type"] = "url"
    result["input"] = url
    return 200, _jsonable(result)


def analyze_message_payload(payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    text = str((payload or {}).get("text") or "")
    ok, err = validate_text(text)
    if not ok:
        return 400, {"error": err}
    result = input_processing.analyze_message(text)
    result["input_type"] = "message"
    result["input"] = text[:500]
    return 200, _jsonable(result)


def analyze_payload(payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    """Auto-detect URL vs message, mirroring utils.validation.detect_input_type."""
    value = str((payload or {}).get("text") or (payload or {}).get("url") or "").strip()
    if not value:
        return 400, {"error": "Missing 'text' or 'url'."}
    from utils.validation import detect_input_type

    if detect_input_type(value) == "url":
        return analyze_url_payload({"url": value})
    return analyze_message_payload({"text": value})
