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


def _db_ready() -> dict[str, Any]:
    """True if a persistent, writable database is actually configured.

    Vercel functions have a read-only filesystem (except /tmp), so without
    POSTGRES_URL the bundled SQLite file can be read but never written --
    saves/deletes fail with 'attempt to write a readonly database'. Report
    that honestly instead of a misleading ok:true from a no-write probe.
    """
    try:
        from database.db_connection import _is_postgres

        if _is_postgres():
            return {"ok": True, "configured": True, "kind": "postgres", "error": None}
        if os.environ.get("VERCEL"):
            return {
                "ok": True,
                "configured": False,
                "kind": "sqlite-readonly",
                "error": "Bundled SQLite is read-only on Vercel; add Postgres (POSTGRES_URL) for writes.",
            }
        return {"ok": True, "configured": True, "kind": "sqlite", "error": None}
    except Exception as exc:
        return {"ok": False, "configured": False, "kind": "none", "error": str(exc)}


@lru_cache(maxsize=1)
def _init_database() -> dict[str, Any]:
    """Initialize database schema once per instance (Postgres only)."""
    from database.db_connection import _is_postgres

    if _is_postgres():
        try:
            from database.db_connection import init_schema

            init_schema()
            return {"ok": True, "error": None}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}
    # No Postgres configured: read-only bundled SQLite on Vercel / local fallback.
    return {"ok": True, "error": None}


def health() -> dict[str, Any]:
    models = _warm_models()
    db = _db_ready()
    _init_database()
    ocr_available = False
    ocr_source = "unavailable"
    try:
        # Quick check if OCR.space would work (network connectivity)
        import urllib.request
        urllib.request.urlopen("https://api.ocr.space", timeout=3)
        ocr_available = True
        ocr_source = "ocr.space (cloud)"
    except Exception:
        # Check local
        try:
            import pytesseract
            pytesseract.get_tesseract_version()
            ocr_available = True
            ocr_source = "local (tesseract)"
        except Exception:
            pass
    return {
        "status": "ok",
        "service": "ScamShield 2.0 — Vercel API",
        "version": config.APP_VERSION,
        "models": {
            "url_random_forest": models.get("url", False),
            "text_random_forest": models.get("text", False),
            "tfidf_vectorizer": models.get("tfidf", False),
        },
        "database": db,
        "ocr": {"available": ocr_available, "source": ocr_source},
        "note": "Screenshot OCR runs via OCR.space on Vercel, local Tesseract when available. "
                "Scan history writes need Vercel Postgres (POSTGRES_URL).",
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


def analyze_image_payload(payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    """Analyze base64-encoded image via OCR then message pipeline."""
    b64 = str((payload or {}).get("image_base64") or "").strip()
    if not b64:
        return 400, {"error": "Missing 'image_base64' (base64-encoded image)."}
    try:
        import base64
        image_bytes = base64.b64decode(b64)
    except Exception as exc:
        return 400, {"error": f"Invalid base64 image data: {exc}"}
    if len(image_bytes) > config.MAX_IMAGE_SIZE_MB * 1024 * 1024:
        return 400, {"error": f"Image exceeds {config.MAX_IMAGE_SIZE_MB} MB."}

    from backend.cloud_ocr import extract_text
    ocr_result = extract_text(image_bytes)
    if not ocr_result["ok"]:
        return 400, {"error": f"OCR failed: {ocr_result.get('error', 'unknown')}"}

    extracted_text = ocr_result["text"]
    if not extracted_text.strip():
        return 400, {"error": "No text detected in image."}

    result = input_processing.analyze_image_text(extracted_text)
    result["input_type"] = "image"
    result["input"] = f"[OCR extracted: {extracted_text[:200]}...]"
    result["ocr_source"] = ocr_result.get("source", "unknown")
    result["extracted_text"] = extracted_text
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


def save_scan_payload(payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    """Persist a scan to history database."""
    db = _db_ready()
    if not db["configured"]:
        return 503, {
            "error": "No persistent database configured on this deployment. "
                     "Add Vercel Postgres (POSTGRES_URL) to enable scan history.",
            "configured": False,
        }
    try:
        from database.db_operations import save_scan
        scan_id = save_scan(
            input_type=str(payload.get("input_type") or "auto"),
            submitted_input=str(payload.get("input") or "")[:5000],
            risk_score=int(payload.get("risk_score") or 0),
            classification=str(payload.get("classification") or "Safe"),
            ml_prediction=str(payload.get("ml_prediction") or ""),
            explanation=str(payload.get("explanation") or ""),
            red_flags=list(payload.get("red_flags") or []),
            trust_signals=list(payload.get("trust_signals") or []),
            recommendations=list(payload.get("recommendations") or []),
            analysis_details=payload.get("breakdown"),
        )
        return 200, {"scan_id": scan_id, "ok": True}
    except Exception as exc:
        return 500, {"error": f"Save failed: {exc}"}


def get_history_payload(payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    """Retrieve scan history with filters (falls back to bundled demo DB when no Postgres)."""
    db = _init_database()
    if not db["ok"]:
        return 500, {"error": f"Database unavailable: {db['error']}"}
    try:
        from database.db_operations import get_history
        rows = get_history(
            input_type=payload.get("input_type"),
            search=payload.get("search"),
            classification=payload.get("classification"),
            date_from=payload.get("date_from"),
            date_to=payload.get("date_to"),
            newest_first=bool(payload.get("newest_first", True)),
            limit=int(payload.get("limit", 100)),
        )
        return 200, {"scans": _jsonable([dict(r) for r in rows]), "database": _db_ready()}
    except Exception as exc:
        return 500, {"error": f"Query failed: {exc}"}


def get_scan_detail_payload(payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    """Retrieve full detail for one scan (read works against bundled demo DB too)."""
    db = _init_database()
    if not db["ok"]:
        return 500, {"error": f"Database unavailable: {db['error']}"}
    try:
        scan_id = int(payload.get("scan_id") or 0)
        if not scan_id:
            return 400, {"error": "Missing 'scan_id'."}
        from database.db_operations import get_scan_detail
        detail = get_scan_detail(scan_id)
        if detail is None:
            return 404, {"error": "Scan not found."}
        return 200, _jsonable(detail)
    except Exception as exc:
        return 500, {"error": f"Query failed: {exc}"}


def get_stats_payload() -> tuple[int, dict[str, Any]]:
    """Retrieve aggregate stats for dashboard."""
    db = _init_database()
    if not db["ok"]:
        return 500, {"error": f"Database unavailable: {db['error']}"}
    try:
        from database.db_operations import get_stats
        return 200, get_stats()
    except Exception as exc:
        return 500, {"error": f"Query failed: {exc}"}


def delete_scan_payload(payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    """Delete one scan (requires a writable database)."""
    db = _db_ready()
    if not db["configured"]:
        return 503, {
            "error": "No persistent database configured on this deployment. "
                     "Add Vercel Postgres (POSTGRES_URL) to enable history writes.",
            "configured": False,
        }
    try:
        scan_id = int(payload.get("scan_id") or 0)
        if not scan_id:
            return 400, {"error": "Missing 'scan_id'."}
        from database.db_operations import delete_scan
        ok = delete_scan(scan_id)
        return 200, {"ok": ok}
    except Exception as exc:
        return 500, {"error": f"Delete failed: {exc}"}