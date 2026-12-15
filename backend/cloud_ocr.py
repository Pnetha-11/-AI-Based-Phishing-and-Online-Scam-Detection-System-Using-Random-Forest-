"""Cloud OCR integration for Vercel (where Tesseract binary is unavailable).

Uses a free OCR API with fallback to local Tesseract when available.
Supported providers (in priority order):
1. OCR.space (free tier: 25,000 req/month, demo key by default)
2. Local pytesseract (when on local/Streamlit)
"""
from __future__ import annotations

import io
import os
import base64
import urllib.request
import urllib.parse
import json
from typing import Any


def _is_serverless() -> bool:
    """True on Vercel (or any deployment with a configured Postgres URL).

    On Vercel there is no Tesseract binary and pytesseract is deliberately
    not installed, so local OCR must never be attempted there.
    """
    return bool(os.environ.get("VERCEL") or os.environ.get("POSTGRES_URL"))


def _detect_mime(image_bytes: bytes) -> str:
    if image_bytes.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if image_bytes.startswith(b"\x89PNG"):
        return "image/png"
    return "image/png"


def _ocr_space(image_bytes: bytes, api_key: str = "helloworld") -> dict[str, Any]:
    """Call OCR.space API (free tier, generous limits)."""
    try:
        b64 = base64.b64encode(image_bytes).decode("ascii")
        mime = _detect_mime(image_bytes)
        data = urllib.parse.urlencode({
            "base64Image": f"data:{mime};base64,{b64}",
            "apikey": api_key,
            "language": "eng",
            "isTable": "false",
            "scale": "true",
            "OCREngine": "2",
        }).encode("ascii")
        req = urllib.request.Request(
            "https://api.ocr.space/parse/image",
            data=data,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        with urllib.request.urlopen(req, timeout=25) as resp:
            result = json.loads(resp.read().decode("utf-8"))
        if result.get("IsErroredOnProcessing"):
            msgs = result.get("ErrorMessage") or "OCR failed"
            if isinstance(msgs, list):
                msgs = "; ".join(str(m) for m in msgs)
            return {"ok": False, "text": "", "error": f"OCR.space: {msgs}"}
        parsed = result.get("ParsedResults", [])
        if not parsed:
            return {"ok": False, "text": "", "error": "No text detected (OCR.space returned no results). Try a clearer/larger screenshot."}
        text = parsed[0].get("ParsedText", "").strip()
        if not text:
            return {"ok": False, "text": "", "error": "No text detected in image. Try a clearer, higher-contrast screenshot."}
        return {"ok": True, "text": text, "error": None}
    except Exception as exc:
        return {"ok": False, "text": "", "error": f"OCR.space request failed: {exc}"}


def _local_ocr(image_bytes: bytes) -> dict[str, Any]:
    """Try local pytesseract if available. Returns ok=False (never raises)
    when the module or binary is missing — e.g. on Vercel."""
    try:
        import pytesseract
        from PIL import Image
        pytesseract.get_tesseract_version()  # verify binary
        img = Image.open(io.BytesIO(image_bytes)).convert("RGB")
        text = pytesseract.image_to_string(img).strip()
        return {"ok": True, "text": text, "error": None}
    except ImportError:
        return {"ok": False, "text": "", "error": "local OCR unavailable (pytesseract not installed)"}
    except Exception as exc:
        return {"ok": False, "text": "", "error": str(exc)}


def extract_text(image_bytes: bytes) -> dict[str, Any]:
    """Extract text from image using best available OCR (cloud or local)."""
    if not image_bytes:
        return {"ok": False, "text": "", "error": "Empty image"}

    api_key = os.environ.get("OCR_SPACE_API_KEY") or "helloworld"

    if _is_serverless():
        # Vercel: cloud ONLY. Never fall through to local pytesseract —
        # the package and binary do not exist there, and surfacing
        # "No module named 'pytesseract'" as the OCR error is misleading.
        result = _ocr_space(image_bytes, api_key=api_key)
        if result["ok"]:
            return {"ok": True, "text": result["text"], "qr_codes": [], "source": "ocr.space"}
        return {"ok": False, "text": "", "qr_codes": [], "error": result.get("error") or "OCR unavailable"}

    # Local / Streamlit: try local Tesseract first (offline, no quota),
    # then cloud as fallback.
    local = _local_ocr(image_bytes)
    if local["ok"] and local["text"]:
        return {"ok": True, "text": local["text"], "qr_codes": [], "source": "local"}

    cloud = _ocr_space(image_bytes, api_key=api_key)
    if cloud["ok"]:
        return {"ok": True, "text": cloud["text"], "qr_codes": [], "source": "ocr.space"}

    # Prefer the cloud error (actionable) over the local import/binary error.
    err = cloud.get("error") or local.get("error") or "OCR unavailable"
    return {"ok": False, "text": "", "qr_codes": [], "error": err}
