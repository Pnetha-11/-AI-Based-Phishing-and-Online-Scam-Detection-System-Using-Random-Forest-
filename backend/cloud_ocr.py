"""Cloud OCR integration for Vercel (where Tesseract binary is unavailable).

Uses a free OCR API with fallback to local Tesseract when available.
Supported providers (in priority order):
1. OCR.space (free tier: 25,000 req/month, no key required for basic)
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

def _ocr_space(image_bytes: bytes, api_key: str = "helloworld") -> dict[str, Any]:
    """Call OCR.space API (free tier, generous limits)."""
    try:
        b64 = base64.b64encode(image_bytes).decode("ascii")
        data = urllib.parse.urlencode({
            "base64Image": f"data:image/png;base64,{b64}",
            "apikey": api_key,
            "language": "eng",
            "isTable": "false",
            "OCREngine": "2",
        }).encode("ascii")
        req = urllib.request.Request(
            "https://api.ocr.space/parse/image",
            data=data,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            result = json.loads(resp.read().decode("utf-8"))
        if result.get("IsErroredOnProcessing"):
            return {"ok": False, "text": "", "error": result.get("ErrorMessage", "OCR failed")}
        parsed = result.get("ParsedResults", [])
        if not parsed:
            return {"ok": False, "text": "", "error": "No text detected"}
        return {"ok": True, "text": parsed[0].get("ParsedText", "").strip(), "error": None}
    except Exception as exc:
        return {"ok": False, "text": "", "error": str(exc)}


def _local_ocr(image_bytes: bytes) -> dict[str, Any]:
    """Try local pytesseract if available."""
    try:
        import pytesseract
        from PIL import Image
        pytesseract.get_tesseract_version()  # verify binary
        img = Image.open(io.BytesIO(image_bytes)).convert("RGB")
        text = pytesseract.image_to_string(img).strip()
        return {"ok": True, "text": text, "error": None}
    except Exception as exc:
        return {"ok": False, "text": "", "error": str(exc)}


def extract_text(image_bytes: bytes) -> dict[str, Any]:
    """Extract text from image using best available OCR (cloud or local)."""
    if not image_bytes:
        return {"ok": False, "text": "", "error": "Empty image"}

    # Try OCR.space first on Vercel (no binary needed).
    # An explicit OCR_SPACE_API_KEY (free) is used when set; the shared
    # "helloworld" demo key otherwise.
    if os.environ.get("VERCEL") or os.environ.get("POSTGRES_URL"):
        result = _ocr_space(image_bytes, api_key=os.environ.get("OCR_SPACE_API_KEY") or "helloworld")
        if result["ok"]:
            return {"ok": True, "text": result["text"], "qr_codes": [], "source": "ocr.space"}
        # Fall through to local if cloud fails

    # Local fallback (Streamlit, local dev)
    result = _local_ocr(image_bytes)
    if result["ok"]:
        return {"ok": True, "text": result["text"], "qr_codes": [], "source": "local"}

    # Both failed
    return {"ok": False, "text": "", "qr_codes": [], "error": result.get("error", "OCR unavailable")}