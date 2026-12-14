"""Input validation utilities."""
from __future__ import annotations

from urllib.parse import urlparse

import config


def is_valid_url(url: str) -> bool:
    """Return True if the string is a structurally valid http(s) URL."""
    if not url or len(url) > config.MAX_URL_LEN:
        return False
    try:
        parsed = urlparse(url.strip())
    except Exception:
        return False
    if parsed.scheme not in ("http", "https"):
        return False
    if not parsed.netloc or "." not in parsed.netloc:
        return False
    return True


def validate_text(text: str) -> tuple[bool, str]:
    """Validate a message body. Returns (ok, error_message)."""
    if not text or not text.strip():
        return False, "Message is empty."
    if len(text) > config.MAX_TEXT_LEN:
        return False, f"Message exceeds {config.MAX_TEXT_LEN} characters."
    return True, ""


def validate_image(uploaded_file) -> tuple[bool, str]:
    """Validate an uploaded image's extension and size. Returns (ok, error)."""
    if uploaded_file is None:
        return False, "No file uploaded."
    name = getattr(uploaded_file, "name", "")
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    if ext not in config.ALLOWED_IMAGE_TYPES:
        return False, f"Unsupported file type '{ext}'. Allowed: JPG, JPEG, PNG."
    size_mb = getattr(uploaded_file, "size", 0) / (1024 * 1024)
    if size_mb > config.MAX_IMAGE_SIZE_MB:
        return False, f"Image too large ({size_mb:.1f} MB). Max {config.MAX_IMAGE_SIZE_MB} MB."
    return True, ""


def detect_input_type(value: str) -> str:
    """Heuristically classify a raw string as 'url' or 'message'."""
    value = value.strip()
    if value.lower().startswith(("http://", "https://")) and " " not in value:
        return "url"
    return "message"