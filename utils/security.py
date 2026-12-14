"""Security helpers: safe temp-file handling and sanitization."""
from __future__ import annotations

import html
import re
import tempfile
from pathlib import Path


def sanitize_preview(text: str, max_len: int = 120) -> str:
    """Return an HTML-safe, length-capped preview of user input for display."""
    if not text:
        return ""
    cleaned = html.escape(text.strip())
    return cleaned[:max_len] + ("..." if len(cleaned) > max_len else "")


def strip_control_chars(text: str) -> str:
    """Remove non-printable control characters except common whitespace."""
    return re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", text)


def safe_temp_path(suffix: str) -> Path:
    """Create a temporary file path with restricted intent (caller manages it)."""
    fd, path = tempfile.mkstemp(suffix=suffix)
    import os
    os.close(fd)
    return Path(path)