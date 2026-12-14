"""Text preprocessing that preserves security-relevant evidence.

Lowercases and normalizes whitespace but deliberately KEEPS URLs, OTPs,
amounts, and brand tokens so downstream engines can use them.
"""
from __future__ import annotations

import re

_URL_RE = re.compile(r"https?://\S+|www\.\S+", re.I)
_WS_RE = re.compile(r"\s+")


def preprocess(text: str) -> str:
    """Return a cleaned message while protecting evidence tokens."""
    if not text:
        return ""
    protected: list[str] = []

    def _stash(m: re.Match) -> str:
        protected.append(m.group(0))
        return f" __URL{len(protected) - 1}__ "

    text = _URL_RE.sub(_stash, text)
    text = text.lower()
    text = re.sub(r"[^a-z0-9@._:/\\-]", " ", text)
    text = _WS_RE.sub(" ", text).strip()

    for i, original in enumerate(protected):
        text = text.replace(f"__url{i}__", original.lower())
    return text


def tokenize(text: str) -> list[str]:
    return preprocess(text).split()