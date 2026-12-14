"""Recommended safety actions per classification."""
from __future__ import annotations

import config

_SAFE = [
    "Continue with normal caution.",
    "Verify important requests through official channels.",
]
_SUSPICIOUS = [
    "Avoid clicking suspicious links.",
    "Verify the sender through an independent channel.",
    "Do not share OTPs or passwords with anyone.",
]
_MALICIOUS = [
    "Do NOT open the link or reply.",
    "Do not share personal, banking or OTP information.",
    "Do not make any payment.",
    "Contact the institution using its official contact details.",
    "Report suspected fraud through the appropriate official channel.",
]


def recommendations_for(classification: str) -> list[str]:
    if classification == config.CLASS_SAFE:
        return list(_SAFE)
    if classification == config.CLASS_SUSPICIOUS:
        return list(_SUSPICIOUS)
    return list(_MALICIOUS)