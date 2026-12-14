"""Hybrid rule-based detection for text messages.

Rules contribute evidence and a bounded score adjustment; they never
automatically mark a message malicious on a single keyword.
"""
from __future__ import annotations

import re
from typing import Any

_RULES = [
    ("OTP request", re.compile(r"\b(otp|one[- ]?time|verification code|2fa)\b", re.I),
     "Asks for an OTP / verification code.", "high"),
    ("Password request", re.compile(r"\b(password|passwd|pin|credentials)\b", re.I),
     "References passwords or PINs.", "high"),
    ("Payment request", re.compile(r"\b(pay|payment|transfer|bank transfer|upi|credit card|debit card)\b", re.I),
     "Requests a payment or bank transfer.", "medium"),
    ("Account suspension threat", re.compile(r"\b(suspend|blocked|deactivat|terminat|closed?)\b", re.I),
     "Threatens account suspension or closure.", "medium"),
    ("Prize / lottery", re.compile(r"\b(lottery|winner|won|prize|reward|jackpot|congratulations|claim)\b", re.I),
     "Claims a prize or lottery win.", "medium"),
    ("Urgency", re.compile(r"\b(urgent|immediately|now|asap|within \d+|last chance|expires?|limited time)\b", re.I),
     "Creates a sense of urgency.", "low"),
    ("Suspicious link", re.compile(r"https?://\S+|www\.\S+", re.I),
     "Contains an embedded link.", "low"),
]


def analyze_message_rules(text: str) -> dict[str, Any]:
    """Return rule-based findings for a message body."""
    findings: list[dict[str, Any]] = []
    seen: set[str] = set()
    for name, pattern, desc, sev in _RULES:
        match = pattern.search(text or "")
        if match and name not in seen:
            seen.add(name)
            findings.append({
                "name": name,
                "description": desc,
                "severity": sev,
                "evidence": match.group(0),
            })
    return {"findings": findings, "count": len(findings)}